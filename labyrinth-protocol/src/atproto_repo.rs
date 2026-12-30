//! Authoritative, fail-closed ATProto CARv1, canonical DAG-CBOR, v3 signed
//! commit, MST proof, and JSON-to-DAG-CBOR codecs shared across `labyrinth`,
//! `catbird-mls`, and `mls-ds`.
//!
//! All verification functions enforce:
//! - Bounded 9-byte canonical uvarint decoding (rejects non-minimal and 10-byte overlong varints)
//! - Canonical IPLD DAG-CBOR validation (32-level depth cap, canonical uints, UTF-8, strict
//!   `(len, bytes)` sorted unique map keys, tag 42 with `0x00 || canonical CID`, no floats)
//! - `#[serde(deny_unknown_fields)]` on CARv1 header, ATProto v3 commit, and MST structs
//! - Unconditional 1,024-byte MST key length cap
//! - Curve-crate-agnostic commit signature verification via [`DecodedMultikey`]

use std::collections::{HashMap, HashSet};
use std::io::Cursor;

use cid::Cid;
use k256::ecdsa::VerifyingKey as K256VerifyingKey;
use p256::ecdsa::VerifyingKey as P256VerifyingKey;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest as _, Sha256};

use crate::did_multikey::DecodedMultikey;

/// IPLD DAG-CBOR multicodec (`0x71`).
pub const DAG_CBOR_CODEC: u64 = 0x71;
/// SHA2-256 multihash code (`0x12`).
pub const SHA2_256_MULTIHASH_CODE: u64 = 0x12;

/// Default maximum CARv1 header size in bytes (64 KiB).
pub const DEFAULT_CAR_HEADER_MAX_BYTES: usize = 64 * 1024;
/// Client CARv1 archive byte ceiling (4 MiB).
pub const CLIENT_CAR_MAX_ARCHIVE_BYTES: usize = 4 * 1024 * 1024;
/// Client CARv1 maximum block/section count (`catbird-mls`).
pub const CLIENT_CAR_MAX_BLOCKS: usize = 4_096;
/// Server CARv1 maximum block/section count (`mls-ds`).
pub const SERVER_CAR_MAX_BLOCKS: usize = 512;

/// Maximum nesting depth permitted by [`verify_canonical_dagcbor`].
pub const DAGCBOR_MAX_DEPTH: usize = 32;
/// Maximum nesting depth permitted by [`atproto_json_to_canonical_dagcbor`].
pub const JSON_ENCODE_MAX_DEPTH: usize = 64;
/// Maximum Merkle Search Tree depth permitted by [`walk_mst_proof`].
pub const MST_MAX_DEPTH: usize = 64;
/// Maximum full MST record key length in bytes (`collection/rkey`).
pub const MST_MAX_KEY_BYTES: usize = 1_024;

/// Bounded archive resource limits for CARv1 parsing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CarLimits {
    /// Maximum total CARv1 archive byte length.
    pub max_archive_bytes: usize,
    /// Maximum CARv1 CBOR header byte length.
    pub max_header_bytes: usize,
    /// Maximum number of blocks/sections in a CARv1 archive.
    pub max_blocks: usize,
}

impl CarLimits {
    /// Client preset (`catbird-mls`): 4 MiB archive, 64 KiB header, 4,096 blocks.
    pub const CLIENT: Self = Self {
        max_archive_bytes: CLIENT_CAR_MAX_ARCHIVE_BYTES,
        max_header_bytes: DEFAULT_CAR_HEADER_MAX_BYTES,
        max_blocks: CLIENT_CAR_MAX_BLOCKS,
    };

    /// Server preset (`mls-ds`) with an explicit per-route archive byte ceiling:
    /// 64 KiB header, 512 blocks.
    pub const fn server(max_archive_bytes: usize) -> Self {
        Self {
            max_archive_bytes,
            max_header_bytes: DEFAULT_CAR_HEADER_MAX_BYTES,
            max_blocks: SERVER_CAR_MAX_BLOCKS,
        }
    }
}

/// Typed fail-closed error returned by ATProto repository verification and codecs.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AtprotoRepoError {
    #[error("varint error: {0}")]
    Varint(&'static str),
    #[error("non-canonical or malformed DAG-CBOR: {0}")]
    InvalidDagCbor(&'static str),
    #[error("invalid CARv1 archive: {0}")]
    InvalidCar(&'static str),
    #[error("invalid ATProto v3 commit: {0}")]
    InvalidCommit(&'static str),
    #[error("ATProto commit signature failed verification under #atproto key")]
    InvalidCommitSignature,
    #[error("invalid MST proof: {0}")]
    InvalidMst(&'static str),
    #[error("invalid ATProto JSON for DAG-CBOR encoding: {0}")]
    InvalidJsonEncode(String),
}

pub type Result<T> = core::result::Result<T, AtprotoRepoError>;
pub type BlockMap = HashMap<Cid, Vec<u8>>;

mod cbor_bytes {
    use serde::{Deserializer, Serializer};

    pub mod vec {
        use super::*;
        pub fn serialize<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
            serializer.serialize_bytes(bytes)
        }
        pub fn deserialize<'de, D: Deserializer<'de>>(
            deserializer: D,
        ) -> Result<Vec<u8>, D::Error> {
            struct BytesVisitor;
            impl serde::de::Visitor<'_> for BytesVisitor {
                type Value = Vec<u8>;
                fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                    f.write_str("a CBOR byte string")
                }
                fn visit_bytes<E: serde::de::Error>(self, v: &[u8]) -> Result<Vec<u8>, E> {
                    Ok(v.to_vec())
                }
                fn visit_byte_buf<E: serde::de::Error>(self, v: Vec<u8>) -> Result<Vec<u8>, E> {
                    Ok(v)
                }
            }
            deserializer.deserialize_byte_buf(BytesVisitor)
        }
    }

    pub mod slice {
        use super::*;
        pub fn serialize<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
            serializer.serialize_bytes(bytes)
        }
    }
}

/// CARv1 header (`{ version: 1, roots: [Cid...] }`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CarHeader {
    pub roots: Vec<Cid>,
    pub version: u64,
}

/// Signed ATProto v3 repository commit.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct SignedAtprotoCommitV3 {
    did: String,
    rev: String,
    #[serde(with = "cbor_bytes::vec")]
    sig: Vec<u8>,
    data: Cid,
    #[serde(default)]
    prev: Option<Cid>,
    version: u64,
}

/// Unsigned ATProto v3 commit payload hashed & signed under the repo `#atproto` key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UnsignedAtprotoCommitV3<'a> {
    pub did: &'a str,
    pub rev: &'a str,
    pub data: Cid,
    pub prev: Option<Cid>,
    pub version: u64,
}

/// Borrowed encoding form of a signed ATProto v3 commit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SignedAtprotoCommitV3Encode<'a> {
    pub did: &'a str,
    pub rev: &'a str,
    #[serde(with = "cbor_bytes::slice")]
    pub sig: &'a [u8],
    pub data: Cid,
    pub prev: Option<Cid>,
    pub version: u64,
}

/// Entry in an ATProto MST node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MstEntry {
    #[serde(with = "cbor_bytes::vec")]
    pub k: Vec<u8>,
    pub p: usize,
    pub t: Option<Cid>,
    pub v: Cid,
}

/// ATProto Merkle Search Tree node (`{ l: Option<Cid>, e: [MstEntry] }`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MstNodeData {
    pub e: Vec<MstEntry>,
    pub l: Option<Cid>,
}

/// Result of inspecting an ATProto v3 commit against a `#atproto` [`DecodedMultikey`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InspectedCommit {
    /// MST root CID (`commit.data`).
    pub data: Cid,
    /// Commit revision TID (`commit.rev`).
    pub rev: String,
    /// Optional previous commit CID (`commit.prev`).
    pub prev: Option<Cid>,
    /// Whether `commit.sig` verified under the supplied `atproto_key`.
    pub signature_valid: bool,
}

/// Computes the canonical ATProto CIDv1 (`0x71` dag-cbor, `0x12` SHA-256) for `dagcbor`.
pub fn compute_dagcbor_cid(dagcbor: &[u8]) -> Cid {
    let digest = Sha256::digest(dagcbor);
    let mh = cid::multihash::Multihash::<64>::wrap(SHA2_256_MULTIHASH_CODE, &digest)
        .expect("SHA-256 digest fits in 64-byte Multihash");
    Cid::new_v1(DAG_CBOR_CODEC, mh)
}

/// Decodes a canonical unsigned LEB128 varint bounded strictly to 9 bytes (63 bits).
///
/// Rejects truncated varints, non-minimal trailing-zero encodings, and 10-byte
/// overlong varints.
pub fn read_uvarint(bytes: &[u8], pos: &mut usize) -> Result<u64> {
    let mut value = 0u64;
    let mut shift = 0u32;
    for _ in 0..9 {
        let byte = *bytes
            .get(*pos)
            .ok_or(AtprotoRepoError::Varint("truncated CAR varint"))?;
        *pos = pos
            .checked_add(1)
            .ok_or(AtprotoRepoError::Varint("CAR cursor overflow"))?;
        if byte < 0x80 {
            if shift > 0 && byte == 0 {
                return Err(AtprotoRepoError::Varint("non-minimal CAR varint"));
            }
            return Ok(value | (u64::from(byte) << shift));
        }
        value |= u64::from(byte & 0x7f) << shift;
        shift += 7;
    }
    Err(AtprotoRepoError::Varint(
        "CAR varint exceeds 9-byte canonical bound",
    ))
}

/// Encodes `value` as a minimal unsigned LEB128 varint.
pub fn write_uvarint(out: &mut Vec<u8>, mut value: u64) {
    while value >= 0x80 {
        out.push(((value as u8) & 0x7f) | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

fn read_cbor_uint(bytes: &[u8], pos: &mut usize, info: u8) -> Result<u64> {
    match info {
        0..=23 => Ok(u64::from(info)),
        24 => {
            let b = *bytes
                .get(*pos)
                .ok_or(AtprotoRepoError::InvalidDagCbor("truncated CBOR uint8"))?;
            *pos += 1;
            if b < 24 {
                return Err(AtprotoRepoError::InvalidDagCbor("non-canonical CBOR uint8"));
            }
            Ok(u64::from(b))
        }
        25 => {
            let end = pos
                .checked_add(2)
                .filter(|&end| end <= bytes.len())
                .ok_or(AtprotoRepoError::InvalidDagCbor("truncated CBOR uint16"))?;
            let v = u16::from_be_bytes([bytes[*pos], bytes[*pos + 1]]);
            *pos = end;
            if v <= u16::from(u8::MAX) {
                return Err(AtprotoRepoError::InvalidDagCbor(
                    "non-canonical CBOR uint16",
                ));
            }
            Ok(u64::from(v))
        }
        26 => {
            let end = pos
                .checked_add(4)
                .filter(|&end| end <= bytes.len())
                .ok_or(AtprotoRepoError::InvalidDagCbor("truncated CBOR uint32"))?;
            let v = u32::from_be_bytes([
                bytes[*pos],
                bytes[*pos + 1],
                bytes[*pos + 2],
                bytes[*pos + 3],
            ]);
            *pos = end;
            if v <= u32::from(u16::MAX) {
                return Err(AtprotoRepoError::InvalidDagCbor(
                    "non-canonical CBOR uint32",
                ));
            }
            Ok(u64::from(v))
        }
        27 => {
            let end = pos
                .checked_add(8)
                .filter(|&end| end <= bytes.len())
                .ok_or(AtprotoRepoError::InvalidDagCbor("truncated CBOR uint64"))?;
            let v = u64::from_be_bytes([
                bytes[*pos],
                bytes[*pos + 1],
                bytes[*pos + 2],
                bytes[*pos + 3],
                bytes[*pos + 4],
                bytes[*pos + 5],
                bytes[*pos + 6],
                bytes[*pos + 7],
            ]);
            *pos = end;
            if v <= u64::from(u32::MAX) {
                return Err(AtprotoRepoError::InvalidDagCbor(
                    "non-canonical CBOR uint64",
                ));
            }
            Ok(v)
        }
        _ => Err(AtprotoRepoError::InvalidDagCbor(
            "indefinite or reserved CBOR additional info",
        )),
    }
}

fn verify_canonical_dagcbor_item(bytes: &[u8], pos: &mut usize, depth: usize) -> Result<()> {
    if depth > DAGCBOR_MAX_DEPTH {
        return Err(AtprotoRepoError::InvalidDagCbor(
            "DAG-CBOR nesting depth exceeded",
        ));
    }
    let head = *bytes
        .get(*pos)
        .ok_or(AtprotoRepoError::InvalidDagCbor("truncated DAG-CBOR item"))?;
    *pos += 1;
    let major = head >> 5;
    let info = head & 0x1f;
    match major {
        0 | 1 => {
            read_cbor_uint(bytes, pos, info)?;
            Ok(())
        }
        2 => {
            let len = usize::try_from(read_cbor_uint(bytes, pos, info)?)
                .map_err(|_| AtprotoRepoError::InvalidDagCbor("CBOR bytes length overflow"))?;
            let end = pos
                .checked_add(len)
                .filter(|&end| end <= bytes.len())
                .ok_or(AtprotoRepoError::InvalidDagCbor("truncated CBOR bytes"))?;
            *pos = end;
            Ok(())
        }
        3 => {
            let len = usize::try_from(read_cbor_uint(bytes, pos, info)?)
                .map_err(|_| AtprotoRepoError::InvalidDagCbor("CBOR text length overflow"))?;
            let end = pos
                .checked_add(len)
                .filter(|&end| end <= bytes.len())
                .ok_or(AtprotoRepoError::InvalidDagCbor("truncated CBOR text"))?;
            core::str::from_utf8(&bytes[*pos..end])
                .map_err(|_| AtprotoRepoError::InvalidDagCbor("invalid UTF-8 in CBOR text"))?;
            *pos = end;
            Ok(())
        }
        4 => {
            let count = usize::try_from(read_cbor_uint(bytes, pos, info)?)
                .map_err(|_| AtprotoRepoError::InvalidDagCbor("CBOR array length overflow"))?;
            for _ in 0..count {
                verify_canonical_dagcbor_item(bytes, pos, depth + 1)?;
            }
            Ok(())
        }
        5 => {
            let count = usize::try_from(read_cbor_uint(bytes, pos, info)?)
                .map_err(|_| AtprotoRepoError::InvalidDagCbor("CBOR map length overflow"))?;
            let mut prev_key: Option<&[u8]> = None;
            for _ in 0..count {
                let key_head = *bytes
                    .get(*pos)
                    .ok_or(AtprotoRepoError::InvalidDagCbor("truncated CBOR map key"))?;
                if (key_head >> 5) != 3 {
                    return Err(AtprotoRepoError::InvalidDagCbor(
                        "DAG-CBOR map key must be a UTF-8 string",
                    ));
                }
                *pos += 1;
                let key_len = usize::try_from(read_cbor_uint(bytes, pos, key_head & 0x1f)?)
                    .map_err(|_| {
                        AtprotoRepoError::InvalidDagCbor("CBOR map key length overflow")
                    })?;
                let key_end = pos
                    .checked_add(key_len)
                    .filter(|&end| end <= bytes.len())
                    .ok_or(AtprotoRepoError::InvalidDagCbor("truncated CBOR map key"))?;
                let key_slice = &bytes[*pos..key_end];
                core::str::from_utf8(key_slice).map_err(|_| {
                    AtprotoRepoError::InvalidDagCbor("invalid UTF-8 in CBOR map key")
                })?;
                if let Some(prev) = prev_key
                    && (prev.len(), prev) >= (key_slice.len(), key_slice)
                {
                    return Err(AtprotoRepoError::InvalidDagCbor(
                        "non-canonical or duplicate DAG-CBOR map key order",
                    ));
                }
                prev_key = Some(key_slice);
                *pos = key_end;
                verify_canonical_dagcbor_item(bytes, pos, depth + 1)?;
            }
            Ok(())
        }
        6 => {
            let tag = read_cbor_uint(bytes, pos, info)?;
            if tag != 42 {
                return Err(AtprotoRepoError::InvalidDagCbor(
                    "unsupported CBOR tag in DAG-CBOR",
                ));
            }
            let payload_head = *bytes
                .get(*pos)
                .ok_or(AtprotoRepoError::InvalidDagCbor("truncated CBOR CID tag"))?;
            if (payload_head >> 5) != 2 {
                return Err(AtprotoRepoError::InvalidDagCbor(
                    "DAG-CBOR tag 42 payload must be byte string",
                ));
            }
            *pos += 1;
            let len = usize::try_from(read_cbor_uint(bytes, pos, payload_head & 0x1f)?)
                .map_err(|_| AtprotoRepoError::InvalidDagCbor("CBOR CID tag length overflow"))?;
            let end = pos
                .checked_add(len)
                .filter(|&end| end <= bytes.len())
                .ok_or(AtprotoRepoError::InvalidDagCbor("truncated CBOR CID bytes"))?;
            let cid_bytes = &bytes[*pos..end];
            if cid_bytes.first() != Some(&0x00) {
                return Err(AtprotoRepoError::InvalidDagCbor(
                    "DAG-CBOR tag 42 CID missing identity multibase prefix",
                ));
            }
            let parsed = Cid::try_from(&cid_bytes[1..])
                .map_err(|_| AtprotoRepoError::InvalidDagCbor("invalid CID inside tag 42"))?;
            if parsed.to_bytes().as_slice() != &cid_bytes[1..] {
                return Err(AtprotoRepoError::InvalidDagCbor(
                    "non-canonical CID bytes inside tag 42",
                ));
            }
            *pos = end;
            Ok(())
        }
        7 => match info {
            20..=22 => Ok(()),
            _ => Err(AtprotoRepoError::InvalidDagCbor(
                "floats and undefined are forbidden in ATProto DAG-CBOR",
            )),
        },
        _ => Err(AtprotoRepoError::InvalidDagCbor("invalid CBOR major type")),
    }
}

/// Verifies that `bytes` is a single canonical ATProto IPLD DAG-CBOR value
/// with no trailing bytes, floats, non-canonical integers, unsorted map keys,
/// or nesting deeper than [`DAGCBOR_MAX_DEPTH`].
pub fn verify_canonical_dagcbor(bytes: &[u8]) -> Result<()> {
    let mut pos = 0usize;
    verify_canonical_dagcbor_item(bytes, &mut pos, 0)?;
    if pos != bytes.len() {
        return Err(AtprotoRepoError::InvalidDagCbor(
            "trailing bytes after DAG-CBOR block",
        ));
    }
    Ok(())
}

/// Returns `true` iff `tid` is a canonical 13-character ATProto TID.
pub fn is_valid_tid(tid: &str) -> bool {
    if tid.len() != 13 {
        return false;
    }
    let bytes = tid.as_bytes();
    if !matches!(bytes[0], b'2'..=b'7' | b'a'..=b'j') {
        return false;
    }
    bytes
        .iter()
        .all(|&b| matches!(b, b'2'..=b'7' | b'a'..=b'z'))
}

fn parse_verified_car_v1_inner(
    car_bytes: &[u8],
    limits: CarLimits,
    rooted: bool,
) -> Result<(Option<Cid>, BlockMap)> {
    if car_bytes.is_empty() || car_bytes.len() > limits.max_archive_bytes {
        return Err(AtprotoRepoError::InvalidCar(
            "CARv1 archive empty or exceeds size ceiling",
        ));
    }
    let mut pos = 0usize;
    let header_len = usize::try_from(read_uvarint(car_bytes, &mut pos)?)
        .map_err(|_| AtprotoRepoError::InvalidCar("CAR header length overflow"))?;
    if !(1..=limits.max_header_bytes).contains(&header_len) {
        return Err(AtprotoRepoError::InvalidCar(
            "CAR header length outside permitted bounds",
        ));
    }
    let header_end = pos
        .checked_add(header_len)
        .filter(|&end| end <= car_bytes.len())
        .ok_or(AtprotoRepoError::InvalidCar("truncated CAR header"))?;
    let header_bytes = &car_bytes[pos..header_end];
    pos = header_end;
    verify_canonical_dagcbor(header_bytes)?;
    let header: CarHeader = serde_ipld_dagcbor::from_slice(header_bytes)
        .map_err(|_| AtprotoRepoError::InvalidCar("malformed CARv1 header"))?;
    if header.version != 1 || header.roots.len() != usize::from(rooted) {
        return Err(AtprotoRepoError::InvalidCar(
            "CARv1 header version or root count mismatch",
        ));
    }
    let root_cid = header.roots.first().copied();

    let mut blocks = HashMap::new();
    while pos < car_bytes.len() {
        if blocks.len() >= limits.max_blocks {
            return Err(AtprotoRepoError::InvalidCar(
                "CARv1 block count exceeds maximum",
            ));
        }
        let section_len = usize::try_from(read_uvarint(car_bytes, &mut pos)?)
            .map_err(|_| AtprotoRepoError::InvalidCar("CAR section length overflow"))?;
        if section_len == 0 {
            return Err(AtprotoRepoError::InvalidCar("empty CAR block section"));
        }
        let section_end = pos
            .checked_add(section_len)
            .filter(|&end| end <= car_bytes.len())
            .ok_or(AtprotoRepoError::InvalidCar("truncated CAR block section"))?;
        let section = &car_bytes[pos..section_end];
        pos = section_end;

        let mut reader = Cursor::new(section);
        let block_cid = Cid::read_bytes(&mut reader)
            .map_err(|_| AtprotoRepoError::InvalidCar("malformed CID in CAR section"))?;
        let cid_len = usize::try_from(reader.position())
            .map_err(|_| AtprotoRepoError::InvalidCar("CAR CID length overflow"))?;
        let _data_len = section_len
            .checked_sub(cid_len)
            .ok_or(AtprotoRepoError::InvalidCar("CAR section shorter than CID"))?;
        if block_cid.to_bytes().as_slice() != &section[..cid_len] {
            return Err(AtprotoRepoError::InvalidCar(
                "non-canonical CID encoding in CAR block",
            ));
        }
        if block_cid.version() != cid::Version::V1 || block_cid.codec() != DAG_CBOR_CODEC {
            return Err(AtprotoRepoError::InvalidCar(
                "CAR block must use CIDv1 dag-cbor (0x71)",
            ));
        }
        let block_data = &section[cid_len..];
        verify_canonical_dagcbor(block_data)?;
        if compute_dagcbor_cid(block_data) != block_cid {
            return Err(AtprotoRepoError::InvalidCar(
                "CAR block CID digest mismatch",
            ));
        }
        if blocks.insert(block_cid, block_data.to_vec()).is_some() {
            return Err(AtprotoRepoError::InvalidCar(
                "duplicate CID block in CAR proof",
            ));
        }
    }

    if root_cid.is_some_and(|root| !blocks.contains_key(&root)) {
        return Err(AtprotoRepoError::InvalidCar(
            "CARv1 proof missing root commit block",
        ));
    }
    Ok((root_cid, blocks))
}

/// Parses and verifies a single-root CARv1 archive under `limits`.
pub fn parse_verified_car_v1(
    car_bytes: &[u8],
    limits: CarLimits,
) -> Result<(Cid, HashMap<Cid, Vec<u8>>)> {
    let (root, blocks) = parse_verified_car_v1_inner(car_bytes, limits, true)?;
    let root_cid = root.ok_or(AtprotoRepoError::InvalidCar("missing CAR root"))?;
    Ok((root_cid, blocks))
}

/// Parses and verifies a rootless CARv1 archive (such as `com.atproto.sync.getBlocks`)
/// under `limits`.
pub fn parse_verified_car_v1_rootless(
    car_bytes: &[u8],
    limits: CarLimits,
) -> Result<HashMap<Cid, Vec<u8>>> {
    let (_, blocks) = parse_verified_car_v1_inner(car_bytes, limits, false)?;
    Ok(blocks)
}

fn verify_commit_signature_multikey(
    atproto_key: &DecodedMultikey,
    unsigned_bytes: &[u8],
    sig_bytes: &[u8],
) -> bool {
    if sig_bytes.len() != 64 {
        return false;
    }
    match atproto_key {
        DecodedMultikey::P256(compressed) => {
            use p256::ecdsa::signature::Verifier as _;
            let Ok(vk) = P256VerifyingKey::from_sec1_bytes(compressed) else {
                return false;
            };
            let Ok(sig) = p256::ecdsa::Signature::from_slice(sig_bytes) else {
                return false;
            };
            let norm = sig.normalize_s();
            vk.verify(unsigned_bytes, &norm).is_ok()
        }
        DecodedMultikey::Secp256k1(compressed) => {
            use k256::ecdsa::signature::Verifier as _;
            let Ok(vk) = K256VerifyingKey::from_sec1_bytes(compressed) else {
                return false;
            };
            let Ok(sig) = k256::ecdsa::Signature::from_slice(sig_bytes) else {
                return false;
            };
            let norm = sig.normalize_s();
            vk.verify(unsigned_bytes, &norm).is_ok()
        }
        DecodedMultikey::Ed25519(_) => false,
    }
}

/// Parses and structurally validates an ATProto v3 commit without verifying its
/// signature (for historical CARs re-anchored against a fresh signed proof).
pub fn parse_unverified_atproto_v3_commit(
    commit_bytes: &[u8],
    expected_did: &str,
) -> Result<(Cid, String)> {
    let commit: SignedAtprotoCommitV3 = serde_ipld_dagcbor::from_slice(commit_bytes)
        .map_err(|_| AtprotoRepoError::InvalidCommit("malformed ATProto v3 commit"))?;
    if commit.version != 3 {
        return Err(AtprotoRepoError::InvalidCommit(
            "ATProto commit version must be 3",
        ));
    }
    if commit.did != expected_did {
        return Err(AtprotoRepoError::InvalidCommit(
            "ATProto commit DID does not match target DID",
        ));
    }
    if !is_valid_tid(&commit.rev) {
        return Err(AtprotoRepoError::InvalidCommit(
            "ATProto commit rev is not a valid TID",
        ));
    }
    if commit.sig.len() != 64 {
        return Err(AtprotoRepoError::InvalidCommit(
            "ATProto commit signature must be 64 bytes",
        ));
    }
    Ok((commit.data, commit.rev))
}

/// Validates an ATProto v3 commit's structure and checks its signature against
/// `atproto_key`, returning whether the signature matched.
///
/// Callers that support key-rotation re-anchoring can inspect
/// [`InspectedCommit::signature_valid`]; callers requiring an authenticated
/// commit should use [`verify_atproto_v3_commit`] or
/// [`verify_atproto_v3_commit_with_rev`].
pub fn inspect_atproto_v3_commit(
    commit_bytes: &[u8],
    expected_did: &str,
    atproto_key: &DecodedMultikey,
) -> Result<InspectedCommit> {
    let commit: SignedAtprotoCommitV3 = serde_ipld_dagcbor::from_slice(commit_bytes)
        .map_err(|_| AtprotoRepoError::InvalidCommit("malformed ATProto v3 commit"))?;
    if commit.version != 3 {
        return Err(AtprotoRepoError::InvalidCommit(
            "ATProto commit version must be 3",
        ));
    }
    if commit.did != expected_did {
        return Err(AtprotoRepoError::InvalidCommit(
            "ATProto commit DID does not match target DID",
        ));
    }
    if !is_valid_tid(&commit.rev) {
        return Err(AtprotoRepoError::InvalidCommit(
            "ATProto commit rev is not a valid TID",
        ));
    }
    if commit.sig.len() != 64 {
        return Err(AtprotoRepoError::InvalidCommit(
            "ATProto commit signature must be 64 bytes",
        ));
    }
    let unsigned = UnsignedAtprotoCommitV3 {
        did: &commit.did,
        rev: &commit.rev,
        data: commit.data,
        prev: commit.prev,
        version: commit.version,
    };
    let unsigned_bytes = serde_ipld_dagcbor::to_vec(&unsigned)
        .map_err(|_| AtprotoRepoError::InvalidCommit("failed to encode unsigned ATProto commit"))?;
    let signature_valid =
        verify_commit_signature_multikey(atproto_key, &unsigned_bytes, &commit.sig);
    Ok(InspectedCommit {
        data: commit.data,
        rev: commit.rev,
        prev: commit.prev,
        signature_valid,
    })
}

/// Verifies an ATProto v3 commit under `atproto_key`, returning `(mst_root_cid, rev_tid)`.
pub fn verify_atproto_v3_commit_with_rev(
    commit_bytes: &[u8],
    expected_did: &str,
    atproto_key: &DecodedMultikey,
) -> Result<(Cid, String)> {
    let inspected = inspect_atproto_v3_commit(commit_bytes, expected_did, atproto_key)?;
    if !inspected.signature_valid {
        return Err(AtprotoRepoError::InvalidCommitSignature);
    }
    Ok((inspected.data, inspected.rev))
}

/// Verifies an ATProto v3 commit under `atproto_key`, returning the MST root CID.
pub fn verify_atproto_v3_commit(
    commit_bytes: &[u8],
    expected_did: &str,
    atproto_key: &DecodedMultikey,
) -> Result<Cid> {
    verify_atproto_v3_commit_with_rev(commit_bytes, expected_did, atproto_key)
        .map(|(mst_root, _)| mst_root)
}

/// Decodes a single MST node DAG-CBOR block with strict unknown-field rejection.
pub fn decode_mst_node(raw: &[u8]) -> Result<MstNodeData> {
    serde_ipld_dagcbor::from_slice(raw)
        .map_err(|_| AtprotoRepoError::InvalidMst("malformed MST node block"))
}

/// Expands and validates all prefix-compressed keys in an MST node against
/// optional parent lower/upper bounds and the unconditional [`MST_MAX_KEY_BYTES`]
/// (`1_024`-byte) cap.
pub fn bounded_mst_keys(
    node: &MstNodeData,
    lower_bound: Option<&[u8]>,
    upper_bound: Option<&[u8]>,
) -> Result<Vec<Vec<u8>>> {
    let mut keys: Vec<Vec<u8>> = Vec::with_capacity(node.e.len());
    for (idx, entry) in node.e.iter().enumerate() {
        if entry.p.saturating_add(entry.k.len()) > MST_MAX_KEY_BYTES {
            return Err(AtprotoRepoError::InvalidMst(
                "MST record path exceeds 1024-byte repository key limit",
            ));
        }
        if entry.k.is_empty() {
            return Err(AtprotoRepoError::InvalidMst(
                "MST entry key suffix cannot be empty",
            ));
        }
        let full_key = if idx == 0 {
            if entry.p != 0 {
                return Err(AtprotoRepoError::InvalidMst(
                    "first MST entry must have zero prefix length",
                ));
            }
            entry.k.clone()
        } else {
            let prev = &keys[idx - 1];
            if entry.p > prev.len() {
                return Err(AtprotoRepoError::InvalidMst(
                    "MST entry prefix length exceeds previous key",
                ));
            }
            if entry.p < prev.len() && prev[entry.p] == entry.k[0] {
                return Err(AtprotoRepoError::InvalidMst(
                    "non-canonical MST entry prefix length",
                ));
            }
            let suffix_total = entry
                .p
                .checked_add(entry.k.len())
                .ok_or(AtprotoRepoError::InvalidMst("MST key length overflow"))?;
            let mut full = Vec::with_capacity(suffix_total);
            full.extend_from_slice(&prev[..entry.p]);
            full.extend_from_slice(&entry.k);
            if prev.as_slice() >= full.as_slice() {
                return Err(AtprotoRepoError::InvalidMst(
                    "MST entries are not in strict lexicographic order",
                ));
            }
            full
        };
        if core::str::from_utf8(&full_key).is_err() {
            return Err(AtprotoRepoError::InvalidMst(
                "MST entry key is not valid UTF-8",
            ));
        }
        if let Some(lo) = lower_bound
            && full_key.as_slice() <= lo
        {
            return Err(AtprotoRepoError::InvalidMst(
                "MST entry key violates parent lower bound",
            ));
        }
        if let Some(hi) = upper_bound
            && full_key.as_slice() >= hi
        {
            return Err(AtprotoRepoError::InvalidMst(
                "MST entry key violates parent upper bound",
            ));
        }
        keys.push(full_key);
    }

    Ok(keys)
}

fn walk_mst_proof_inner(
    blocks: &HashMap<Cid, Vec<u8>>,
    node_cid: Cid,
    target_key: &[u8],
    lower_bound: Option<&[u8]>,
    upper_bound: Option<&[u8]>,
    visited: &mut HashSet<Cid>,
    depth: usize,
) -> Result<Option<Cid>> {
    if depth > MST_MAX_DEPTH {
        return Err(AtprotoRepoError::InvalidMst(
            "MST proof exceeded maximum depth",
        ));
    }
    if !visited.insert(node_cid) {
        return Err(AtprotoRepoError::InvalidMst("cycle detected in MST proof"));
    }
    let node_bytes = blocks.get(&node_cid).ok_or(AtprotoRepoError::InvalidMst(
        "missing MST node block in CAR proof",
    ))?;
    let node = decode_mst_node(node_bytes)?;
    if depth > 0 && node.e.is_empty() && node.l.is_none() {
        return Err(AtprotoRepoError::InvalidMst(
            "non-root MST node cannot be empty",
        ));
    }

    let keys = bounded_mst_keys(&node, lower_bound, upper_bound)?;
    if keys.is_empty() {
        return match node.l {
            Some(left_cid) => walk_mst_proof_inner(
                blocks,
                left_cid,
                target_key,
                lower_bound,
                upper_bound,
                visited,
                depth + 1,
            ),
            None => Ok(None),
        };
    }

    match keys.binary_search_by(|candidate| candidate.as_slice().cmp(target_key)) {
        Ok(idx) => Ok(Some(node.e[idx].v)),
        Err(0) => match node.l {
            Some(left_cid) => walk_mst_proof_inner(
                blocks,
                left_cid,
                target_key,
                lower_bound,
                Some(keys[0].as_slice()),
                visited,
                depth + 1,
            ),
            None => Ok(None),
        },
        Err(insert_pos) => {
            let idx = insert_pos - 1;
            let next_upper = keys.get(insert_pos).map(Vec::as_slice).or(upper_bound);
            match node.e[idx].t {
                Some(sub_cid) => walk_mst_proof_inner(
                    blocks,
                    sub_cid,
                    target_key,
                    Some(keys[idx].as_slice()),
                    next_upper,
                    visited,
                    depth + 1,
                ),
                None => Ok(None),
            }
        }
    }
}

/// Walks an MST inclusion or exclusion proof for `target_key` starting at `root_cid`.
///
/// Returns `Ok(Some(record_cid))` on verified inclusion, `Ok(None)` on verified
/// exclusion, or `Err(...)` if any MST node is missing, cyclic, malformed,
/// violates parent key bounds, exceeds [`MST_MAX_DEPTH`], or has a key over
/// [`MST_MAX_KEY_BYTES`].
pub fn walk_mst_proof(
    blocks: &HashMap<Cid, Vec<u8>>,
    root_cid: Cid,
    target_key: &[u8],
) -> Result<Option<Cid>> {
    let mut visited = HashSet::new();
    walk_mst_proof_inner(blocks, root_cid, target_key, None, None, &mut visited, 0)
}

fn write_dagcbor_head(out: &mut Vec<u8>, major: u8, val: u64) {
    let tag = major << 5;
    if val < 24 {
        out.push(tag | (val as u8));
    } else if val <= u64::from(u8::MAX) {
        out.push(tag | 24);
        out.push(val as u8);
    } else if val <= u64::from(u16::MAX) {
        out.push(tag | 25);
        out.extend_from_slice(&(val as u16).to_be_bytes());
    } else if val <= u64::from(u32::MAX) {
        out.push(tag | 26);
        out.extend_from_slice(&(val as u32).to_be_bytes());
    } else {
        out.push(tag | 27);
        out.extend_from_slice(&val.to_be_bytes());
    }
}

fn encode_atproto_json_item(value: &Value, out: &mut Vec<u8>, depth: usize) -> Result<()> {
    if depth > JSON_ENCODE_MAX_DEPTH {
        return Err(AtprotoRepoError::InvalidJsonEncode(format!(
            "record nesting depth exceeds {JSON_ENCODE_MAX_DEPTH}"
        )));
    }
    match value {
        Value::Null => out.push(0xf6),
        Value::Bool(false) => out.push(0xf4),
        Value::Bool(true) => out.push(0xf5),
        Value::Number(n) => {
            if let Some(u) = n.as_u64() {
                write_dagcbor_head(out, 0, u);
            } else if let Some(i) = n.as_i64() {
                let mag = (-1i128 - i128::from(i)) as u64;
                write_dagcbor_head(out, 1, mag);
            } else {
                return Err(AtprotoRepoError::InvalidJsonEncode(
                    "floating-point values are forbidden in ATProto DAG-CBOR".into(),
                ));
            }
        }
        Value::String(s) => {
            write_dagcbor_head(out, 3, s.len() as u64);
            out.extend_from_slice(s.as_bytes());
        }
        Value::Array(arr) => {
            write_dagcbor_head(out, 4, arr.len() as u64);
            for item in arr {
                encode_atproto_json_item(item, out, depth + 1)?;
            }
        }
        Value::Object(map) => {
            if map.len() == 1 {
                if let Some(b64_val) = map.get("$bytes") {
                    let Some(b64) = b64_val.as_str() else {
                        return Err(AtprotoRepoError::InvalidJsonEncode(
                            "$bytes value must be a base64 string".into(),
                        ));
                    };
                    let raw = crate::atproto_bytes::decode_base64(b64).map_err(|e| {
                        AtprotoRepoError::InvalidJsonEncode(format!("invalid $bytes base64: {e}"))
                    })?;
                    write_dagcbor_head(out, 2, raw.len() as u64);
                    out.extend_from_slice(&raw);
                    return Ok(());
                }
                if let Some(link_val) = map.get("$link") {
                    let Some(cid_str) = link_val.as_str() else {
                        return Err(AtprotoRepoError::InvalidJsonEncode(
                            "$link value must be a CID string".into(),
                        ));
                    };
                    let parsed: Cid = cid_str.parse().map_err(|e| {
                        AtprotoRepoError::InvalidJsonEncode(format!("invalid $link CID: {e}"))
                    })?;
                    write_dagcbor_head(out, 6, 42);
                    let raw = parsed.to_bytes();
                    write_dagcbor_head(out, 2, (raw.len() + 1) as u64);
                    out.push(0x00);
                    out.extend_from_slice(&raw);
                    return Ok(());
                }
            }
            let mut entries: Vec<(&str, &Value)> =
                map.iter().map(|(k, v)| (k.as_str(), v)).collect();
            entries.sort_by(|(a, _), (b, _)| (a.len(), a.as_bytes()).cmp(&(b.len(), b.as_bytes())));
            write_dagcbor_head(out, 5, entries.len() as u64);
            for (k, v) in entries {
                write_dagcbor_head(out, 3, k.len() as u64);
                out.extend_from_slice(k.as_bytes());
                encode_atproto_json_item(v, out, depth + 1)?;
            }
        }
    }
    Ok(())
}

/// Encodes an ATProto JSON [`Value`] (`$bytes`, `$link`, maps, arrays, integers,
/// strings, booleans, null) into canonical IPLD DAG-CBOR bytes.
///
/// Enforces a 64-level nesting cap, rejects floating-point numbers, and
/// strictly validates `$bytes` and `$link` objects without silent plain-map
/// fallthrough.
pub fn atproto_json_to_canonical_dagcbor(value: &Value) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    encode_atproto_json_item(value, &mut out, 0)?;
    Ok(out)
}

/// Encodes an ATProto JSON record object into canonical IPLD DAG-CBOR bytes,
/// requiring a top-level JSON object and optionally enforcing `max_bytes`.
pub fn atproto_json_record_to_canonical_dagcbor(
    record: &Value,
    max_bytes: Option<usize>,
) -> Result<Vec<u8>> {
    if !record.is_object() {
        return Err(AtprotoRepoError::InvalidJsonEncode(
            "record must be a JSON object".into(),
        ));
    }
    let out = atproto_json_to_canonical_dagcbor(record)?;
    if let Some(limit) = max_bytes
        && (out.is_empty() || out.len() > limit)
    {
        return Err(AtprotoRepoError::InvalidJsonEncode(format!(
            "encoded record exceeds {limit} bytes"
        )));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use k256::ecdsa::SigningKey as K256SigningKey;
    use p256::ecdsa::SigningKey as P256SigningKey;
    use serde_json::json;

    const DID: &str = "did:plc:testrepo00000000000000000";
    const REV: &str = "3lb2zzzzzzzzz";

    fn p256_pair(seed: u8) -> (P256SigningKey, DecodedMultikey) {
        let sk = P256SigningKey::from_slice(&[seed; 32]).unwrap();
        let compressed: [u8; 33] = sk
            .verifying_key()
            .to_sec1_point(true)
            .as_bytes()
            .try_into()
            .unwrap();
        (sk, DecodedMultikey::P256(compressed))
    }

    fn k256_pair(seed: u8) -> (K256SigningKey, DecodedMultikey) {
        let sk = K256SigningKey::from_slice(&[seed; 32]).unwrap();
        let compressed: [u8; 33] = sk
            .verifying_key()
            .to_sec1_point(true)
            .as_bytes()
            .try_into()
            .unwrap();
        (sk, DecodedMultikey::Secp256k1(compressed))
    }

    fn sign_p256(sk: &P256SigningKey, msg: &[u8]) -> Vec<u8> {
        use p256::ecdsa::signature::Signer as _;
        let sig: p256::ecdsa::Signature = sk.sign(msg);
        sig.normalize_s().to_bytes().to_vec()
    }

    fn sign_k256(sk: &K256SigningKey, msg: &[u8]) -> Vec<u8> {
        use k256::ecdsa::signature::Signer as _;
        let sig: k256::ecdsa::Signature = sk.sign(msg);
        sig.normalize_s().to_bytes().to_vec()
    }

    fn build_car(roots: Vec<Cid>, blocks: &[(Cid, Vec<u8>)]) -> Vec<u8> {
        let header_bytes = serde_ipld_dagcbor::to_vec(&CarHeader { version: 1, roots }).unwrap();
        let mut out = Vec::new();
        write_uvarint(&mut out, header_bytes.len() as u64);
        out.extend_from_slice(&header_bytes);
        for (cid, data) in blocks {
            let cid_bytes = cid.to_bytes();
            write_uvarint(&mut out, (cid_bytes.len() + data.len()) as u64);
            out.extend_from_slice(&cid_bytes);
            out.extend_from_slice(data);
        }
        out
    }

    fn build_signed_car_p256(
        sk: &P256SigningKey,
        records: &[(&str, Value)],
    ) -> (Cid, Vec<u8>, HashMap<String, Cid>) {
        let mut encoded_records: Vec<(String, Cid, Vec<u8>)> = records
            .iter()
            .map(|(path, val)| {
                let cbor = atproto_json_to_canonical_dagcbor(val).unwrap();
                let cid = compute_dagcbor_cid(&cbor);
                ((*path).to_owned(), cid, cbor)
            })
            .collect();
        encoded_records.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));

        let mut mst_entries = Vec::new();
        let mut prev: Option<&[u8]> = None;
        for (path, cid, _) in &encoded_records {
            let b = path.as_bytes();
            let p = prev
                .map(|pr| pr.iter().zip(b.iter()).take_while(|(x, y)| x == y).count())
                .unwrap_or(0);
            mst_entries.push(MstEntry {
                p,
                k: b[p..].to_vec(),
                v: *cid,
                t: None,
            });
            prev = Some(b);
        }
        let mst_bytes = serde_ipld_dagcbor::to_vec(&MstNodeData {
            l: None,
            e: mst_entries,
        })
        .unwrap();
        let mst_cid = compute_dagcbor_cid(&mst_bytes);

        let unsigned = UnsignedAtprotoCommitV3 {
            did: DID,
            rev: REV,
            data: mst_cid,
            prev: None,
            version: 3,
        };
        let sig = sign_p256(sk, &serde_ipld_dagcbor::to_vec(&unsigned).unwrap());
        let commit_bytes = serde_ipld_dagcbor::to_vec(&SignedAtprotoCommitV3Encode {
            did: DID,
            rev: REV,
            sig: &sig,
            data: mst_cid,
            prev: None,
            version: 3,
        })
        .unwrap();
        let commit_cid = compute_dagcbor_cid(&commit_bytes);

        let mut blocks = vec![(commit_cid, commit_bytes), (mst_cid, mst_bytes)];
        let mut cids = HashMap::new();
        for (path, cid, cbor) in encoded_records {
            cids.insert(path, cid);
            blocks.push((cid, cbor));
        }
        (commit_cid, build_car(vec![commit_cid], &blocks), cids)
    }

    #[test]
    fn verifies_valid_p256_and_secp256k1_commits_and_mst_inclusion_exclusion() {
        let (p256_sk, p256_vk) = p256_pair(1);
        let rec_path = "blue.catbird.chat.device/11111111-1111-4111-8111-111111111111";
        let rec_json = json!({
            "$type": "blue.catbird.chat.device",
            "signingPublicKey": { "$bytes": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" },
        });
        let (commit_cid, car, cids) = build_signed_car_p256(&p256_sk, &[(rec_path, rec_json)]);

        let (root, blocks) = parse_verified_car_v1(&car, CarLimits::CLIENT).unwrap();
        assert_eq!(root, commit_cid);
        let (mst_root, rev) =
            verify_atproto_v3_commit_with_rev(&blocks[&root], DID, &p256_vk).unwrap();
        assert_eq!(rev, REV);
        assert_eq!(
            walk_mst_proof(&blocks, mst_root, rec_path.as_bytes()).unwrap(),
            Some(cids[rec_path])
        );
        assert_eq!(
            walk_mst_proof(&blocks, mst_root, b"blue.catbird.chat.device/absent").unwrap(),
            None
        );

        // Also verify secp256k1 commit verification via DecodedMultikey::Secp256k1.
        let (k256_sk, k256_vk) = k256_pair(2);
        let unsigned = UnsignedAtprotoCommitV3 {
            did: DID,
            rev: REV,
            data: mst_root,
            prev: None,
            version: 3,
        };
        let sig = sign_k256(&k256_sk, &serde_ipld_dagcbor::to_vec(&unsigned).unwrap());
        let commit_bytes = serde_ipld_dagcbor::to_vec(&SignedAtprotoCommitV3Encode {
            did: DID,
            rev: REV,
            sig: &sig,
            data: mst_root,
            prev: None,
            version: 3,
        })
        .unwrap();
        assert_eq!(
            verify_atproto_v3_commit(&commit_bytes, DID, &k256_vk).unwrap(),
            mst_root
        );
        // Wrong key fails closed.
        assert_eq!(
            verify_atproto_v3_commit(&commit_bytes, DID, &p256_vk),
            Err(AtprotoRepoError::InvalidCommitSignature)
        );
    }

    #[test]
    fn parses_rootless_car_v1_for_get_blocks() {
        let block = atproto_json_to_canonical_dagcbor(&json!({"hello": "world"})).unwrap();
        let cid = compute_dagcbor_cid(&block);
        let car = build_car(vec![], &[(cid, block.clone())]);

        let blocks = parse_verified_car_v1_rootless(&car, CarLimits::CLIENT).unwrap();
        assert_eq!(blocks.len(), 1);
        assert_eq!(blocks[&cid], block);

        // Rooted parser must reject rootless CAR.
        assert!(parse_verified_car_v1(&car, CarLimits::CLIENT).is_err());
    }

    #[test]
    fn rejects_10_byte_overlong_and_non_minimal_varints() {
        // 10-byte varint encoding u64::MAX (valid in 10-byte loop, rejected by 9-byte bound).
        let ten_byte = [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01];
        let mut pos = 0;
        assert!(matches!(
            read_uvarint(&ten_byte, &mut pos),
            Err(AtprotoRepoError::Varint(_))
        ));

        // 9-byte max (0x7f in 9th byte) succeeds.
        let nine_byte = [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f];
        let mut pos = 0;
        assert_eq!(
            read_uvarint(&nine_byte, &mut pos).unwrap(),
            (1u64 << 63) - 1
        );

        // Non-minimal encoding of 1: [0x81, 0x00].
        let mut pos = 0;
        assert!(matches!(
            read_uvarint(&[0x81, 0x00], &mut pos),
            Err(AtprotoRepoError::Varint(_))
        ));
    }

    #[test]
    fn rejects_unknown_fields_in_car_header_commit_and_mst() {
        // 1. Unknown field in CAR header.
        let bad_header = atproto_json_to_canonical_dagcbor(&json!({
            "version": 1,
            "roots": [],
            "extra": true
        }))
        .unwrap();
        let mut car = Vec::new();
        write_uvarint(&mut car, bad_header.len() as u64);
        car.extend_from_slice(&bad_header);
        assert!(parse_verified_car_v1_rootless(&car, CarLimits::CLIENT).is_err());

        // 2. Unknown field in ATProto v3 commit.
        let (sk, vk) = p256_pair(3);
        let dummy_cid =
            compute_dagcbor_cid(&atproto_json_to_canonical_dagcbor(&json!({})).unwrap());
        let bad_commit = atproto_json_to_canonical_dagcbor(&json!({
            "did": DID,
            "rev": REV,
            "version": 3,
            "data": { "$link": dummy_cid.to_string() },
            "prev": null,
            "sig": { "$bytes": base64::Engine::encode(&base64::engine::general_purpose::STANDARD, [0u8; 64]) },
            "extra": 1
        }))
        .unwrap();
        assert!(verify_atproto_v3_commit(&bad_commit, DID, &vk).is_err());
        assert!(parse_unverified_atproto_v3_commit(&bad_commit, DID).is_err());
        let _ = sk;

        // 3. Unknown field in MST node.
        let bad_mst_node = atproto_json_to_canonical_dagcbor(&json!({
            "l": null,
            "e": [],
            "extra": "nope"
        }))
        .unwrap();
        assert!(decode_mst_node(&bad_mst_node).is_err());

        // 4. Unknown field in MST entry.
        let bad_mst_entry = atproto_json_to_canonical_dagcbor(&json!({
            "l": null,
            "e": [{
                "p": 0,
                "k": { "$bytes": base64::Engine::encode(&base64::engine::general_purpose::STANDARD, b"a/b") },
                "v": { "$link": dummy_cid.to_string() },
                "t": null,
                "extra": 42
            }]
        }))
        .unwrap();
        assert!(decode_mst_node(&bad_mst_entry).is_err());
    }

    #[test]
    fn rejects_mst_keys_over_1024_bytes() {
        let dummy_cid =
            compute_dagcbor_cid(&atproto_json_to_canonical_dagcbor(&json!({})).unwrap());
        let ok_node = MstNodeData {
            l: None,
            e: vec![MstEntry {
                p: 0,
                k: vec![b'a'; MST_MAX_KEY_BYTES],
                v: dummy_cid,
                t: None,
            }],
        };
        assert!(bounded_mst_keys(&ok_node, None, None).is_ok());

        let too_long_node = MstNodeData {
            l: None,
            e: vec![MstEntry {
                p: 0,
                k: vec![b'a'; MST_MAX_KEY_BYTES + 1],
                v: dummy_cid,
                t: None,
            }],
        };
        assert!(matches!(
            bounded_mst_keys(&too_long_node, None, None),
            Err(AtprotoRepoError::InvalidMst(_))
        ));
    }

    #[test]
    fn enforces_car_block_limit_presets() {
        let mut blocks = Vec::new();
        for i in 0..513u32 {
            let cbor = atproto_json_to_canonical_dagcbor(&json!({"i": i})).unwrap();
            blocks.push((compute_dagcbor_cid(&cbor), cbor));
        }
        let car = build_car(vec![], &blocks);
        // Server preset caps at 512 blocks -> must fail.
        assert!(parse_verified_car_v1_rootless(&car, CarLimits::server(4 * 1024 * 1024)).is_err());
        // Client preset allows 4,096 blocks -> must succeed.
        assert_eq!(
            parse_verified_car_v1_rootless(&car, CarLimits::CLIENT)
                .unwrap()
                .len(),
            513
        );
    }

    #[test]
    fn json_to_dagcbor_rejects_malformed_bytes_links_floats_and_deep_nesting() {
        // Malformed $bytes (bad base64, excess padding, non-string) must error, never fall through.
        assert!(atproto_json_to_canonical_dagcbor(&json!({ "$bytes": "***" })).is_err());
        assert!(atproto_json_to_canonical_dagcbor(&json!({ "$bytes": "AA===" })).is_err());
        assert!(atproto_json_to_canonical_dagcbor(&json!({ "$bytes": 123 })).is_err());

        // Malformed $link (bad CID, non-string) must error, never fall through.
        assert!(atproto_json_to_canonical_dagcbor(&json!({ "$link": "not-a-cid" })).is_err());
        assert!(atproto_json_to_canonical_dagcbor(&json!({ "$link": 123 })).is_err());

        // Floats must error.
        assert!(atproto_json_to_canonical_dagcbor(&json!({ "x": 1.5 })).is_err());
        assert!(atproto_json_to_canonical_dagcbor(&json!({ "x": 1.0 })).is_err());

        // Nesting depth > 64 must error, depth == 64 must succeed.
        let mut ok_nested = json!(1);
        for _ in 0..64 {
            ok_nested = json!([ok_nested]);
        }
        assert!(atproto_json_to_canonical_dagcbor(&ok_nested).is_ok());

        let too_deep = json!([ok_nested]);
        assert!(atproto_json_to_canonical_dagcbor(&too_deep).is_err());

        // Record size cap and non-object rejection.
        assert!(atproto_json_record_to_canonical_dagcbor(&json!([1, 2]), None).is_err());
        assert!(
            atproto_json_record_to_canonical_dagcbor(&json!({"a": "1234567890"}), Some(4)).is_err()
        );
        let valid = atproto_json_record_to_canonical_dagcbor(
            &json!({
                "b": { "$bytes": "SGVsbG8gV29ybGQ" },
                "n": -42,
                "z": true
            }),
            Some(1024),
        )
        .unwrap();
        verify_canonical_dagcbor(&valid).unwrap();
    }

    #[test]
    fn interoperates_with_atproto_bytes_and_did_multikey() {
        #[derive(Serialize)]
        struct RecordWithBytes {
            #[serde(rename = "$type")]
            lexicon: &'static str,
            #[serde(with = "crate::atproto_bytes")]
            payload: Vec<u8>,
        }

        // JSON emitted by existing `atproto_bytes::serialize` (padded) and unpadded
        // ATProto `$bytes` must encode to identical canonical DAG-CBOR and CID.
        let payload = b"Hello World".to_vec();
        let padded_json = serde_json::to_value(RecordWithBytes {
            lexicon: "blue.catbird.chat.device",
            payload: payload.clone(),
        })
        .unwrap();
        let unpadded_json = json!({
            "$type": "blue.catbird.chat.device",
            "payload": { "$bytes": "SGVsbG8gV29ybGQ" },
        });
        let padded_cbor =
            atproto_json_record_to_canonical_dagcbor(&padded_json, Some(1024)).unwrap();
        let unpadded_cbor =
            atproto_json_record_to_canonical_dagcbor(&unpadded_json, Some(1024)).unwrap();
        assert_eq!(padded_cbor, unpadded_cbor);
        assert_eq!(
            compute_dagcbor_cid(&padded_cbor),
            compute_dagcbor_cid(&unpadded_cbor)
        );
        verify_canonical_dagcbor(&padded_cbor).unwrap();

        // Multikey decoded via `did_multikey::decode_multikey` verifies commits and
        // reports `signature_valid == false` cleanly under key rotation.
        let (sk, DecodedMultikey::P256(compressed)) = p256_pair(7) else {
            unreachable!();
        };
        let mut prefixed = Vec::with_capacity(2 + compressed.len());
        prefixed.extend_from_slice(&[0x80, 0x24]); // P-256 multicodec varint
        prefixed.extend_from_slice(&compressed);
        let multikey_str = multibase::encode(multibase::Base::Base58Btc, &prefixed);
        let decoded_vk = crate::did_multikey::decode_multikey(&multikey_str).unwrap();

        let rec_path = "blue.catbird.chat.device/interop";
        let (commit_cid, car, cids) = build_signed_car_p256(&sk, &[(rec_path, padded_json)]);
        let (root, blocks) = parse_verified_car_v1(&car, CarLimits::CLIENT).unwrap();
        assert_eq!(root, commit_cid);

        let inspected = inspect_atproto_v3_commit(&blocks[&root], DID, &decoded_vk).unwrap();
        assert!(inspected.signature_valid);
        assert_eq!(inspected.rev, REV);
        assert_eq!(
            walk_mst_proof(&blocks, inspected.data, rec_path.as_bytes()).unwrap(),
            Some(cids[rec_path])
        );

        let (_, rotated_vk) = p256_pair(8);
        let rotated = inspect_atproto_v3_commit(&blocks[&root], DID, &rotated_vk).unwrap();
        assert!(!rotated.signature_valid);
        assert_eq!(rotated.data, inspected.data);
        assert_eq!(rotated.rev, REV);
    }
}
