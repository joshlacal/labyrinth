//! Zero-secrets `EpochPublic` header, `membersHash` (`Gate 2` / `Gate 3`), XEdDSA link,
//! and `L-F01` rollback-floor chain verification (`Gate 6`).

use std::cell::RefCell;

use curve25519_dalek::{edwards::EdwardsPoint, montgomery::MontgomeryPoint, scalar::Scalar};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256, Sha512};
use subtle::ConstantTimeEq as _;

use crate::{
    ProtocolError, Result,
    limits::{
        ED25519_PUBKEY_LEN, ED25519_SIG_LEN, EPOCH_HEAD_LEN, HAWK_AUTH_PUBKEY_LEN,
        HAWK_ENC_PUBKEY_LEN, MEMBERS_HASH_LEN, XEDDSA_PUBKEY_LEN, XEDDSA_SIG_LEN,
    },
    transcripts::{
        EPOCH_ATTEST_PREFIX, EPOCH_PREV_SIG_PREFIX, EPOCH_SELF_SIG_PREFIX, MEMBERS_HASH_DOMAIN,
        push_len_prefixed,
    },
};

/// `2^255 - 19`, little-endian.
const P_LE: [u8; 32] = {
    let mut p = [0xffu8; 32];
    p[0] = 0xed;
    p[31] = 0x7f;
    p
};

fn is_reduced_field(x: &[u8; 32]) -> bool {
    for i in (0..32).rev() {
        if x[i] != P_LE[i] {
            return x[i] < P_LE[i];
        }
    }
    false
}

const PK_CACHE_LEN: usize = 16;

type XeddsaCacheEntry = ([u8; 32], EdwardsPoint, [u8; 32]);

struct XeddsaPubCache {
    entries: [Option<XeddsaCacheEntry>; PK_CACHE_LEN],
    next: usize,
}

impl XeddsaPubCache {
    const fn new() -> Self {
        Self {
            entries: [None; PK_CACHE_LEN],
            next: 0,
        }
    }
}

struct Ed25519PubCache {
    entries: [Option<([u8; 32], ed25519_dalek::VerifyingKey)>; PK_CACHE_LEN],
    next: usize,
}

impl Ed25519PubCache {
    const fn new() -> Self {
        Self {
            entries: [None; PK_CACHE_LEN],
            next: 0,
        }
    }
}

std::thread_local! {
    static XEDDSA_PUB_CACHE: RefCell<XeddsaPubCache> = const { RefCell::new(XeddsaPubCache::new()) };
    static ED25519_PUB_CACHE: RefCell<Ed25519PubCache> = const { RefCell::new(Ed25519PubCache::new()) };
}

fn decode_xeddsa_pub(u: &[u8; XEDDSA_PUBKEY_LEN]) -> Result<(EdwardsPoint, [u8; 32])> {
    if !is_reduced_field(u) {
        return Err(ProtocolError::BadPublicKey("XEdDSA u >= p"));
    }
    if let Some(hit) = XEDDSA_PUB_CACHE.with(|c| {
        let cache = c.borrow();
        cache
            .entries
            .iter()
            .flatten()
            .find(|(k, _, _)| k == u)
            .map(|(_, pt, bytes)| (*pt, *bytes))
    }) {
        return Ok(hit);
    }
    let a_point = MontgomeryPoint(*u)
        .to_edwards(0)
        .ok_or(ProtocolError::BadPublicKey("XEdDSA point not on curve"))?;
    if a_point.is_small_order() {
        return Err(ProtocolError::BadPublicKey("XEdDSA small-order key"));
    }
    let a_bytes = a_point.compress().to_bytes();
    XEDDSA_PUB_CACHE.with(|c| {
        let mut cache = c.borrow_mut();
        let idx = cache.next;
        cache.entries[idx] = Some((*u, a_point, a_bytes));
        cache.next = (idx + 1) % PK_CACHE_LEN;
    });
    Ok((a_point, a_bytes))
}

/// Verify an XEdDSA signature under a 32-byte X25519 Montgomery public key `u`.
///
/// Enforces canonical field element `u < p`, non-small-order Edwards point, and
/// canonical scalar `s < q`.
pub fn xeddsa_verify(
    u: &[u8; XEDDSA_PUBKEY_LEN],
    msg: &[u8],
    sig: &[u8; XEDDSA_SIG_LEN],
) -> Result<()> {
    let r_bytes: &[u8; 32] = sig[..32].try_into().expect("32-byte R");
    let s_bytes: [u8; 32] = sig[32..].try_into().expect("32-byte s");

    if !is_reduced_field(u) {
        return Err(ProtocolError::BadPublicKey("XEdDSA u >= p"));
    }
    if s_bytes[31] & 0xe0 != 0 {
        return Err(ProtocolError::BadEpochSignature("XEdDSA s >= 2^253"));
    }
    let s = Option::<Scalar>::from(Scalar::from_canonical_bytes(s_bytes))
        .ok_or(ProtocolError::BadEpochSignature("XEdDSA non-canonical s"))?;
    let (a_point, a_bytes) = decode_xeddsa_pub(u)?;

    let mut h_hasher = Sha512::new();
    h_hasher.update(r_bytes);
    h_hasher.update(a_bytes);
    h_hasher.update(msg);
    let wide: [u8; 64] = h_hasher.finalize().into();
    let h = Scalar::from_bytes_mod_order_wide(&wide);

    let r_check = EdwardsPoint::vartime_double_scalar_mul_basepoint(&-h, &a_point, &s);
    if bool::from(r_check.compress().as_bytes().ct_eq(r_bytes)) {
        Ok(())
    } else {
        Err(ProtocolError::BadEpochSignature(
            "XEdDSA verification failed",
        ))
    }
}

/// Verify an RFC 8032 strict Ed25519 signature.
pub fn ed25519_verify_strict(
    public: &[u8; ED25519_PUBKEY_LEN],
    msg: &[u8],
    sig: &[u8; ED25519_SIG_LEN],
) -> Result<()> {
    let vk = if let Some(cached) = ED25519_PUB_CACHE.with(|c| {
        c.borrow()
            .entries
            .iter()
            .flatten()
            .find(|(k, _)| k == public)
            .map(|(_, vk)| *vk)
    }) {
        cached
    } else {
        let parsed = ed25519_dalek::VerifyingKey::from_bytes(public)
            .map_err(|_| ProtocolError::BadPublicKey("invalid Ed25519 public key"))?;
        ED25519_PUB_CACHE.with(|c| {
            let mut cache = c.borrow_mut();
            let idx = cache.next;
            cache.entries[idx] = Some((*public, parsed));
            cache.next = (idx + 1) % PK_CACHE_LEN;
        });
        parsed
    };
    let sig = ed25519_dalek::Signature::from_bytes(sig);
    vk.verify_strict(msg, &sig)
        .map_err(|_| ProtocolError::BadEpochSignature("Ed25519 attestation failed"))
}

/// Canonical active-member tuple bound into `EpochPublic.membersHash` (`Gate 2` / `Gate 3`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberBinding {
    pub device_key_pub: [u8; XEDDSA_PUBKEY_LEN],
    pub epoch_storage_key_pub: Vec<u8>,
    pub is_virtual: bool,
}

/// Compute `membersHash` (`SHA-256` over canonical sorted active epoch members).
///
/// Rejects empty member sets, non-1,216-byte `HawkEncPublic` keys, and duplicate
/// `device_key_pub` entries.
pub fn compute_members_hash(members: &[MemberBinding]) -> Result<[u8; MEMBERS_HASH_LEN]> {
    if members.is_empty() {
        return Err(ProtocolError::MalformedEpochChain(
            "epoch must have at least one active member",
        ));
    }
    let mut sorted: Vec<&MemberBinding> = members.iter().collect();
    sorted.sort_by_key(|a| a.device_key_pub);
    for pair in sorted.windows(2) {
        if pair[0].device_key_pub == pair[1].device_key_pub {
            return Err(ProtocolError::MalformedEpochChain(
                "duplicate device_key_pub in epoch member set",
            ));
        }
    }

    let mut hasher = Sha256::new();
    hasher.update(MEMBERS_HASH_DOMAIN);
    let count = u32::try_from(sorted.len()).expect("member count fits in u32");
    hasher.update(count.to_be_bytes());
    for m in sorted {
        if m.epoch_storage_key_pub.len() != HAWK_ENC_PUBKEY_LEN {
            return Err(ProtocolError::BadPublicKey(
                "epoch_storage_key_pub must be 1,216-byte HawkEncPublic",
            ));
        }
        hasher.update(m.device_key_pub);
        let len = m.epoch_storage_key_pub.len() as u32;
        hasher.update(len.to_be_bytes());
        hasher.update(&m.epoch_storage_key_pub);
        hasher.update([u8::from(m.is_virtual)]);
    }
    Ok(hasher.finalize().into())
}

#[inline]
fn hash_hex(h: &mut Sha256, bytes: &[u8]) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut buf = [0u8; 256];
    for chunk in bytes.chunks(128) {
        for (i, &b) in chunk.iter().enumerate() {
            buf[2 * i] = HEX[(b >> 4) as usize];
            buf[2 * i + 1] = HEX[(b & 0x0f) as usize];
        }
        h.update(&buf[..chunk.len() * 2]);
    }
}

#[inline]
fn fmt_u64_stack(mut n: u64, buf: &mut [u8; 20]) -> &[u8] {
    if n == 0 {
        buf[19] = b'0';
        return &buf[19..];
    }
    let mut pos = 20;
    while n > 0 {
        pos -= 1;
        buf[pos] = b'0' + (n % 10) as u8;
        n /= 10;
    }
    &buf[pos..]
}

/// Compute `epochHead` (`SPEC §5.3` + `Gate 2`/`Gate 3` `membersHash` binding).
pub fn compute_epoch_head(
    seq: u64,
    auth_pubkey: &[u8; HAWK_AUTH_PUBKEY_LEN],
    encryption_pubkey: &[u8],
    signing_pubkey: &[u8; XEDDSA_PUBKEY_LEN],
    members_hash: &[u8; MEMBERS_HASH_LEN],
    prev_head: Option<&[u8; EPOCH_HEAD_LEN]>,
    did: &str,
) -> [u8; EPOCH_HEAD_LEN] {
    let mut seq_buf = [0u8; 20];
    let seq_bytes = fmt_u64_stack(seq, &mut seq_buf);

    let mut h1 = Sha256::new();
    h1.update(b"epoch_public_data:auth_pubkey=");
    hash_hex(&mut h1, auth_pubkey);
    h1.update(b";encryption_pubkey=");
    hash_hex(&mut h1, encryption_pubkey);
    h1.update(b";epoch_number=");
    h1.update(seq_bytes);
    h1.update(b";members_hash=");
    hash_hex(&mut h1, members_hash);
    h1.update(b";previous_epoch_head=");
    match prev_head {
        Some(ph) => hash_hex(&mut h1, ph),
        None => h1.update(b"null"),
    }
    h1.update(b";signing_pubkey=");
    hash_hex(&mut h1, signing_pubkey);
    h1.update(b";user_did=");
    h1.update(did.as_bytes());
    let epoch_hash: [u8; 32] = h1.finalize().into();

    let mut h2 = Sha256::new();
    h2.update(b"epoch_head:epoch_hash=");
    hash_hex(&mut h2, &epoch_hash);
    h2.update(b";epoch_number=");
    h2.update(seq_bytes);
    h2.update(b";previous_epoch_head=");
    match prev_head {
        Some(ph) => hash_hex(&mut h2, ph),
        None => h2.update(b"null"),
    }
    h2.finalize().into()
}

/// Public epoch header verified by `labyrinth`, `catbird-mls`, and `mls-ds` (`Gate 6`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EpochPublicHeader {
    pub seq: u64,
    pub auth_pubkey: [u8; HAWK_AUTH_PUBKEY_LEN],
    pub encryption_pubkey: Vec<u8>,
    pub signing_pubkey: [u8; XEDDSA_PUBKEY_LEN],
    pub members_hash: [u8; MEMBERS_HASH_LEN],
    pub prev_head: Option<[u8; EPOCH_HEAD_LEN]>,
    pub head: [u8; EPOCH_HEAD_LEN],
    #[serde(with = "bytes64")]
    pub self_sig: [u8; XEDDSA_SIG_LEN],
    #[serde(with = "opt_bytes64")]
    pub prev_sig: Option<[u8; XEDDSA_SIG_LEN]>,
    pub attestation_pubkey: [u8; ED25519_PUBKEY_LEN],
    #[serde(with = "bytes64")]
    pub attestation_sig: [u8; ED25519_SIG_LEN],
}

mod bytes64 {
    use serde::{Deserialize, Deserializer, Serializer, de::Error as _};

    pub fn serialize<S: Serializer>(b: &[u8; 64], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(b)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 64], D::Error> {
        let v: Vec<u8> = Vec::<u8>::deserialize(d)?;
        v.try_into()
            .map_err(|_| D::Error::custom("expected 64-byte signature"))
    }
}

mod opt_bytes64 {
    use serde::{Deserialize, Deserializer, Serializer, de::Error as _};

    pub fn serialize<S: Serializer>(opt: &Option<[u8; 64]>, s: S) -> Result<S::Ok, S::Error> {
        match opt {
            Some(b) => s.serialize_some(&b.as_slice()),
            None => s.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<[u8; 64]>, D::Error> {
        let opt: Option<Vec<u8>> = Option::<Vec<u8>>::deserialize(d)?;
        match opt {
            Some(v) => v
                .try_into()
                .map(Some)
                .map_err(|_| D::Error::custom("expected 64-byte signature")),
            None => Ok(None),
        }
    }
}

impl EpochPublicHeader {
    /// True when this epoch starts a chain (initial epoch 0 or a post-purge
    /// restarted genesis at `restartEpochNumber` with no predecessor).
    pub fn is_genesis(&self) -> bool {
        self.prev_head.is_none() && self.prev_sig.is_none()
    }

    /// Canonical byte serialization for deterministic hashing / transport.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(1536);
        out.extend_from_slice(&self.seq.to_be_bytes());
        out.extend_from_slice(&self.auth_pubkey);
        push_len_prefixed(&mut out, &self.encryption_pubkey);
        out.extend_from_slice(&self.signing_pubkey);
        out.extend_from_slice(&self.members_hash);
        match &self.prev_head {
            Some(ph) => {
                out.push(1);
                out.extend_from_slice(ph);
            }
            None => out.push(0),
        }
        out.extend_from_slice(&self.head);
        out.extend_from_slice(&self.self_sig);
        match &self.prev_sig {
            Some(ps) => {
                out.push(1);
                out.extend_from_slice(ps);
            }
            None => out.push(0),
        }
        out.extend_from_slice(&self.attestation_pubkey);
        out.extend_from_slice(&self.attestation_sig);
        out
    }

    /// Verify this single header and (when `previous` is supplied) its link to `previous`.
    pub fn verify(&self, did: &str, previous: Option<&EpochPublicHeader>) -> Result<()> {
        if self.encryption_pubkey.len() != HAWK_ENC_PUBKEY_LEN {
            return Err(ProtocolError::BadPublicKey(
                "encryption_pubkey must be 1,216-byte HawkEncPublic",
            ));
        }
        let expected_head = compute_epoch_head(
            self.seq,
            &self.auth_pubkey,
            &self.encryption_pubkey,
            &self.signing_pubkey,
            &self.members_hash,
            self.prev_head.as_ref(),
            did,
        );
        if !bool::from(expected_head.ct_eq(&self.head)) {
            return Err(ProtocolError::MalformedEpochChain("epoch head mismatch"));
        }

        let mut self_msg = [0u8; EPOCH_SELF_SIG_PREFIX.len() + EPOCH_HEAD_LEN];
        self_msg[..EPOCH_SELF_SIG_PREFIX.len()].copy_from_slice(EPOCH_SELF_SIG_PREFIX);
        self_msg[EPOCH_SELF_SIG_PREFIX.len()..].copy_from_slice(&self.head);
        xeddsa_verify(&self.signing_pubkey, &self_msg, &self.self_sig)?;

        let attest_len = EPOCH_ATTEST_PREFIX.len() + did.len() + 1 + EPOCH_HEAD_LEN;
        if attest_len <= 512 {
            let mut buf = [0u8; 512];
            let p_len = EPOCH_ATTEST_PREFIX.len();
            buf[..p_len].copy_from_slice(EPOCH_ATTEST_PREFIX.as_bytes());
            buf[p_len..p_len + did.len()].copy_from_slice(did.as_bytes());
            buf[p_len + did.len()] = b':';
            buf[p_len + did.len() + 1..attest_len].copy_from_slice(&self.head);
            ed25519_verify_strict(
                &self.attestation_pubkey,
                &buf[..attest_len],
                &self.attestation_sig,
            )?;
        } else {
            let attest_msg = [
                format!("{EPOCH_ATTEST_PREFIX}{did}:").as_bytes(),
                self.head.as_slice(),
            ]
            .concat();
            ed25519_verify_strict(&self.attestation_pubkey, &attest_msg, &self.attestation_sig)?;
        }

        if self.prev_head.is_some() != self.prev_sig.is_some() {
            return Err(ProtocolError::MalformedEpochChain(
                "prev_head and prev_sig must both be present or both absent",
            ));
        }

        if self.seq == 0 {
            if self.prev_head.is_some() {
                return Err(ProtocolError::MalformedEpochChain(
                    "epoch 0 must not carry prev_head or prev_sig",
                ));
            }
            if previous.is_some() {
                return Err(ProtocolError::MalformedEpochChain(
                    "epoch 0 cannot link to a predecessor",
                ));
            }
            return Ok(());
        }

        if let Some(prev) = previous {
            // [CB-35]: every successor in a chain must carry prev_head and prev_sig.
            let prev_head = self.prev_head.ok_or(ProtocolError::MalformedEpochChain(
                "missing prev_head above epoch 0",
            ))?;
            let prev_sig = self.prev_sig.ok_or(ProtocolError::MalformedEpochChain(
                "missing prev_sig above epoch 0",
            ))?;
            if prev.seq.checked_add(1) != Some(self.seq) || !bool::from(prev.head.ct_eq(&prev_head))
            {
                return Err(ProtocolError::MalformedEpochChain(
                    "epoch chain sequence or prev_head link broken",
                ));
            }
            let mut prev_msg = [0u8; EPOCH_PREV_SIG_PREFIX.len() + EPOCH_HEAD_LEN];
            prev_msg[..EPOCH_PREV_SIG_PREFIX.len()].copy_from_slice(EPOCH_PREV_SIG_PREFIX);
            prev_msg[EPOCH_PREV_SIG_PREFIX.len()..].copy_from_slice(&self.head);
            xeddsa_verify(&prev.signing_pubkey, &prev_msg, &prev_sig)?;
        }
        Ok(())
    }
}

/// Verified `EpochPublic` chain summary returned by [`verify_epoch_public_chain`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedEpochChain {
    pub first_seq: u64,
    pub latest: EpochPublicHeader,
}

/// Verify an ascending slice of `EpochPublicHeader` records for `did` against `floor_seq` (`L-F01`, `Gate 6`).
pub fn verify_epoch_public_chain(
    did: &str,
    chain: &[EpochPublicHeader],
    floor_seq: u64,
) -> Result<VerifiedEpochChain> {
    let first = chain
        .first()
        .ok_or(ProtocolError::MalformedEpochChain("epoch chain is empty"))?;
    first.verify(did, None)?;
    for pair in chain.windows(2) {
        pair[1].verify(did, Some(&pair[0]))?;
    }
    let latest = chain.last().expect("non-empty chain").clone();
    if latest.seq < floor_seq {
        return Err(ProtocolError::EpochRollback {
            latest_seq: latest.seq,
            floor_seq,
        });
    }
    Ok(VerifiedEpochChain {
        first_seq: first.seq,
        latest,
    })
}
