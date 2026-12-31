//! `I13` blinded `archive_commitment` (`HMAC-SHA256`) and ES256 sequencer receipts
//! (`b"catbird-mls-sequencer-receipt-v2\0"`, `{SERVICE_DID}#mls-receipt-N`).

use std::cell::RefCell;
use std::rc::Rc;
use std::sync::OnceLock;

use hmac::{Hmac, KeyInit as _, Mac as _};
use p256::{
    AffinePoint, ProjectivePoint, Scalar, U256,
    ecdsa::{Signature, SigningKey, VerifyingKey, signature::Signer as _},
    elliptic_curve::{Group as _, group::Curve as _, ops::Reduce, point::AffineCoordinates as _},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use subtle::ConstantTimeEq as _;

use crate::{
    ProtocolError, Result,
    limits::{ARCHIVE_COMMITMENT_LEN, ES256_SIG_LEN, FRAME_NONCE_LEN, GROUP_ID_LEN},
    transcripts::{RECEIPT_DOMAIN_V2, RECEIPT_VERIFICATION_FRAGMENT, push_len_prefixed},
};

type HmacSha256 = Hmac<Sha256>;

/// Compute the blinded `I13` archive commitment:
/// `HMAC-SHA256(key = frame_nonce, data = canonical_payload_bytes)`.
///
/// `frame_nonce` MUST live strictly inside the `MEK`-encrypted or owner-encrypted
/// batch payload so `archive_commitment` remains cryptographically hiding against
/// low-entropy message guessing by `mls-ds` or PDS operators.
pub fn compute_archive_commitment(
    frame_nonce: &[u8; FRAME_NONCE_LEN],
    canonical_payload_bytes: &[u8],
) -> [u8; ARCHIVE_COMMITMENT_LEN] {
    let mut mac = HmacSha256::new_from_slice(frame_nonce).expect("HMAC-SHA256 accepts 32-byte key");
    mac.update(canonical_payload_bytes);
    mac.finalize().into_bytes().into()
}

/// Unsigned payload of a v2 sequencer receipt (`I13`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SequencerReceiptPayload {
    pub sequencer_did: String,
    pub conversation_id: String,
    pub group_id: Vec<u8>,
    pub epoch: u64,
    pub sender_device_did_url: String,
    pub entry_id: String,
    pub archive_commitment: [u8; ARCHIVE_COMMITMENT_LEN],
    pub seq: u64,
    pub issued_at_ms: i64,
}

impl SequencerReceiptPayload {
    /// Split `sender_device_did_url` (`"{sender_did}#{sender_device_id}"`) into `(did, device_id)`.
    pub fn split_sender_device(&self) -> Result<(&str, &str)> {
        let (did, device_id) =
            self.sender_device_did_url
                .split_once('#')
                .ok_or(ProtocolError::MalformedReceipt(
                    "sender_device_did_url must contain '#'",
                ))?;
        if did.is_empty() || device_id.is_empty() || device_id.contains('#') {
            return Err(ProtocolError::MalformedReceipt(
                "sender_device_did_url has empty or duplicate fragment",
            ));
        }
        Ok((did, device_id))
    }

    /// Validate structural invariants before signing or verifying.
    pub fn validate_structure(&self) -> Result<()> {
        if !self.sequencer_did.starts_with("did:web:")
            && !self.sequencer_did.starts_with("did:plc:")
        {
            return Err(ProtocolError::MalformedReceipt(
                "sequencer_did must be did:web or did:plc",
            ));
        }
        if self.sequencer_did.contains('#') {
            return Err(ProtocolError::MalformedReceipt(
                "sequencer_did must be a bare DID without fragment",
            ));
        }
        if self.conversation_id.is_empty() || self.entry_id.is_empty() {
            return Err(ProtocolError::MalformedReceipt(
                "conversation_id and entry_id must be non-empty",
            ));
        }
        if self.group_id.len() != GROUP_ID_LEN {
            return Err(ProtocolError::MalformedReceipt("group_id must be 32 bytes"));
        }
        if self.seq == 0 {
            return Err(ProtocolError::MalformedReceipt("seq must be >= 1"));
        }
        if self.issued_at_ms < 0 {
            return Err(ProtocolError::MalformedReceipt("issued_at_ms must be >= 0"));
        }
        let _ = self.split_sender_device()?;
        Ok(())
    }

    /// Canonical length-prefixed v2 signing transcript under `RECEIPT_DOMAIN_V2`.
    pub fn canonical_signing_bytes(&self, key_id: &str) -> Vec<u8> {
        let mut out = Vec::with_capacity(256);
        out.extend_from_slice(RECEIPT_DOMAIN_V2);
        push_len_prefixed(&mut out, self.sequencer_did.as_bytes());
        push_len_prefixed(&mut out, key_id.as_bytes());
        push_len_prefixed(&mut out, self.conversation_id.as_bytes());
        push_len_prefixed(&mut out, &self.group_id);
        out.extend_from_slice(&self.epoch.to_be_bytes());
        push_len_prefixed(&mut out, self.sender_device_did_url.as_bytes());
        push_len_prefixed(&mut out, self.entry_id.as_bytes());
        out.extend_from_slice(&self.archive_commitment);
        out.extend_from_slice(&self.seq.to_be_bytes());
        out.extend_from_slice(&self.issued_at_ms.to_be_bytes());
        out
    }

    /// SHA-256 digest of [`Self::canonical_signing_bytes`] computed without heap allocation.
    fn signing_digest(&self, key_id: &str) -> p256::FieldBytes {
        #[inline(always)]
        fn hash_len_prefixed(h: &mut Sha256, bytes: &[u8]) {
            let len = u32::try_from(bytes.len()).expect("transcript field fits in u32");
            h.update(len.to_be_bytes());
            h.update(bytes);
        }
        let mut h = Sha256::new();
        h.update(RECEIPT_DOMAIN_V2);
        hash_len_prefixed(&mut h, self.sequencer_did.as_bytes());
        hash_len_prefixed(&mut h, key_id.as_bytes());
        hash_len_prefixed(&mut h, self.conversation_id.as_bytes());
        hash_len_prefixed(&mut h, &self.group_id);
        h.update(self.epoch.to_be_bytes());
        hash_len_prefixed(&mut h, self.sender_device_did_url.as_bytes());
        hash_len_prefixed(&mut h, self.entry_id.as_bytes());
        h.update(self.archive_commitment);
        h.update(self.seq.to_be_bytes());
        h.update(self.issued_at_ms.to_be_bytes());
        let digest: [u8; 32] = h.finalize().into();
        digest.into()
    }
}

/// Signed v2 ES256 sequencer receipt (`I13`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SignedSequencerReceipt {
    pub payload: SequencerReceiptPayload,
    pub key_id: String,
    #[serde(with = "sig64_serde")]
    pub signature: [u8; ES256_SIG_LEN],
}

mod sig64_serde {
    use serde::{Deserialize, Deserializer, Serializer, de::Error as _};

    pub fn serialize<S: Serializer>(sig: &[u8; 64], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(sig)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 64], D::Error> {
        let v: Vec<u8> = Vec::<u8>::deserialize(d)?;
        v.try_into()
            .map_err(|_| D::Error::custom("ES256 signature must be 64 bytes"))
    }
}

/// First verification method ID `{sequencer_did}#mls-receipt-1`.
///
/// New keys increment the final decimal generation and retain every prior
/// method; a generation is never assigned to different key bytes.
pub fn expected_receipt_key_id(sequencer_did: &str) -> String {
    format!("{sequencer_did}{RECEIPT_VERIFICATION_FRAGMENT}")
}

/// Validate an exact receipt verification method and return its positive,
/// canonical decimal generation.
pub fn receipt_key_generation(sequencer_did: &str, key_id: &str) -> Result<u64> {
    let Some((authority, fragment)) = key_id.split_once('#') else {
        return Err(ProtocolError::ReceiptKeyIdMismatch {
            expected: format!("{sequencer_did}#mls-receipt-<generation>"),
            got: key_id.to_owned(),
        });
    };
    let Some(generation) = fragment.strip_prefix("mls-receipt-") else {
        return Err(ProtocolError::ReceiptKeyIdMismatch {
            expected: format!("{sequencer_did}#mls-receipt-<generation>"),
            got: key_id.to_owned(),
        });
    };
    if authority != sequencer_did
        || generation.is_empty()
        || generation.starts_with('0')
        || !generation.bytes().all(|byte| byte.is_ascii_digit())
    {
        return Err(ProtocolError::ReceiptKeyIdMismatch {
            expected: format!("{sequencer_did}#mls-receipt-<generation>"),
            got: key_id.to_owned(),
        });
    }
    generation
        .parse::<u64>()
        .ok()
        .filter(|generation| *generation > 0)
        .ok_or_else(|| ProtocolError::ReceiptKeyIdMismatch {
            expected: format!("{sequencer_did}#mls-receipt-<generation>"),
            got: key_id.to_owned(),
        })
}

mod sealed {
    pub trait Sealed {}
    impl Sealed for p256::ecdsa::SigningKey {}
    impl Sealed for p256::ecdsa::VerifyingKey {}
    #[cfg(feature = "p256-013-compat")]
    impl Sealed for p256_013::ecdsa::SigningKey {}
    #[cfg(feature = "p256-013-compat")]
    impl Sealed for p256_013::ecdsa::VerifyingKey {}
}

/// Sealed compatibility trait allowing [`sign_sequencer_receipt`] to accept
/// `p256 0.14` (and, when `p256-013-compat` is enabled, `p256 0.13`) ECDSA
/// signing keys during the cross-repo `p256` migration.
pub trait ReceiptSigningKey: sealed::Sealed {
    #[doc(hidden)]
    fn sign_receipt_transcript(&self, transcript: &[u8]) -> [u8; ES256_SIG_LEN];
}

impl ReceiptSigningKey for SigningKey {
    fn sign_receipt_transcript(&self, transcript: &[u8]) -> [u8; ES256_SIG_LEN] {
        let raw_sig: Signature = self.sign(transcript);
        raw_sig.normalize_s().to_bytes().into()
    }
}

#[cfg(feature = "p256-013-compat")]
impl ReceiptSigningKey for p256_013::ecdsa::SigningKey {
    fn sign_receipt_transcript(&self, transcript: &[u8]) -> [u8; ES256_SIG_LEN] {
        let raw_sig: p256_013::ecdsa::Signature =
            p256_013::ecdsa::signature::Signer::sign(self, transcript);
        raw_sig.normalize_s().unwrap_or(raw_sig).to_bytes().into()
    }
}

/// Sealed compatibility trait allowing [`verify_sequencer_receipt`] to accept
/// `p256 0.14` (and, when `p256-013-compat` is enabled, `p256 0.13`) ECDSA
/// verifying keys during the cross-repo `p256` migration.
pub trait ReceiptVerifyingKey: sealed::Sealed {
    #[doc(hidden)]
    fn receipt_sec1_compressed(&self) -> Result<[u8; 33]>;

    #[doc(hidden)]
    fn as_p256_verifying_key(&self) -> Option<&VerifyingKey> {
        None
    }
}

impl ReceiptVerifyingKey for VerifyingKey {
    fn receipt_sec1_compressed(&self) -> Result<[u8; 33]> {
        let encoded = self.to_sec1_point(true);
        encoded
            .as_bytes()
            .try_into()
            .map_err(|_| ProtocolError::BadReceiptSignature)
    }

    fn as_p256_verifying_key(&self) -> Option<&VerifyingKey> {
        Some(self)
    }
}

#[cfg(feature = "p256-013-compat")]
impl ReceiptVerifyingKey for p256_013::ecdsa::VerifyingKey {
    fn receipt_sec1_compressed(&self) -> Result<[u8; 33]> {
        let encoded = self.to_encoded_point(true);
        encoded
            .as_bytes()
            .try_into()
            .map_err(|_| ProtocolError::BadReceiptSignature)
    }
}

/// Sign a `SequencerReceiptPayload` with ES256 (`sig.normalize_s()` low-S canonical).
pub fn sign_sequencer_receipt<K: ReceiptSigningKey + ?Sized>(
    sk: &K,
    key_id: &str,
    payload: &SequencerReceiptPayload,
) -> Result<SignedSequencerReceipt> {
    payload.validate_structure()?;
    receipt_key_generation(&payload.sequencer_did, key_id)?;
    let transcript = payload.canonical_signing_bytes(key_id);
    let sig_bytes = sk.sign_receipt_transcript(&transcript);
    Ok(SignedSequencerReceipt {
        payload: payload.clone(),
        key_id: key_id.to_string(),
        signature: sig_bytes,
    })
}

const P256_CACHE_LEN: usize = 8;

type CombTable = [AffinePoint; 256];

struct P256TableCache {
    entries: [Option<([u8; 33], Rc<CombTable>)>; P256_CACHE_LEN],
    next: usize,
}

impl P256TableCache {
    const fn new() -> Self {
        Self {
            entries: [None, None, None, None, None, None, None, None],
            next: 0,
        }
    }
}

std::thread_local! {
    static P256_Q_CACHE: RefCell<P256TableCache> = const { RefCell::new(P256TableCache::new()) };
}

fn build_comb_table(base: ProjectivePoint) -> Box<CombTable> {
    let mut powers = [ProjectivePoint::IDENTITY; 8];
    powers[0] = base;
    for k in 1..8 {
        let mut p = powers[k - 1];
        for _ in 0..32 {
            p = p.double();
        }
        powers[k] = p;
    }
    let mut proj = vec![ProjectivePoint::IDENTITY; 256];
    for (bit, power) in powers.iter().enumerate() {
        let step = 1usize << bit;
        for j in 0..step {
            proj[step + j] = proj[j] + power;
        }
    }
    let mut aff = Box::new([AffinePoint::IDENTITY; 256]);
    ProjectivePoint::batch_normalize(&proj, &mut *aff);
    aff
}

#[inline]
fn g_comb_table() -> &'static CombTable {
    static G_TABLE: OnceLock<Box<CombTable>> = OnceLock::new();
    G_TABLE.get_or_init(|| build_comb_table(ProjectivePoint::GENERATOR))
}

fn cached_q_table(sec1_compressed: &[u8; 33], pk: Option<&VerifyingKey>) -> Result<Rc<CombTable>> {
    if let Some(hit) = P256_Q_CACHE.with(|c| {
        c.borrow()
            .entries
            .iter()
            .flatten()
            .find(|(k, _)| k == sec1_compressed)
            .map(|(_, tbl)| Rc::clone(tbl))
    }) {
        return Ok(hit);
    }
    let owned_pk;
    let vk = match pk {
        Some(vk) => vk,
        None => {
            owned_pk = VerifyingKey::from_sec1_bytes(sec1_compressed)
                .map_err(|_| ProtocolError::BadReceiptSignature)?;
            &owned_pk
        }
    };
    let tbl: Rc<CombTable> = Rc::from(*build_comb_table(ProjectivePoint::from(vk.as_affine())));
    P256_Q_CACHE.with(|c| {
        let mut cache = c.borrow_mut();
        let idx = cache.next;
        cache.entries[idx] = Some((*sec1_compressed, Rc::clone(&tbl)));
        cache.next = (idx + 1) % P256_CACHE_LEN;
    });
    Ok(tbl)
}

#[inline(always)]
fn comb_index(bytes: &[u8; 32], byte_in_word: usize, bit_in_byte: usize) -> usize {
    debug_assert!(byte_in_word < 4 && bit_in_byte < 8);
    let b0 = ((bytes[31 - byte_in_word] >> bit_in_byte) & 1) as usize;
    let b1 = ((bytes[27 - byte_in_word] >> bit_in_byte) & 1) as usize;
    let b2 = ((bytes[23 - byte_in_word] >> bit_in_byte) & 1) as usize;
    let b3 = ((bytes[19 - byte_in_word] >> bit_in_byte) & 1) as usize;
    let b4 = ((bytes[15 - byte_in_word] >> bit_in_byte) & 1) as usize;
    let b5 = ((bytes[11 - byte_in_word] >> bit_in_byte) & 1) as usize;
    let b6 = ((bytes[7 - byte_in_word] >> bit_in_byte) & 1) as usize;
    let b7 = ((bytes[3 - byte_in_word] >> bit_in_byte) & 1) as usize;
    b0 | (b1 << 1) | (b2 << 2) | (b3 << 3) | (b4 << 4) | (b5 << 5) | (b6 << 6) | (b7 << 7)
}

fn verify_es256_prehashed_comb(
    q_table: &CombTable,
    digest: &p256::FieldBytes,
    sig_bytes: &[u8; ES256_SIG_LEN],
) -> Result<()> {
    let sig = Signature::from_slice(sig_bytes).map_err(|_| ProtocolError::BadReceiptSignature)?;
    let normalized = sig.normalize_s();
    let (r, s) = normalized.split_scalars();
    let s_inv: Scalar =
        Option::from(s.as_ref().invert_vartime()).ok_or(ProtocolError::BadReceiptSignature)?;
    let z = <Scalar as Reduce<U256>>::reduce(&U256::from_be_slice(digest.as_slice()));
    let u1 = z * s_inv;
    let u2 = (*r.as_ref()) * s_inv;
    let u1_bytes: [u8; 32] = u1.to_bytes().into();
    let u2_bytes: [u8; 32] = u2.to_bytes().into();
    let g_table = g_comb_table();

    let mut acc = ProjectivePoint::IDENTITY;
    let mut started = false;
    for tooth in (0..32usize).rev() {
        if started {
            acc = acc.double();
        }
        let byte_in_word = tooth >> 3;
        let bit_in_byte = tooth & 7;
        let ig = comb_index(&u1_bytes, byte_in_word, bit_in_byte);
        if ig != 0 {
            if started {
                acc += g_table[ig];
            } else {
                acc = ProjectivePoint::from(g_table[ig]);
                started = true;
            }
        }
        let iq = comb_index(&u2_bytes, byte_in_word, bit_in_byte);
        if iq != 0 {
            if started {
                acc += q_table[iq];
            } else {
                acc = ProjectivePoint::from(q_table[iq]);
                started = true;
            }
        }
    }
    if !started || bool::from(acc.to_affine().is_identity()) {
        return Err(ProtocolError::BadReceiptSignature);
    }
    let x_reduced =
        <Scalar as Reduce<U256>>::reduce(&U256::from_be_slice(acc.to_affine().x().as_slice()));
    if x_reduced == *r.as_ref() {
        Ok(())
    } else {
        Err(ProtocolError::BadReceiptSignature)
    }
}

fn validate_receipt_envelope(
    expected_sequencer_did: &str,
    receipt: &SignedSequencerReceipt,
) -> Result<()> {
    receipt.payload.validate_structure()?;
    if receipt.payload.sequencer_did != expected_sequencer_did {
        return Err(ProtocolError::ReceiptAuthorityMismatch {
            expected: expected_sequencer_did.to_string(),
            got: receipt.payload.sequencer_did.clone(),
        });
    }
    receipt_key_generation(expected_sequencer_did, &receipt.key_id)?;
    Ok(())
}

/// Verify a `SignedSequencerReceipt` against `expected_sequencer_did` and the
/// exact P-256 verification method named by `receipt.key_id`.
pub fn verify_sequencer_receipt<K: ReceiptVerifyingKey + ?Sized>(
    pk: &K,
    expected_sequencer_did: &str,
    receipt: &SignedSequencerReceipt,
) -> Result<()> {
    validate_receipt_envelope(expected_sequencer_did, receipt)?;
    let sec1 = pk.receipt_sec1_compressed()?;
    let q_table = cached_q_table(&sec1, pk.as_p256_verifying_key())?;
    let digest = receipt.payload.signing_digest(&receipt.key_id);
    verify_es256_prehashed_comb(&q_table, &digest, &receipt.signature)
}

/// Verify a `SignedSequencerReceipt` using a SEC1-encoded P-256 public key.
pub fn verify_sequencer_receipt_sec1(
    public_key_sec1: &[u8],
    expected_sequencer_did: &str,
    receipt: &SignedSequencerReceipt,
) -> Result<()> {
    if let Ok(compressed) = <&[u8; 33]>::try_from(public_key_sec1) {
        let q_table = cached_q_table(compressed, None)?;
        validate_receipt_envelope(expected_sequencer_did, receipt)?;
        let digest = receipt.payload.signing_digest(&receipt.key_id);
        return verify_es256_prehashed_comb(&q_table, &digest, &receipt.signature);
    }
    let pk = VerifyingKey::from_sec1_bytes(public_key_sec1)
        .map_err(|_| ProtocolError::BadReceiptSignature)?;
    verify_sequencer_receipt(&pk, expected_sequencer_did, receipt)
}

/// Verify that a decrypted `(frame_nonce, canonical_payload_bytes)` pair matches
/// `receipt.payload.archive_commitment` in constant time (`Gate 1` / `I13`).
pub fn verify_archived_item_commitment(
    receipt: &SignedSequencerReceipt,
    frame_nonce: &[u8; FRAME_NONCE_LEN],
    canonical_payload_bytes: &[u8],
) -> Result<()> {
    let computed = compute_archive_commitment(frame_nonce, canonical_payload_bytes);
    if bool::from(computed.ct_eq(&receipt.payload.archive_commitment)) {
        Ok(())
    } else {
        Err(ProtocolError::ReceiptCommitmentMismatch)
    }
}

#[cfg(all(test, feature = "p256-013-compat"))]
mod p256_compat_tests {
    use super::*;

    #[test]
    fn p256_013_and_014_keys_interoperate_in_receipt_sign_and_verify() {
        let raw_sk = [0x42u8; 32];
        let sk_14 = SigningKey::from_bytes((&raw_sk).into()).unwrap();
        let vk_14 = *sk_14.verifying_key();
        let sk_13 = p256_013::ecdsa::SigningKey::from_bytes((&raw_sk).into()).unwrap();
        let vk_13 = *sk_13.verifying_key();

        let ds = "did:web:ds.catbird.example";
        let kid = expected_receipt_key_id(ds);
        let payload = SequencerReceiptPayload {
            sequencer_did: ds.to_owned(),
            conversation_id: "conv-compat".to_owned(),
            group_id: vec![0xab; GROUP_ID_LEN],
            epoch: 7,
            sender_device_did_url: "did:plc:alice#dev1".to_owned(),
            entry_id: "entry-1".to_owned(),
            archive_commitment: compute_archive_commitment(&[0x11; FRAME_NONCE_LEN], b"payload"),
            seq: 1,
            issued_at_ms: 1_700_000_000_000,
        };

        let signed_13 = sign_sequencer_receipt(&sk_13, &kid, &payload).unwrap();
        let signed_14 = sign_sequencer_receipt(&sk_14, &kid, &payload).unwrap();
        assert_eq!(signed_13.signature, signed_14.signature);

        verify_sequencer_receipt(&vk_14, ds, &signed_13).unwrap();
        verify_sequencer_receipt(&vk_13, ds, &signed_14).unwrap();
        verify_sequencer_receipt(&vk_13, ds, &signed_13).unwrap();
        verify_sequencer_receipt(&vk_14, ds, &signed_14).unwrap();
    }
}

// ---------------------------------------------------------------------------
// Additive algorithm-agile I13 `#mls-receipt-N` support (ES256 / ES384 / ML-DSA-65)
// ---------------------------------------------------------------------------

/// Multicodec varint prefix for compressed P-256 (`0x1200`).
pub const P256_MULTICODEC_PREFIX: [u8; 2] = [0x80, 0x24];
/// Multicodec varint prefix for compressed P-384 (`0x1201`).
pub const P384_MULTICODEC_PREFIX: [u8; 2] = [0x81, 0x24];
/// Provisional multicodec varint prefix for ML-DSA-65 (`0x1211`, see `docs/DECISIONS.md`).
pub const ML_DSA_65_MULTICODEC_PREFIX: [u8; 2] = [0x91, 0x24];

/// Supported I13 `#mls-receipt-N` signature algorithms.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ReceiptKeyAlgorithm {
    /// ECDSA over P-256 with SHA-256 (`0x1200`, 33B SEC1 key, 64B low-S sig).
    Es256,
    /// ECDSA over P-384 with SHA-384 (`0x1201`, 49B SEC1 key, 96B low-S sig).
    Es384,
    /// FIPS 204 ML-DSA-65 (provisional `0x1211`, 1,952B key, 3,309B sig, empty context).
    MlDsa65,
}

impl ReceiptKeyAlgorithm {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Es256 => "ES256",
            Self::Es384 => "ES384",
            Self::MlDsa65 => "ML-DSA-65",
        }
    }

    pub fn from_alg_str(s: &str) -> Result<Self> {
        match s {
            "ES256" => Ok(Self::Es256),
            "ES384" => Ok(Self::Es384),
            "ML-DSA-65" => Ok(Self::MlDsa65),
            _ => Err(ProtocolError::MalformedReceipt(
                "unsupported receipt algorithm; expected ES256, ES384, or ML-DSA-65",
            )),
        }
    }

    pub const fn multicodec_prefix(self) -> [u8; 2] {
        match self {
            Self::Es256 => P256_MULTICODEC_PREFIX,
            Self::Es384 => P384_MULTICODEC_PREFIX,
            Self::MlDsa65 => ML_DSA_65_MULTICODEC_PREFIX,
        }
    }
}

/// Algorithm-agile verifying key for `#mls-receipt-N` receipts.
#[derive(Clone, Debug)]
pub enum AgileReceiptVerifyingKey {
    P256(VerifyingKey),
    P384(p384::ecdsa::VerifyingKey),
    MlDsa65(Box<ml_dsa::VerifyingKey<ml_dsa::MlDsa65>>),
}

impl AgileReceiptVerifyingKey {
    pub const fn algorithm(&self) -> ReceiptKeyAlgorithm {
        match self {
            Self::P256(_) => ReceiptKeyAlgorithm::Es256,
            Self::P384(_) => ReceiptKeyAlgorithm::Es384,
            Self::MlDsa65(_) => ReceiptKeyAlgorithm::MlDsa65,
        }
    }

    /// Parse raw key bytes according to an explicit algorithm label (`"ES256"`, `"ES384"`, `"ML-DSA-65"`).
    pub fn from_alg_and_bytes(alg: &str, bytes: &[u8]) -> Result<Self> {
        match ReceiptKeyAlgorithm::from_alg_str(alg)? {
            ReceiptKeyAlgorithm::Es256 => VerifyingKey::from_sec1_bytes(bytes)
                .map(Self::P256)
                .map_err(|_| {
                    ProtocolError::BadPublicKey("invalid P-256 SEC1 sequencer receipt public key")
                }),
            ReceiptKeyAlgorithm::Es384 => p384::ecdsa::VerifyingKey::from_sec1_bytes(bytes)
                .map(Self::P384)
                .map_err(|_| {
                    ProtocolError::BadPublicKey("invalid P-384 SEC1 sequencer receipt public key")
                }),
            ReceiptKeyAlgorithm::MlDsa65 => {
                let enc: ml_dsa::EncodedVerifyingKey<ml_dsa::MlDsa65> =
                    bytes.try_into().map_err(|_| {
                        ProtocolError::BadPublicKey(
                            "invalid ML-DSA-65 sequencer receipt public key length",
                        )
                    })?;
                Ok(Self::MlDsa65(Box::new(ml_dsa::VerifyingKey::decode(&enc))))
            }
        }
    }

    /// Parse a multicodec-prefixed public key (`[0x80, 0x24]` + 33B P-256,
    /// `[0x81, 0x24]` + 49B P-384, or `[0x91, 0x24]` + 1,952B ML-DSA-65).
    pub fn from_multikey_bytes(raw: &[u8]) -> Result<Self> {
        if let Some(body) = raw.strip_prefix(&P256_MULTICODEC_PREFIX) {
            if body.len() != 33 {
                return Err(ProtocolError::BadPublicKey(
                    "P-256 multikey must be 2 + 33 bytes",
                ));
            }
            return Self::from_alg_and_bytes("ES256", body);
        }
        if let Some(body) = raw.strip_prefix(&P384_MULTICODEC_PREFIX) {
            if body.len() != 49 {
                return Err(ProtocolError::BadPublicKey(
                    "P-384 multikey must be 2 + 49 bytes",
                ));
            }
            return Self::from_alg_and_bytes("ES384", body);
        }
        if let Some(body) = raw.strip_prefix(&ML_DSA_65_MULTICODEC_PREFIX) {
            if body.len() != 1952 {
                return Err(ProtocolError::BadPublicKey(
                    "ML-DSA-65 multikey must be 2 + 1952 bytes",
                ));
            }
            return Self::from_alg_and_bytes("ML-DSA-65", body);
        }
        Err(ProtocolError::BadPublicKey(
            "unsupported receipt multicodec prefix",
        ))
    }

    /// Verify `signature` over raw canonical transcript `message`.
    /// ECDSA algorithms enforce low-S normalization; ML-DSA-65 uses empty context `&[]`.
    pub fn verify_bytes(&self, message: &[u8], signature: &[u8]) -> Result<()> {
        match self {
            Self::P256(vk) => {
                use p256::ecdsa::signature::Verifier as _;
                if signature.len() != ES256_SIG_LEN {
                    return Err(ProtocolError::BadReceiptSignature);
                }
                let sig =
                    Signature::from_slice(signature).map_err(|_| ProtocolError::BadReceiptSignature)?;
                let sig = sig.normalize_s();
                vk.verify(message, &sig)
                    .map_err(|_| ProtocolError::BadReceiptSignature)
            }
            Self::P384(vk) => {
                use p384::ecdsa::signature::Verifier as _;
                if signature.len() != crate::limits::ES384_SIG_LEN {
                    return Err(ProtocolError::BadReceiptSignature);
                }
                let sig = p384::ecdsa::Signature::from_slice(signature)
                    .map_err(|_| ProtocolError::BadReceiptSignature)?;
                let sig = sig.normalize_s();
                vk.verify(message, &sig)
                    .map_err(|_| ProtocolError::BadReceiptSignature)
            }
            Self::MlDsa65(vk) => {
                if signature.len() != crate::limits::ML_DSA_65_SIG_LEN {
                    return Err(ProtocolError::BadReceiptSignature);
                }
                let enc: ml_dsa::EncodedSignature<ml_dsa::MlDsa65> =
                    signature.try_into().map_err(|_| ProtocolError::BadReceiptSignature)?;
                let sig = ml_dsa::Signature::decode(&enc)
                    .ok_or(ProtocolError::BadReceiptSignature)?;
                if vk.verify_with_context(message, &[], &sig) {
                    Ok(())
                } else {
                    Err(ProtocolError::BadReceiptSignature)
                }
            }
        }
    }
}

/// Algorithm-agile v2 sequencer receipt (`I13`) carrying a variable-width signature.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct AgileSequencerReceipt {
    pub payload: SequencerReceiptPayload,
    pub key_id: String,
    #[serde(with = "serde_bytes_vec")]
    pub signature: Vec<u8>,
}

mod serde_bytes_vec {
    use serde::{Deserialize, Deserializer, Serializer};
    pub fn serialize<S: Serializer>(v: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(v)
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        Vec::<u8>::deserialize(d)
    }
}

impl From<SignedSequencerReceipt> for AgileSequencerReceipt {
    fn from(r: SignedSequencerReceipt) -> Self {
        Self {
            payload: r.payload,
            key_id: r.key_id,
            signature: r.signature.to_vec(),
        }
    }
}

/// Verify an [`AgileSequencerReceipt`] against `expected_sequencer_did` and `pk`.
pub fn verify_agile_sequencer_receipt(
    pk: &AgileReceiptVerifyingKey,
    expected_sequencer_did: &str,
    receipt: &AgileSequencerReceipt,
) -> Result<()> {
    receipt.payload.validate_structure()?;
    if receipt.payload.sequencer_did != expected_sequencer_did {
        return Err(ProtocolError::ReceiptAuthorityMismatch {
            expected: expected_sequencer_did.to_string(),
            got: receipt.payload.sequencer_did.clone(),
        });
    }
    receipt_key_generation(expected_sequencer_did, &receipt.key_id)?;
    let transcript = receipt.payload.canonical_signing_bytes(&receipt.key_id);
    pk.verify_bytes(&transcript, &receipt.signature)
}

/// Sign an [`AgileSequencerReceipt`] using a P-384 ES384 key (low-S, SHA-384).
pub fn sign_sequencer_receipt_p384(
    sk: &p384::ecdsa::SigningKey,
    key_id: &str,
    payload: &SequencerReceiptPayload,
) -> Result<AgileSequencerReceipt> {
    use p384::ecdsa::signature::Signer as _;
    payload.validate_structure()?;
    receipt_key_generation(&payload.sequencer_did, key_id)?;
    let transcript = payload.canonical_signing_bytes(key_id);
    let sig: p384::ecdsa::Signature = sk.sign(&transcript);
    Ok(AgileSequencerReceipt {
        payload: payload.clone(),
        key_id: key_id.to_owned(),
        signature: sig.normalize_s().to_bytes().to_vec(),
    })
}

/// Sign an [`AgileSequencerReceipt`] using a FIPS 204 ML-DSA-65 key (deterministic, empty context).
pub fn sign_sequencer_receipt_ml_dsa_65(
    sk: &ml_dsa::SigningKey<ml_dsa::MlDsa65>,
    key_id: &str,
    payload: &SequencerReceiptPayload,
) -> Result<AgileSequencerReceipt> {
    use ml_dsa::signature::Signer as _;
    payload.validate_structure()?;
    receipt_key_generation(&payload.sequencer_did, key_id)?;
    let transcript = payload.canonical_signing_bytes(key_id);
    let sig = sk.sign(&transcript);
    Ok(AgileSequencerReceipt {
        payload: payload.clone(),
        key_id: key_id.to_owned(),
        signature: sig.encode().to_vec(),
    })
}

#[cfg(test)]
mod agile_receipt_tests {
    use super::*;

    fn sample_payload(ds: &str) -> SequencerReceiptPayload {
        SequencerReceiptPayload {
            sequencer_did: ds.to_owned(),
            conversation_id: "conv-agile".to_owned(),
            group_id: vec![0xcd; GROUP_ID_LEN],
            epoch: 3,
            sender_device_did_url: "did:plc:alice#dev1".to_owned(),
            entry_id: "entry-9".to_owned(),
            archive_commitment: compute_archive_commitment(&[0x22; FRAME_NONCE_LEN], b"agile"),
            seq: 2,
            issued_at_ms: 1_700_000_000_000,
        }
    }

    #[test]
    fn agile_es256_es384_ml_dsa_65_roundtrip_and_mismatch_rejection() {
        let ds = "did:web:ds.catbird.example";
        let payload = sample_payload(ds);

        // ES256
        let sk256 = SigningKey::from_bytes((&[0x11u8; 32]).into()).unwrap();
        let vk256_sec1 = sk256.verifying_key().to_sec1_point(true);
        let r256: AgileSequencerReceipt =
            sign_sequencer_receipt(&sk256, &format!("{ds}#mls-receipt-1"), &payload)
                .unwrap()
                .into();
        let mut mk256 = P256_MULTICODEC_PREFIX.to_vec();
        mk256.extend_from_slice(vk256_sec1.as_bytes());
        let ak256 = AgileReceiptVerifyingKey::from_multikey_bytes(&mk256).unwrap();
        assert_eq!(ak256.algorithm(), ReceiptKeyAlgorithm::Es256);
        verify_agile_sequencer_receipt(&ak256, ds, &r256).unwrap();

        // ES384
        let sk384 = p384::ecdsa::SigningKey::from_bytes((&[0x33u8; 48]).into()).unwrap();
        let vk384_sec1 = sk384.verifying_key().to_sec1_point(true);
        let r384 = sign_sequencer_receipt_p384(&sk384, &format!("{ds}#mls-receipt-2"), &payload)
            .unwrap();
        assert_eq!(r384.signature.len(), crate::limits::ES384_SIG_LEN);
        let mut mk384 = P384_MULTICODEC_PREFIX.to_vec();
        mk384.extend_from_slice(vk384_sec1.as_bytes());
        let ak384 = AgileReceiptVerifyingKey::from_multikey_bytes(&mk384).unwrap();
        assert_eq!(ak384.algorithm(), ReceiptKeyAlgorithm::Es384);
        verify_agile_sequencer_receipt(&ak384, ds, &r384).unwrap();

        // ML-DSA-65
        use ml_dsa::Keypair as _;
        let seed: ml_dsa::B32 = [0x55u8; 32].into();
        let sk_pq = ml_dsa::SigningKey::<ml_dsa::MlDsa65>::from_seed(&seed);
        let vk_pq = sk_pq.verifying_key();
        let r_pq =
            sign_sequencer_receipt_ml_dsa_65(&sk_pq, &format!("{ds}#mls-receipt-3"), &payload)
                .unwrap();
        assert_eq!(r_pq.signature.len(), crate::limits::ML_DSA_65_SIG_LEN);
        let mut mk_pq = ML_DSA_65_MULTICODEC_PREFIX.to_vec();
        mk_pq.extend_from_slice(vk_pq.encode().as_slice());
        let ak_pq = AgileReceiptVerifyingKey::from_multikey_bytes(&mk_pq).unwrap();
        assert_eq!(ak_pq.algorithm(), ReceiptKeyAlgorithm::MlDsa65);
        verify_agile_sequencer_receipt(&ak_pq, ds, &r_pq).unwrap();

        // Cross-algorithm mismatches must fail closed
        assert!(verify_agile_sequencer_receipt(&ak256, ds, &r384).is_err());
        assert!(verify_agile_sequencer_receipt(&ak384, ds, &r_pq).is_err());
        assert!(verify_agile_sequencer_receipt(&ak_pq, ds, &r256).is_err());
        assert!(AgileReceiptVerifyingKey::from_multikey_bytes(&[0x99, 0x24, 0x01]).is_err());
    }
}
