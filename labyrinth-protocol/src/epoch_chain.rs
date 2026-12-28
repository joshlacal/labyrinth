//! Zero-secrets `EpochPublic` header, `membersHash` (`Gate 2` / `Gate 3`), XEdDSA link,
//! and `L-F01` rollback-floor chain verification (`Gate 6`).

use std::cell::RefCell;

use curve25519_dalek::{
    edwards::EdwardsPoint,
    montgomery::MontgomeryPoint,
    scalar::{Scalar, clamp_integer},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256, Sha512};
use subtle::ConstantTimeEq as _;
use zeroize::Zeroize as _;

use crate::{
    ProtocolError, Result,
    limits::{
        ED25519_PUBKEY_LEN, ED25519_SIG_LEN, EPOCH_HEAD_LEN, HAWK_AUTH_PUBKEY_LEN,
        HAWK_ENC_PUBKEY_LEN, MEMBERS_HASH_LEN, XEDDSA_PUBKEY_LEN, XEDDSA_SIG_LEN,
    },
    transcripts::{
        EPOCH_ATTEST_PREFIX, EPOCH_PREV_SIG_PREFIX, EPOCH_PROMOTE_SIG_PREFIX,
        EPOCH_SELF_SIG_PREFIX, MEMBERS_HASH_DOMAIN, push_len_prefixed,
    },
};

/// Signal XEdDSA `hash_1` prefix: `2^256 - 1 - 1` little-endian = `0xFE || 0xFF^31`.
const XEDDSA_HASH1_PREFIX: [u8; 32] = {
    let mut b = [0xffu8; 32];
    b[0] = 0xfe;
    b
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

/// Derive the 32-byte X25519 Montgomery public key `u` corresponding to an XEdDSA private scalar.
pub fn xeddsa_public_from_secret(sk: &[u8; 32]) -> [u8; XEDDSA_PUBKEY_LEN] {
    let mut clamped = clamp_integer(*sk);
    let mut a = Scalar::from_bytes_mod_order(clamped);
    clamped.zeroize();
    let u = EdwardsPoint::mul_base(&a).to_montgomery().to_bytes();
    a.zeroize();
    u
}

/// Sign `msg` with XEdDSA (Signal XEdDSA rev. 1) using caller-supplied 64-byte randomness `z`.
pub fn xeddsa_sign_with_z(sk: &[u8; 32], msg: &[u8], z: &[u8; 64]) -> [u8; XEDDSA_SIG_LEN] {
    let mut clamped = clamp_integer(*sk);
    let mut a = Scalar::from_bytes_mod_order(clamped);
    clamped.zeroize();
    let e = EdwardsPoint::mul_base(&a);
    let mut a_bytes = e.compress().to_bytes();
    if (a_bytes[31] >> 7) == 1 {
        a = -a;
        a_bytes[31] &= 0x7f;
    }

    let mut h1 = Sha512::new();
    h1.update(XEDDSA_HASH1_PREFIX);
    h1.update(a.as_bytes());
    h1.update(msg);
    h1.update(z);
    let mut wide: [u8; 64] = h1.finalize().into();
    let mut r = Scalar::from_bytes_mod_order_wide(&wide);
    wide.zeroize();

    let r_bytes = EdwardsPoint::mul_base(&r).compress().to_bytes();
    let mut h_hasher = Sha512::new();
    h_hasher.update(r_bytes);
    h_hasher.update(a_bytes);
    h_hasher.update(msg);
    let mut h_wide: [u8; 64] = h_hasher.finalize().into();
    let h = Scalar::from_bytes_mod_order_wide(&h_wide);
    h_wide.zeroize();

    let mut s = r + h * a;
    r.zeroize();
    a.zeroize();

    let mut sig = [0u8; XEDDSA_SIG_LEN];
    sig[..32].copy_from_slice(&r_bytes);
    sig[32..].copy_from_slice(s.as_bytes());
    s.zeroize();
    sig
}

/// Sign `msg` with XEdDSA using 64 fresh CSPRNG bytes.
pub fn xeddsa_sign(sk: &[u8; 32], msg: &[u8]) -> Result<[u8; XEDDSA_SIG_LEN]> {
    let mut z = [0u8; 64];
    getrandom::fill(&mut z).map_err(|_| ProtocolError::RngFailure)?;
    let sig = xeddsa_sign_with_z(sk, msg, &z);
    z.zeroize();
    Ok(sig)
}

/// Canonical `PARTRIDGE-PROMOTE-V1:` byte transcript binding
/// `(did, device_id, caller_signing_key, head)` for `publishEpochHead` promotion
/// and peer `recoveryChainProof` leaf-recovery admission.
///
/// Format:
/// `b"PARTRIDGE-PROMOTE-V1:" || did || b":" || device_id || b":" || caller_signing_key(32) || head(32)`
pub fn promotion_sig_message(
    did: &str,
    device_id: &str,
    caller_signing_key: &[u8; ED25519_PUBKEY_LEN],
    head: &[u8; EPOCH_HEAD_LEN],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        EPOCH_PROMOTE_SIG_PREFIX.len()
            + did.len()
            + 1
            + device_id.len()
            + 1
            + ED25519_PUBKEY_LEN
            + EPOCH_HEAD_LEN,
    );
    out.extend_from_slice(EPOCH_PROMOTE_SIG_PREFIX);
    out.extend_from_slice(did.as_bytes());
    out.push(b':');
    out.extend_from_slice(device_id.as_bytes());
    out.push(b':');
    out.extend_from_slice(caller_signing_key);
    out.extend_from_slice(head);
    out
}

fn validate_promotion_inputs(did: &str, device_id: &str) -> Result<()> {
    if did.is_empty() || !did.starts_with("did:") || did.contains('#') {
        return Err(ProtocolError::BadPromotionSignature("invalid did"));
    }
    if device_id.is_empty() || device_id.contains(':') || device_id.contains('#') {
        return Err(ProtocolError::BadPromotionSignature("invalid device_id"));
    }
    Ok(())
}

/// Sign the canonical `PARTRIDGE-PROMOTE-V1:` transcript under `epoch_signing_secret`
/// (either the predecessor epoch's signing secret or the new epoch's signing secret),
/// using 64 fresh CSPRNG bytes.
pub fn sign_promotion_sig(
    epoch_signing_secret: &[u8; 32],
    did: &str,
    device_id: &str,
    caller_signing_key: &[u8; ED25519_PUBKEY_LEN],
    head: &[u8; EPOCH_HEAD_LEN],
) -> Result<[u8; XEDDSA_SIG_LEN]> {
    let mut z = [0u8; 64];
    getrandom::fill(&mut z).map_err(|_| ProtocolError::RngFailure)?;
    let sig = sign_promotion_sig_with_z(
        epoch_signing_secret,
        did,
        device_id,
        caller_signing_key,
        head,
        &z,
    );
    z.zeroize();
    sig
}

/// [`sign_promotion_sig`] with caller-supplied 64-byte XEdDSA randomness `z`, for
/// callers that own their entropy source. `z` must be fresh and secret for every
/// signature; the caller zeroizes it.
pub fn sign_promotion_sig_with_z(
    epoch_signing_secret: &[u8; 32],
    did: &str,
    device_id: &str,
    caller_signing_key: &[u8; ED25519_PUBKEY_LEN],
    head: &[u8; EPOCH_HEAD_LEN],
    z: &[u8; 64],
) -> Result<[u8; XEDDSA_SIG_LEN]> {
    validate_promotion_inputs(did, device_id)?;
    let msg = promotion_sig_message(did, device_id, caller_signing_key, head);
    Ok(xeddsa_sign_with_z(epoch_signing_secret, &msg, z))
}

/// Typed-key variant of [`sign_promotion_sig_with_z`] accepting `x25519_dalek::StaticSecret`
/// and `ed25519_dalek::VerifyingKey` directly across crate boundaries.
pub fn sign_promotion_sig_with_z_typed(
    epoch_signing_secret: &x25519_dalek::StaticSecret,
    did: &str,
    device_id: &str,
    caller_signing_key: &ed25519_dalek::VerifyingKey,
    head: &[u8; EPOCH_HEAD_LEN],
    z: &[u8; 64],
) -> Result<[u8; XEDDSA_SIG_LEN]> {
    let secret = zeroize::Zeroizing::new(epoch_signing_secret.to_bytes());
    sign_promotion_sig_with_z(
        &secret,
        did,
        device_id,
        caller_signing_key.as_bytes(),
        head,
        z,
    )
}

/// Verify a `PARTRIDGE-PROMOTE-V1:` `promotionSig` under either `prev_signing_pubkey`
/// (when provided for a chained epoch) or `epoch_signing_pubkey`.
///
/// Neither private key is disclosed in public `mailboxKeys`, so a hostile PDS or
/// pending device that copies a public `EpochPublic` cannot forge `promotionSig`.
pub fn verify_promotion_sig(
    did: &str,
    device_id: &str,
    caller_signing_key: &[u8; ED25519_PUBKEY_LEN],
    head: &[u8; EPOCH_HEAD_LEN],
    prev_signing_pubkey: Option<&[u8; XEDDSA_PUBKEY_LEN]>,
    epoch_signing_pubkey: &[u8; XEDDSA_PUBKEY_LEN],
    promotion_sig: &[u8; XEDDSA_SIG_LEN],
) -> Result<()> {
    validate_promotion_inputs(did, device_id)?;
    let msg = promotion_sig_message(did, device_id, caller_signing_key, head);
    let ok_prev =
        prev_signing_pubkey.is_some_and(|pk| xeddsa_verify(pk, &msg, promotion_sig).is_ok());
    let ok_cur = xeddsa_verify(epoch_signing_pubkey, &msg, promotion_sig).is_ok();
    if ok_prev || ok_cur {
        Ok(())
    } else {
        Err(ProtocolError::BadPromotionSignature(
            "promotionSig does not verify under prev or current epoch signing key",
        ))
    }
}

/// Typed-key variant of [`verify_promotion_sig`] accepting `ed25519_dalek::VerifyingKey`
/// and `x25519_dalek::PublicKey` directly across crate boundaries.
pub fn verify_promotion_sig_typed(
    did: &str,
    device_id: &str,
    caller_signing_key: &ed25519_dalek::VerifyingKey,
    head: &[u8; EPOCH_HEAD_LEN],
    prev_signing_pubkey: Option<&x25519_dalek::PublicKey>,
    epoch_signing_pubkey: &x25519_dalek::PublicKey,
    promotion_sig: &[u8; XEDDSA_SIG_LEN],
) -> Result<()> {
    verify_promotion_sig(
        did,
        device_id,
        caller_signing_key.as_bytes(),
        head,
        prev_signing_pubkey.map(x25519_dalek::PublicKey::as_bytes),
        epoch_signing_pubkey.as_bytes(),
        promotion_sig,
    )
}

/// Verify a peer `recoveryChainProof` for MLS leaf-recovery `add` admission (`S2b`).
///
/// Enforces:
/// 1. `epoch_chain` verifies cleanly via [`verify_epoch_public_chain`] above `floor_seq`.
/// 2. The latest epoch is strictly chained (`!latest.is_genesis()`), rejecting unproven
///    fresh-start / post-purge restarted genesis chains.
/// 3. When `anchor_head` (e.g. a peer's pinned epoch head for `did`) is supplied, the
///    verified chain cryptographically descends from `anchor_head`.
/// 4. `promotion_sig` verifies under `PARTRIDGE-PROMOTE-V1:` binding
///    `(did, device_id, requester_signing_key, latest.head)` under either the immediate
///    predecessor epoch's signing key (when present in `epoch_chain`) or `latest.signing_pubkey`.
pub fn verify_recovery_chain_proof(
    did: &str,
    device_id: &str,
    requester_signing_key: &[u8; ED25519_PUBKEY_LEN],
    epoch_chain: &[EpochPublicHeader],
    floor_seq: u64,
    anchor_head: Option<&[u8; EPOCH_HEAD_LEN]>,
    promotion_sig: &[u8; XEDDSA_SIG_LEN],
) -> Result<VerifiedEpochChain> {
    let verified = verify_epoch_public_chain(did, epoch_chain, floor_seq)?;
    if verified.latest.is_genesis() {
        return Err(ProtocolError::BadPromotionSignature(
            "recoveryChainProof requires a chained epoch, not a genesis epoch",
        ));
    }
    if anchor_head.is_none() && epoch_chain.len() < 2 {
        return Err(ProtocolError::BadPromotionSignature(
            "unanchored recoveryChainProof requires at least 2 chained epochs",
        ));
    }
    if let Some(anchor) = anchor_head {
        let anchored = epoch_chain.iter().any(|h| bool::from(h.head.ct_eq(anchor)));
        if !anchored {
            return Err(ProtocolError::BadPromotionSignature(
                "epoch chain does not descend from anchored epoch head",
            ));
        }
    }
    let prev_signing_pubkey = epoch_chain
        .len()
        .checked_sub(2)
        .map(|i| &epoch_chain[i].signing_pubkey);
    verify_promotion_sig(
        did,
        device_id,
        requester_signing_key,
        &verified.latest.head,
        prev_signing_pubkey,
        &verified.latest.signing_pubkey,
        promotion_sig,
    )?;
    Ok(verified)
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

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer as _, SigningKey};

    fn make_header(
        did: &str,
        seq: u64,
        sig_sk: &[u8; 32],
        prev: Option<(&EpochPublicHeader, &[u8; 32])>,
        attester: &SigningKey,
    ) -> EpochPublicHeader {
        let auth_pubkey = [0x10u8.wrapping_add(seq as u8); 32];
        let encryption_pubkey = vec![0x20u8.wrapping_add(seq as u8); HAWK_ENC_PUBKEY_LEN];
        let signing_pubkey = xeddsa_public_from_secret(sig_sk);
        let members_hash = [0x30u8.wrapping_add(seq as u8); 32];
        let prev_head = prev.map(|(h, _)| h.head);
        let head = compute_epoch_head(
            seq,
            &auth_pubkey,
            &encryption_pubkey,
            &signing_pubkey,
            &members_hash,
            prev_head.as_ref(),
            did,
        );
        let self_sig = xeddsa_sign(sig_sk, &[EPOCH_SELF_SIG_PREFIX, head.as_slice()].concat())
            .expect("self sig");
        let prev_sig = prev.map(|(_, prev_sk)| {
            xeddsa_sign(prev_sk, &[EPOCH_PREV_SIG_PREFIX, head.as_slice()].concat())
                .expect("prev sig")
        });
        let attest_msg = [
            format!("{EPOCH_ATTEST_PREFIX}{did}:").as_bytes(),
            head.as_slice(),
        ]
        .concat();
        let attestation_sig = attester.sign(&attest_msg).to_bytes();
        EpochPublicHeader {
            seq,
            auth_pubkey,
            encryption_pubkey,
            signing_pubkey,
            members_hash,
            prev_head,
            head,
            self_sig,
            prev_sig,
            attestation_pubkey: attester.verifying_key().to_bytes(),
            attestation_sig,
        }
    }

    #[test]
    fn promotion_sig_sign_verify_and_tamper_rejection() {
        let did = "did:plc:alicepartridge000001";
        let device_id = "018f3f6a-7b2c-4d91-8a5e-0f123456789a";
        let other_device = "018f3f6a-7b2c-4d91-8a5e-999999999999";
        let caller_key = [0x44u8; 32];
        let other_caller_key = [0x55u8; 32];
        let prev_sk = [0x11u8; 32];
        let next_sk = [0x22u8; 32];
        let wrong_sk = [0x33u8; 32];
        let prev_pk = xeddsa_public_from_secret(&prev_sk);
        let next_pk = xeddsa_public_from_secret(&next_sk);
        let head = [0x7au8; 32];

        let sig_by_prev = sign_promotion_sig(&prev_sk, did, device_id, &caller_key, &head).unwrap();
        let sig_by_next = sign_promotion_sig(&next_sk, did, device_id, &caller_key, &head).unwrap();
        let sig_by_wrong =
            sign_promotion_sig(&wrong_sk, did, device_id, &caller_key, &head).unwrap();
        let prev_sig_only =
            xeddsa_sign(&prev_sk, &[EPOCH_PREV_SIG_PREFIX, head.as_slice()].concat()).unwrap();

        verify_promotion_sig(
            did,
            device_id,
            &caller_key,
            &head,
            Some(&prev_pk),
            &next_pk,
            &sig_by_prev,
        )
        .unwrap();
        verify_promotion_sig(
            did,
            device_id,
            &caller_key,
            &head,
            Some(&prev_pk),
            &next_pk,
            &sig_by_next,
        )
        .unwrap();
        verify_promotion_sig(
            did,
            device_id,
            &caller_key,
            &head,
            None,
            &next_pk,
            &sig_by_next,
        )
        .unwrap();

        // Public prevSig cannot be replayed as promotionSig.
        assert!(
            verify_promotion_sig(
                did,
                device_id,
                &caller_key,
                &head,
                Some(&prev_pk),
                &next_pk,
                &prev_sig_only,
            )
            .is_err()
        );
        // Wrong signer, wrong DID, wrong device_id, wrong caller key, wrong head all fail.
        assert!(
            verify_promotion_sig(
                did,
                device_id,
                &caller_key,
                &head,
                Some(&prev_pk),
                &next_pk,
                &sig_by_wrong,
            )
            .is_err()
        );
        assert!(
            verify_promotion_sig(
                "did:plc:otheruser00000000001",
                device_id,
                &caller_key,
                &head,
                Some(&prev_pk),
                &next_pk,
                &sig_by_next,
            )
            .is_err()
        );
        assert!(
            verify_promotion_sig(
                did,
                other_device,
                &caller_key,
                &head,
                Some(&prev_pk),
                &next_pk,
                &sig_by_next,
            )
            .is_err()
        );
        assert!(
            verify_promotion_sig(
                did,
                device_id,
                &other_caller_key,
                &head,
                Some(&prev_pk),
                &next_pk,
                &sig_by_next,
            )
            .is_err()
        );
        let mut wrong_head = head;
        wrong_head[0] ^= 1;
        assert!(
            verify_promotion_sig(
                did,
                device_id,
                &caller_key,
                &wrong_head,
                Some(&prev_pk),
                &next_pk,
                &sig_by_next,
            )
            .is_err()
        );
    }

    #[test]
    fn recovery_chain_proof_enforces_chaining_anchor_and_binding() {
        let did = "did:plc:alicerecovery0000001";
        let device_id = "11111111-2222-4333-8444-555555555555";
        let attester = SigningKey::from_bytes(&[0x77; 32]);
        let req_key = attester.verifying_key().to_bytes();
        let sk0 = [0x11u8; 32];
        let sk1 = [0x22u8; 32];
        let sk_fresh = [0x99u8; 32];

        let e0 = make_header(did, 0, &sk0, None, &attester);
        let e1 = make_header(did, 1, &sk1, Some((&e0, &sk0)), &attester);
        let sig_e1 = sign_promotion_sig(&sk1, did, device_id, &req_key, &e1.head).unwrap();
        let sig_e0_for_e1 = sign_promotion_sig(&sk0, did, device_id, &req_key, &e1.head).unwrap();

        // Valid chained recovery proof succeeds (signed by either e0 or e1).
        let verified = verify_recovery_chain_proof(
            did,
            device_id,
            &req_key,
            &[e0.clone(), e1.clone()],
            0,
            Some(&e0.head),
            &sig_e1,
        )
        .unwrap();
        assert_eq!(verified.latest.seq, 1);
        verify_recovery_chain_proof(
            did,
            device_id,
            &req_key,
            &[e0.clone(), e1.clone()],
            0,
            Some(&e0.head),
            &sig_e0_for_e1,
        )
        .unwrap();

        // Genesis epoch (epoch 0 or post-purge fresh-start genesis at seq=2) is REJECTED.
        let sig_e0 = sign_promotion_sig(&sk0, did, device_id, &req_key, &e0.head).unwrap();
        assert!(
            verify_recovery_chain_proof(
                did,
                device_id,
                &req_key,
                std::slice::from_ref(&e0),
                0,
                None,
                &sig_e0
            )
            .is_err()
        );
        let fresh_genesis = make_header(did, 2, &sk_fresh, None, &attester);
        let sig_fresh =
            sign_promotion_sig(&sk_fresh, did, device_id, &req_key, &fresh_genesis.head).unwrap();
        assert!(
            verify_recovery_chain_proof(
                did,
                device_id,
                &req_key,
                &[fresh_genesis],
                0,
                None,
                &sig_fresh,
            )
            .is_err()
        );

        // Unanchored 1-element non-genesis header (forged `prev_head`/`prev_sig`
        // without an ancestor in `epoch_chain`) is REJECTED.
        let forged_e5 = make_header(did, 5, &sk_fresh, Some((&e0, &sk_fresh)), &attester);
        let sig_forged_e5 =
            sign_promotion_sig(&sk_fresh, did, device_id, &req_key, &forged_e5.head).unwrap();
        assert!(
            verify_recovery_chain_proof(
                did,
                device_id,
                &req_key,
                &[forged_e5],
                0,
                None,
                &sig_forged_e5,
            )
            .is_err()
        );

        // Missing anchor head is REJECTED.
        assert!(
            verify_recovery_chain_proof(
                did,
                device_id,
                &req_key,
                &[e0, e1],
                0,
                Some(&[0xff; 32]),
                &sig_e1,
            )
            .is_err()
        );
    }
}
