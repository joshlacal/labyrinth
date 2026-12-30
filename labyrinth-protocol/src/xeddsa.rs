//! Canonical Signal XEdDSA (rev. 1) signing, verification, and public-key
//! caching over X25519 Montgomery keys (`SPEC §3.3`).
//!
//! Enforces canonical field elements (`u < p`), non-small-order Edwards points,
//! canonical scalars (`s < q`), constant-time `R` comparison, and secret
//! zeroization.

use std::cell::RefCell;

use curve25519_dalek::{
    edwards::EdwardsPoint,
    montgomery::MontgomeryPoint,
    scalar::{Scalar, clamp_integer},
};
use sha2::{Digest as _, Sha512};
use subtle::ConstantTimeEq as _;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::{
    ProtocolError, Result,
    limits::{XEDDSA_PUBKEY_LEN, XEDDSA_SIG_LEN},
};

/// Signal XEdDSA `hash_1` prefix: `2^256 - 1 - 1` little-endian = `0xFE || 0xFF^31`.
pub const XEDDSA_HASH1_PREFIX: [u8; 32] = {
    let mut b = [0xffu8; 32];
    b[0] = 0xfe;
    b
};

/// `2^255 - 19`, little-endian.
pub const P_LE: [u8; 32] = {
    let mut p = [0xffu8; 32];
    p[0] = 0xed;
    p[31] = 0x7f;
    p
};

/// Return `true` iff little-endian 256-bit integer `x < p = 2^255 - 19`.
pub fn is_reduced_field(x: &[u8; 32]) -> bool {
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

std::thread_local! {
    static XEDDSA_PUB_CACHE: RefCell<XeddsaPubCache> = const { RefCell::new(XeddsaPubCache::new()) };
}

fn challenge(r: &[u8; 32], a: &[u8; 32], msg: &[u8]) -> Scalar {
    let mut h_hasher = Sha512::new();
    h_hasher.update(r);
    h_hasher.update(a);
    h_hasher.update(msg);
    let mut wide: [u8; 64] = h_hasher.finalize().into();
    let h = Scalar::from_bytes_mod_order_wide(&wide);
    wide.zeroize();
    h
}

/// Precomputed XEdDSA keypair derived from a 32-byte X25519 private scalar.
///
/// Caches the clamped, sign-normalized Edwards private scalar `a`, its
/// compressed Edwards public key `A` (with sign bit 0), and the X25519
/// Montgomery public key `u` so repeated signing avoids recomputing the
/// basepoint multiplication. Zeroized on drop.
#[derive(Clone)]
pub struct XeddsaKeyPair {
    a_bytes: [u8; 32],
    a_scalar: Scalar,
    u_public: [u8; XEDDSA_PUBKEY_LEN],
}

impl Zeroize for XeddsaKeyPair {
    fn zeroize(&mut self) {
        self.a_bytes.zeroize();
        self.a_scalar.zeroize();
        self.u_public.zeroize();
    }
}

impl Drop for XeddsaKeyPair {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for XeddsaKeyPair {}

impl XeddsaKeyPair {
    /// Derive and cache the XEdDSA keypair from a 32-byte X25519 private scalar.
    pub fn from_secret(sk: &[u8; 32]) -> Self {
        let mut clamped = clamp_integer(*sk);
        let mut a_scalar = Scalar::from_bytes_mod_order(clamped);
        clamped.zeroize();
        let e = EdwardsPoint::mul_base(&a_scalar);
        let u_public = e.to_montgomery().to_bytes();
        let mut a_bytes = e.compress().to_bytes();
        if (a_bytes[31] >> 7) == 1 {
            a_scalar = -a_scalar;
            a_bytes[31] &= 0x7f;
        }
        Self {
            a_bytes,
            a_scalar,
            u_public,
        }
    }

    /// Return the 32-byte X25519 Montgomery public key `u`.
    pub fn public_key(&self) -> [u8; XEDDSA_PUBKEY_LEN] {
        self.u_public
    }

    /// Sign `msg` with XEdDSA (Signal XEdDSA rev. 1) using caller-supplied
    /// 64-byte randomness `z`.
    pub fn sign_with_z(&self, msg: &[u8], z: &[u8; 64]) -> [u8; XEDDSA_SIG_LEN] {
        let mut h1 = Sha512::new();
        h1.update(XEDDSA_HASH1_PREFIX);
        h1.update(self.a_scalar.as_bytes());
        h1.update(msg);
        h1.update(z);
        let mut wide: [u8; 64] = h1.finalize().into();
        let mut r = Scalar::from_bytes_mod_order_wide(&wide);
        wide.zeroize();

        let r_bytes = EdwardsPoint::mul_base(&r).compress().to_bytes();
        let h = challenge(&r_bytes, &self.a_bytes, msg);
        let mut s = r + h * self.a_scalar;
        r.zeroize();

        let mut sig = [0u8; XEDDSA_SIG_LEN];
        sig[..32].copy_from_slice(&r_bytes);
        sig[32..].copy_from_slice(s.as_bytes());
        s.zeroize();
        sig
    }

    /// Sign `msg` with XEdDSA using 64 fresh CSPRNG bytes.
    pub fn sign(&self, msg: &[u8]) -> Result<[u8; XEDDSA_SIG_LEN]> {
        let mut z = [0u8; 64];
        getrandom::fill(&mut z).map_err(|_| ProtocolError::RngFailure)?;
        let sig = self.sign_with_z(msg, &z);
        z.zeroize();
        Ok(sig)
    }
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
    let h = challenge(r_bytes, &a_bytes, msg);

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
    let kp = XeddsaKeyPair::from_secret(sk);
    kp.sign_with_z(msg, z)
}

/// Sign `msg` with XEdDSA using 64 fresh CSPRNG bytes.
pub fn xeddsa_sign(sk: &[u8; 32], msg: &[u8]) -> Result<[u8; XEDDSA_SIG_LEN]> {
    let mut z = [0u8; 64];
    getrandom::fill(&mut z).map_err(|_| ProtocolError::RngFailure)?;
    let sig = xeddsa_sign_with_z(sk, msg, &z);
    z.zeroize();
    Ok(sig)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash1_prefix_is_fe_followed_by_ff() {
        assert_eq!(XEDDSA_HASH1_PREFIX[0], 0xfe);
        assert!(XEDDSA_HASH1_PREFIX[1..].iter().all(|&b| b == 0xff));
    }

    #[test]
    fn is_reduced_field_boundary_values() {
        assert!(is_reduced_field(&[0u8; 32]));
        let mut p_minus_1 = P_LE;
        p_minus_1[0] -= 1;
        assert!(is_reduced_field(&p_minus_1));
        assert!(!is_reduced_field(&P_LE));
        let mut p_plus_1 = P_LE;
        p_plus_1[0] += 1;
        assert!(!is_reduced_field(&p_plus_1));
        let mut high_bit = [0u8; 32];
        high_bit[31] = 0x80;
        assert!(!is_reduced_field(&high_bit));
    }

    #[test]
    fn keypair_matches_one_shot_and_zeroizes() {
        let sk = [0x42u8; 32];
        let z = [0x99u8; 64];
        let msg = b"partridge xeddsa canonical test";

        let mut kp = XeddsaKeyPair::from_secret(&sk);
        assert_eq!(kp.public_key(), xeddsa_public_from_secret(&sk));
        let sig_kp = kp.sign_with_z(msg, &z);
        let sig_oneshot = xeddsa_sign_with_z(&sk, msg, &z);
        assert_eq!(sig_kp, sig_oneshot);
        xeddsa_verify(&kp.public_key(), msg, &sig_kp).expect("verify deterministic");

        let sig_rand = kp.sign(msg).expect("sign randomized");
        xeddsa_verify(&kp.public_key(), msg, &sig_rand).expect("verify randomized");

        kp.zeroize();
        assert_eq!(kp.a_bytes, [0u8; 32]);
        assert_eq!(kp.a_scalar, Scalar::ZERO);
        assert_eq!(kp.u_public, [0u8; 32]);
    }

    #[test]
    fn verify_survives_pub_cache_eviction_and_rejects_bad_inputs() {
        // Exercise >16 distinct keys to cover XEDDSA_PUB_CACHE ring-buffer eviction.
        for seed in 1..=24u8 {
            let sk = [seed; 32];
            let pk = xeddsa_public_from_secret(&sk);
            let msg = [b'm', seed];
            let sig = xeddsa_sign_with_z(&sk, &msg, &[seed; 64]);
            xeddsa_verify(&pk, &msg, &sig).expect("valid signature verifies");
        }

        let sk = [0x17u8; 32];
        let pk = xeddsa_public_from_secret(&sk);
        let sig = xeddsa_sign(&sk, b"msg").expect("sign");

        // u >= p
        assert!(matches!(
            xeddsa_verify(&P_LE, b"msg", &sig),
            Err(ProtocolError::BadPublicKey(_))
        ));
        // small-order key u = 0
        assert!(matches!(
            xeddsa_verify(&[0u8; 32], b"msg", &sig),
            Err(ProtocolError::BadPublicKey(_))
        ));
        // s >= 2^253
        let mut bad_s = sig;
        bad_s[63] |= 0x20;
        assert!(matches!(
            xeddsa_verify(&pk, b"msg", &bad_s),
            Err(ProtocolError::BadEpochSignature(_))
        ));
        // wrong message
        assert!(matches!(
            xeddsa_verify(&pk, b"other", &sig),
            Err(ProtocolError::BadEpochSignature(_))
        ));
    }
}
