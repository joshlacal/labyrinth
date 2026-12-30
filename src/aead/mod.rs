//! Symmetric AEAD `encrypt(key, aad, pt)` / `decrypt_suite` (SPEC §3.1).
//!
//! Output = `suite(1) || suite-specific ciphertext`:
//!
//! - `0x02 || nonce(24) || ct || tag(16) || kc(32)` — AES-256-DNDK-GCM
//!
//! Suite `0x01` (Labyrinth 1.0 AES-GCM-Extended) is retired and rejected with
//! [`Error::Unsupported`].
//!
//! The AEAD layer does not pad; callers pad message plaintexts with
//! [`crate::padding`] ([CB-7]).

pub mod dndk_gcm;

use crate::{Error, Result};

/// AEAD suite selector, the first byte of every ciphertext ([CB-6]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Suite {
    /// Labyrinth 1.1 AES-256-DNDK-GCM, KC_Choice = 1, LN = 24.
    DndkGcm = 0x02,
}

impl Suite {
    /// Parse a suite byte.
    pub fn from_byte(b: u8) -> Result<Self> {
        match b {
            0x02 => Ok(Self::DndkGcm),
            other => Err(Error::Unsupported(other)),
        }
    }
}

/// Encrypt with a fresh random nonce under `suite`.
pub fn encrypt(suite: Suite, key: &[u8; 32], aad: &[u8], pt: &[u8]) -> crate::Result<Vec<u8>> {
    match suite {
        Suite::DndkGcm => {
            let mut out = Vec::with_capacity(
                1 + dndk_gcm::NONCE_LEN + pt.len() + dndk_gcm::TAG_LEN + dndk_gcm::KC_LEN,
            );
            seal_into(&mut out, key, aad, pt)?;
            Ok(out)
        }
    }
}

/// Encrypt with the v1.1 suite ([`Suite::DndkGcm`]).
pub fn seal(key: &[u8; 32], aad: &[u8], pt: &[u8]) -> crate::Result<Vec<u8>> {
    encrypt(Suite::DndkGcm, key, aad, pt)
}

/// Append a v1.1 [`Suite::DndkGcm`] framed ciphertext directly into `out`
/// (`0x02 || nonce(24) || ct || tag(16) || kc(32)`) without intermediate allocations.
pub(crate) fn seal_into(
    out: &mut Vec<u8>,
    key: &[u8; 32],
    aad: &[u8],
    pt: &[u8],
) -> crate::Result<()> {
    let mut nonce = [0u8; dndk_gcm::NONCE_LEN];
    crate::encoding::random(&mut nonce)?;
    out.reserve(1 + dndk_gcm::NONCE_LEN + pt.len() + dndk_gcm::TAG_LEN + dndk_gcm::KC_LEN);
    out.push(Suite::DndkGcm as u8);
    out.extend_from_slice(&nonce);
    dndk_gcm::encrypt_into(out, key, &nonce, aad, pt)
}

/// Decrypt a ciphertext that must use `expected`; any other suite byte
/// (including the retired v1.0 suite `0x01`) fails with [`Error::Unsupported`]
/// before any key is used.
pub fn decrypt_suite(
    expected: Suite,
    key: &[u8; 32],
    aad: &[u8],
    ct: &[u8],
) -> crate::Result<Vec<u8>> {
    let suite = *ct.first().ok_or(Error::Malformed("empty ciphertext"))?;
    if suite != expected as u8 {
        return Err(Error::Unsupported(suite));
    }
    let rest = &ct[1..];
    match expected {
        Suite::DndkGcm => {
            let (nonce, body) = rest
                .split_first_chunk::<{ dndk_gcm::NONCE_LEN }>()
                .ok_or(Error::Malformed("ciphertext shorter than nonce"))?;
            dndk_gcm::decrypt_with_nonce(key, nonce, aad, body)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: [u8; 32] = [0x11; 32];

    #[test]
    fn layouts() {
        let b = seal(&KEY, b"aad", b"hello").unwrap();
        assert_eq!(b[0], 0x02);
        assert_eq!(b.len(), 1 + 24 + 5 + 16 + 32);
        // The body after the suite byte is exactly the raw construction.
        let nonce: [u8; 24] = b[1..25].try_into().unwrap();
        assert_eq!(
            dndk_gcm::encrypt_with_nonce(&KEY, &nonce, b"aad", b"hello").unwrap(),
            b[25..]
        );
    }

    #[test]
    fn round_trip_dndk_gcm() {
        for len in [0usize, 1, 100] {
            let pt = vec![7u8; len];
            let ct = encrypt(Suite::DndkGcm, &KEY, b"ctx", &pt).unwrap();
            assert_eq!(
                decrypt_suite(Suite::DndkGcm, &KEY, b"ctx", &ct).unwrap(),
                pt
            );
        }
    }

    #[test]
    fn nonces_are_fresh() {
        let a = seal(&KEY, b"", b"same").unwrap();
        let b = seal(&KEY, b"", b"same").unwrap();
        assert_ne!(a, b);
    }

    #[test]
    fn tamper_every_byte() {
        let ct = encrypt(Suite::DndkGcm, &KEY, b"aad", b"message body").unwrap();
        for i in 0..ct.len() {
            let mut bad = ct.clone();
            bad[i] ^= 0x01;
            assert!(
                decrypt_suite(Suite::DndkGcm, &KEY, b"aad", &bad).is_err(),
                "byte {i}"
            );
        }
        assert_eq!(
            decrypt_suite(Suite::DndkGcm, &KEY, b"aaD", &ct),
            Err(Error::Decrypt)
        );
        assert_eq!(
            decrypt_suite(Suite::DndkGcm, &[0x12; 32], b"aad", &ct),
            Err(Error::Decrypt)
        );
    }

    #[test]
    fn suite_dispatch_rejects_unknown_and_v10() {
        assert_eq!(Suite::from_byte(0x02), Ok(Suite::DndkGcm));
        let ct = seal(&KEY, b"", b"x").unwrap();
        for b in [0x00u8, 0x01, 0x03, 0xff] {
            assert_eq!(Suite::from_byte(b), Err(Error::Unsupported(b)));
            let mut bad = ct.clone();
            bad[0] = b;
            assert_eq!(
                decrypt_suite(Suite::DndkGcm, &KEY, b"", &bad),
                Err(Error::Unsupported(b))
            );
        }
    }

    #[test]
    fn decrypt_suite_pins_the_suite() {
        let dndk = seal(&KEY, b"a", b"x").unwrap();
        let mut v10 = dndk.clone();
        v10[0] = 0x01;
        assert_eq!(
            decrypt_suite(Suite::DndkGcm, &KEY, b"a", &v10),
            Err(Error::Unsupported(0x01))
        );
        assert_eq!(
            decrypt_suite(Suite::DndkGcm, &KEY, b"a", &dndk).unwrap(),
            b"x"
        );
        assert!(decrypt_suite(Suite::DndkGcm, &KEY, b"a", &[]).is_err());
    }

    #[test]
    fn short_inputs() {
        assert!(decrypt_suite(Suite::DndkGcm, &KEY, b"", &[]).is_err());
        assert_eq!(
            decrypt_suite(Suite::DndkGcm, &KEY, b"", &[0x01]),
            Err(Error::Unsupported(0x01))
        );
        assert!(decrypt_suite(Suite::DndkGcm, &KEY, b"", &[0x02; 25]).is_err());
        let mut just_nonce = vec![0x02];
        just_nonce.extend_from_slice(&[0u8; 24 + 47]);
        assert_eq!(
            decrypt_suite(Suite::DndkGcm, &KEY, b"", &just_nonce),
            Err(Error::Decrypt)
        );
    }
}
