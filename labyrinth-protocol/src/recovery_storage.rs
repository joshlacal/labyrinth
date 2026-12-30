//! Feature-gated at-rest AES-256-GCM KEK encryption for V3 recovery shares
//! (`labyrinth-recovery` and `mls-ds`).
//!
//! This module is intentionally pure and free of filesystem or environment I/O;
//! services wrap [`RecoveryCrypto`] with their own environment/file-permission
//! loaders and local error mapping.

use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead as _, KeyInit as _, Payload},
};
use sha2::{Digest as _, Sha256};
use zeroize::Zeroizing;

use crate::{ProtocolError, Result};

/// Maximum permitted byte length of a recovery-share KEK identifier.
/// Matches the PostgreSQL constraint `octet_length(kek_key_id) BETWEEN 1 AND 64`.
pub const MAX_RECOVERY_KEK_KEY_ID_LEN: usize = 64;

/// AES-256-GCM AAD domain prefix for at-rest recovery-share storage.
pub const RECOVERY_SHARE_STORAGE_AAD: &[u8] = b"catbird.labyrinth.recovery_share.storage.v1\0";

/// Canary plaintext encrypted and decrypted during [`RecoveryCrypto::new`] self-test.
pub const RECOVERY_SHARE_KEK_CANARY: &[u8] = b"catbird.labyrinth.recovery_share.kek.canary.v1";

/// Domain prefix for deriving the tombstone journal HMAC key from the KEK.
pub const RECOVERY_SHARE_JOURNAL_KEY_DOMAIN: &[u8] =
    b"catbird.labyrinth.recovery_share.journal_key.v1\0";

/// KEK protecting V3 recovery shares at rest via AES-256-GCM.
pub struct RecoveryCrypto {
    key_id: String,
    key: Zeroizing<[u8; 32]>,
}

impl core::fmt::Debug for RecoveryCrypto {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RecoveryCrypto")
            .field("key_id", &self.key_id)
            .field("key", &"<redacted>")
            .finish()
    }
}

impl RecoveryCrypto {
    /// Construct from a `1..=64`-byte ASCII token `key_id` and a 32-byte KEK,
    /// performing an AES-256-GCM canary encrypt/decrypt round-trip.
    pub fn new(key_id: String, key: Vec<u8>) -> Result<Self> {
        let key = Zeroizing::new(key);
        if key_id.is_empty()
            || key_id.len() > MAX_RECOVERY_KEK_KEY_ID_LEN
            || !key_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        {
            return Err(ProtocolError::InvalidRecoveryStorageConfig(
                "recovery-share KEK key_id must be 1..=64 ASCII token bytes",
            ));
        }
        let arr: [u8; 32] = key.as_slice().try_into().map_err(|_| {
            ProtocolError::InvalidRecoveryStorageConfig("recovery-share KEK must be 32 bytes")
        })?;
        let this = Self {
            key_id,
            key: Zeroizing::new(arr),
        };
        let mut nonce = [0u8; 12];
        getrandom::fill(&mut nonce).map_err(|_| ProtocolError::RngFailure)?;
        let nonce_val = Nonce::from(nonce);
        let ct = this
            .cipher()
            .encrypt(
                &nonce_val,
                Payload {
                    msg: RECOVERY_SHARE_KEK_CANARY,
                    aad: RECOVERY_SHARE_STORAGE_AAD,
                },
            )
            .map_err(|_| {
                ProtocolError::InvalidRecoveryStorageConfig("recovery-share KEK canary seal failed")
            })?;
        let pt = this
            .cipher()
            .decrypt(
                &nonce_val,
                Payload {
                    msg: &ct,
                    aad: RECOVERY_SHARE_STORAGE_AAD,
                },
            )
            .map_err(|_| {
                ProtocolError::InvalidRecoveryStorageConfig("recovery-share KEK canary open failed")
            })?;
        if pt != RECOVERY_SHARE_KEK_CANARY {
            return Err(ProtocolError::InvalidRecoveryStorageConfig(
                "recovery-share KEK canary mismatch",
            ));
        }
        Ok(this)
    }

    /// Configured KEK identifier.
    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    /// Domain-separated 32-byte MAC key for the append-only erasure tombstone journal.
    pub fn journal_key(&self) -> Zeroizing<[u8; 32]> {
        let mut hash = Sha256::new();
        hash.update(RECOVERY_SHARE_JOURNAL_KEY_DOMAIN);
        hash.update(&self.key[..]);
        Zeroizing::new(hash.finalize().into())
    }

    fn cipher(&self) -> Aes256Gcm {
        Aes256Gcm::new_from_slice(&self.key[..]).expect("32-byte KEK")
    }

    fn storage_aad(&self, did: &str, vid: &[u8; 16]) -> Vec<u8> {
        let mut aad = Vec::with_capacity(
            RECOVERY_SHARE_STORAGE_AAD.len() + did.len() + 1 + vid.len() + self.key_id.len(),
        );
        aad.extend_from_slice(RECOVERY_SHARE_STORAGE_AAD);
        aad.extend_from_slice(did.as_bytes());
        aad.push(0);
        aad.extend_from_slice(vid);
        aad.extend_from_slice(self.key_id.as_bytes());
        aad
    }

    /// Encrypt a 32-byte recovery share at rest, returning `(key_id, nonce, ciphertext)`.
    pub fn encrypt_share(
        &self,
        did: &str,
        vid: &[u8; 16],
        share: &[u8; 32],
    ) -> Result<(String, [u8; 12], [u8; 48])> {
        let mut nonce = [0u8; 12];
        getrandom::fill(&mut nonce).map_err(|_| ProtocolError::RngFailure)?;
        let sealed = self
            .cipher()
            .encrypt(
                &Nonce::from(nonce),
                Payload {
                    msg: share,
                    aad: &self.storage_aad(did, vid),
                },
            )
            .map_err(|_| ProtocolError::RecoveryStorageEncrypt)?;
        let sealed: [u8; 48] = sealed
            .as_slice()
            .try_into()
            .map_err(|_| ProtocolError::RecoveryStorageEncrypt)?;
        Ok((self.key_id.clone(), nonce, sealed))
    }

    /// Decrypt an at-rest 48-byte AES-256-GCM recovery share ciphertext.
    pub fn decrypt_share(
        &self,
        did: &str,
        vid: &[u8; 16],
        key_id: &str,
        nonce: &[u8],
        ciphertext: &[u8],
    ) -> Result<Zeroizing<[u8; 32]>> {
        if key_id != self.key_id || nonce.len() != 12 || ciphertext.len() != 48 {
            return Err(ProtocolError::RecoveryStorageDecrypt);
        }
        let nonce_val =
            Nonce::try_from(nonce).map_err(|_| ProtocolError::RecoveryStorageDecrypt)?;
        let opened = Zeroizing::new(
            self.cipher()
                .decrypt(
                    &nonce_val,
                    Payload {
                        msg: ciphertext,
                        aad: &self.storage_aad(did, vid),
                    },
                )
                .map_err(|_| ProtocolError::RecoveryStorageDecrypt)?,
        );
        let arr: [u8; 32] = opened
            .as_slice()
            .try_into()
            .map_err(|_| ProtocolError::RecoveryStorageDecrypt)?;
        Ok(Zeroizing::new(arr))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_id_validation_enforces_1_to_64_ascii_token_bytes() {
        assert!(matches!(
            RecoveryCrypto::new(String::new(), vec![7; 32]),
            Err(ProtocolError::InvalidRecoveryStorageConfig(_))
        ));
        assert!(RecoveryCrypto::new("a".repeat(64), vec![7; 32]).is_ok());
        assert!(matches!(
            RecoveryCrypto::new("a".repeat(65), vec![7; 32]),
            Err(ProtocolError::InvalidRecoveryStorageConfig(_))
        ));
        assert!(matches!(
            RecoveryCrypto::new("bad key!".into(), vec![7; 32]),
            Err(ProtocolError::InvalidRecoveryStorageConfig(_))
        ));
        assert!(matches!(
            RecoveryCrypto::new("valid-key_1.2".into(), vec![7; 31]),
            Err(ProtocolError::InvalidRecoveryStorageConfig(_))
        ));
    }

    #[test]
    fn storage_roundtrip_binds_did_vid_and_key_id() {
        let c = RecoveryCrypto::new("kek-v1".into(), vec![7; 32]).unwrap();
        let did = "did:plc:abcdefghijklmnopqrstuvwx";
        let vid = [9u8; 16];
        let share = [3u8; 32];

        let (kid, nonce, sealed) = c.encrypt_share(did, &vid, &share).unwrap();
        assert_eq!(kid, "kek-v1");
        assert_eq!(
            c.decrypt_share(did, &vid, &kid, &nonce, &sealed)
                .unwrap()
                .as_ref(),
            &share
        );
        assert_eq!(
            c.decrypt_share(
                "did:plc:abcdefghijklmnopqrstuvwy",
                &vid,
                &kid,
                &nonce,
                &sealed
            ),
            Err(ProtocolError::RecoveryStorageDecrypt)
        );
        assert_eq!(
            c.decrypt_share(did, &[8u8; 16], &kid, &nonce, &sealed),
            Err(ProtocolError::RecoveryStorageDecrypt)
        );
        assert_eq!(
            c.decrypt_share(did, &vid, "other-kek", &nonce, &sealed),
            Err(ProtocolError::RecoveryStorageDecrypt)
        );
    }

    #[test]
    fn journal_key_and_storage_aad_match_canonical_vectors() {
        let raw_key = [0x42u8; 32];
        let c = RecoveryCrypto::new("k1".into(), raw_key.to_vec()).unwrap();

        let mut expected_jk = Sha256::new();
        expected_jk.update(b"catbird.labyrinth.recovery_share.journal_key.v1\0");
        expected_jk.update(raw_key);
        let expected_jk: [u8; 32] = expected_jk.finalize().into();
        let actual_jk: Zeroizing<[u8; 32]> = c.journal_key();
        assert_eq!(*actual_jk, expected_jk);

        // Verify exact ciphertext compatibility with raw Aes256Gcm + canonical AAD.
        let did = "did:plc:test1234567890abcdefghij";
        let vid = [0xABu8; 16];
        let share = [0xCDu8; 32];
        let nonce = [0x11u8; 12];
        let mut aad = Vec::new();
        aad.extend_from_slice(b"catbird.labyrinth.recovery_share.storage.v1\0");
        aad.extend_from_slice(did.as_bytes());
        aad.push(0);
        aad.extend_from_slice(&vid);
        aad.extend_from_slice(b"k1");
        let ct = Aes256Gcm::new_from_slice(&raw_key)
            .unwrap()
            .encrypt(
                &Nonce::from(nonce),
                Payload {
                    msg: &share,
                    aad: &aad,
                },
            )
            .unwrap();
        assert_eq!(
            *c.decrypt_share(did, &vid, "k1", &nonce, &ct).unwrap(),
            share
        );
    }
}
