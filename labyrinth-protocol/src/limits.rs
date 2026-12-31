//! Protocol size limits and fixed byte widths for Labyrinth 1.1 (Clean-Slate Spaces profile).

/// Largest epoch number any record or signed statement may carry (2^40). It keeps every
/// `epoch + 1` far from overflow and fits a signed 64-bit database column.
pub const MAX_EPOCH_NUMBER: u64 = 1 << 40;

/// Largest `share_generation` of a recovery custodian binding: the largest value a signed 64-bit
/// database column can hold. A larger one would be stored as negative and sort as the oldest.
pub const MAX_SHARE_GENERATION: u64 = i64::MAX as u64;

/// Maximum number of sealed messages per sender or owner batch.
pub const MAX_BATCH_ITEMS: usize = 256;

/// Maximum byte length of a single sealed message (`signedEncMessage` / `encrypted`).
pub const MAX_SEALED_MESSAGE_BYTES: usize = 262_144;

/// Maximum encrypted attachment blob size (128 MiB).
pub const MAX_ATTACHMENT_CIPHERTEXT_BYTES: usize = 134_217_728;

/// ML-KEM-768 encapsulation key length = 1,184 bytes (`I16`).
pub const MLKEM768_EK_LEN: usize = 1184;

/// ML-KEM-768 ciphertext length = 1,088 bytes (`I16`).
pub const MLKEM768_CT_LEN: usize = 1088;

/// `HawkEncPublic`: `X25519(32) || ML-KEM-768 ek(1184)` = 1,216 bytes (`I16`).
pub const HAWK_ENC_PUBKEY_LEN: usize = 32 + MLKEM768_EK_LEN;

/// Version-3 erasable recovery share length = 32 bytes.
pub const RECOVERY_SHARE_LEN: usize = 32;

/// Hybrid PQ recovery-share transit recipient public key (`X25519(32) || ML-KEM-768 ek(1184)` = 1,216 bytes).
pub const RECOVERY_SHARE_RECIPIENT_PUBKEY_LEN: usize = HAWK_ENC_PUBKEY_LEN;

/// Hybrid PQ recovery-share transit encapsulated key (`X25519_eph(32) || ML-KEM-768 ct(1088)` = 1,120 bytes).
pub const RECOVERY_SHARE_ENC_LEN: usize = 32 + MLKEM768_CT_LEN;

/// Hybrid PQ recovery-share transit ciphertext (`share(32) || AES-256-GCM tag(16)` = 48 bytes).
pub const RECOVERY_SHARE_SEALED_LEN: usize = RECOVERY_SHARE_LEN + 16;

/// `HawkAuthPublic`: X25519 Montgomery public key = 32 bytes.
pub const HAWK_AUTH_PUBKEY_LEN: usize = 32;

/// XEdDSA Montgomery public key = 32 bytes.
pub const XEDDSA_PUBKEY_LEN: usize = 32;

/// XEdDSA signature = 64 bytes.
pub const XEDDSA_SIG_LEN: usize = 64;

/// Ed25519 public key = 32 bytes.
pub const ED25519_PUBKEY_LEN: usize = 32;

/// Ed25519 signature = 64 bytes.
pub const ED25519_SIG_LEN: usize = 64;

/// SHA-256 epoch head digest = 32 bytes.
pub const EPOCH_HEAD_LEN: usize = 32;

/// SHA-256 canonical sorted active-member set digest = 32 bytes (`Gate 2` / `Gate 3`).
pub const MEMBERS_HASH_LEN: usize = 32;

/// `HMAC-SHA256` archive commitment = 32 bytes (`I13`).
pub const ARCHIVE_COMMITMENT_LEN: usize = 32;

/// Per-message random frame nonce = 32 bytes (`I13`).
pub const FRAME_NONCE_LEN: usize = 32;

/// MLS group ID length = 32 bytes.
pub const GROUP_ID_LEN: usize = 32;

/// ES256 raw R||S signature length = 64 bytes.
pub const ES256_SIG_LEN: usize = 64;

/// ES384 raw R||S signature length = 96 bytes.
pub const ES384_SIG_LEN: usize = 96;

/// ML-DSA-65 (FIPS 204) signature length = 3309 bytes.
pub const ML_DSA_65_SIG_LEN: usize = 3309;

/// Maximum supported sequencer receipt signature length across ES256, ES384, and ML-DSA-65.
pub const MAX_RECEIPT_SIG_LEN: usize = ML_DSA_65_SIG_LEN;
