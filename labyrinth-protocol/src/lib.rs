//! Shared zero-secrets Partridge (Labyrinth) protocol verification and hybrid-PQ
//! transit primitives (`I13` receipts, blinded `archive_commitment`, `EpochPublic`
//! chain + `membersHash`, `PARTRIDGE-PROMOTE-V1:` `promotionSig`, V3 hybrid-PQ
//! recovery-share transit seal/open, and `L-F01` rollback floors).

#![forbid(unsafe_code)]

pub mod atproto_bytes;
pub mod bindings;
pub mod capability;
pub mod did_multikey;
pub mod epoch_chain;
pub mod leaf_extension;
pub mod limits;
pub mod receipt;
#[cfg(feature = "recovery-storage")]
pub mod recovery_storage;
pub mod recovery_transit;
pub mod transcripts;
pub mod xeddsa;

pub use bindings::*;
pub use capability::*;
pub use did_multikey::{DecodedMultikey, DidMultikeyError, MethodSelector};
pub use epoch_chain::*;
pub use leaf_extension::*;
pub use limits::*;
pub use receipt::*;
#[cfg(feature = "recovery-storage")]
pub use recovery_storage::*;
pub use recovery_transit::*;
pub use transcripts::{
    FETCH_VERIFIER_PREFIX, TOMBSTONE_HEADER_PREFIX, TOMBSTONE_MAC_DOMAIN,
    WITNESS_CUSTODIAN_DOMAIN_V1, WITNESS_EPOCH_DOMAIN_V1, fmt_u64_stack,
    witness_custodian_signing_bytes, witness_epoch_signing_bytes,
};
pub use xeddsa::XeddsaKeyPair;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ProtocolError {
    #[error("malformed sequencer receipt: {0}")]
    MalformedReceipt(&'static str),
    #[error("sequencer receipt authority mismatch: expected {expected}, got {got}")]
    ReceiptAuthorityMismatch { expected: String, got: String },
    #[error("sequencer receipt key_id mismatch: expected {expected}, got {got}")]
    ReceiptKeyIdMismatch { expected: String, got: String },
    #[error("invalid sequencer receipt ES256 signature")]
    BadReceiptSignature,
    #[error("archived item (frame_nonce, payload) does not match receipt archive_commitment")]
    ReceiptCommitmentMismatch,
    #[error("invalid public key: {0}")]
    BadPublicKey(&'static str),
    #[error("invalid epoch signature: {0}")]
    BadEpochSignature(&'static str),
    #[error("invalid promotion signature: {0}")]
    BadPromotionSignature(&'static str),
    #[error("malformed epoch chain: {0}")]
    MalformedEpochChain(&'static str),
    #[error("epoch chain rollback detected: latest seq {latest_seq} < floor seq {floor_seq}")]
    EpochRollback { latest_seq: u64, floor_seq: u64 },
    #[error("cryptographic RNG failure")]
    RngFailure,
    #[error("malformed recovery share transit input: {0}")]
    MalformedRecoveryTransit(&'static str),
    #[error("recovery share transit decryption failed")]
    RecoveryTransitDecrypt,
    #[error("malformed 0xFF02 partridge epoch floor extension: {0}")]
    MalformedLeafExtension(&'static str),
    #[error("invalid recovery storage configuration: {0}")]
    InvalidRecoveryStorageConfig(&'static str),
    #[error("recovery storage encryption failed")]
    RecoveryStorageEncrypt,
    #[error("recovery storage decryption failed")]
    RecoveryStorageDecrypt,
}

pub type Result<T> = core::result::Result<T, ProtocolError>;
