//! Crate error type.

/// Every fallible operation in the crate returns this error.
#[derive(Clone, Debug, thiserror::Error, PartialEq, Eq)]
pub enum Error {
    #[error("authentication failed")]
    Decrypt,
    #[error("invalid signature")]
    BadSignature,
    #[error("invalid public key")]
    BadPublicKey,
    #[error("malformed input: {0}")]
    Malformed(&'static str),
    #[error("device is not a member of this epoch")]
    NotEpochMember,
    #[error("recovery code is invalid or uncorrectable")]
    BadRecoveryCode,
    #[error("virtual device record names a non-virtual or active physical device")]
    DeviceTampered,
    #[error("unsupported version or suite: {0}")]
    Unsupported(u8),
    #[error("store conflict: record already exists")]
    Conflict,
    #[error("pending ciphertext must be flushed or discarded before revocation")]
    PendingWrites,
    #[error("store refused access")]
    Forbidden,
    #[error("storage backend error: {0}")]
    Backend(String),
    #[error("epoch chain truncated: published epoch {published}, reached {reached}")]
    EpochTruncated { published: u64, reached: u64 },
    #[error("peer epoch rolled back or forked: pinned epoch {pinned}, offered {offered}")]
    EpochRollback { pinned: u64, offered: u64 },
    #[error(
        "directories disagree on the account's epoch chain: PDS epoch {pds}, mls-ds epoch {ds}"
    )]
    DirectoryFork { pds: u64, ds: u64 },
    #[error(
        "directory evidence is incomplete: PDS present {pds_present}, mls-ds present {ds_present}"
    )]
    DirectoryIncomplete { pds_present: bool, ds_present: bool },
    #[error("epoch is not attested by one of the account's chat devices")]
    Unattested,
    #[error("not found: {0}")]
    NotFound(&'static str),
    #[error("not a recipient of this MEK")]
    NotRecipient,
    #[error("MEK roster hash does not match its recipients")]
    RosterMismatch,
    #[error("epoch does not match the one the record names")]
    WrongEpoch,
    #[error("MEK id does not match the MEK")]
    MekMismatch,
    #[error("randomness unavailable")]
    Rng,
    /// [CB-40] The store holds epoch `seq` (the create-if-absent race
    /// guard), but it does not chain from this device's epoch: it is not
    /// signed by the previous epoch's mailbox key, its opener is not a
    /// valid member of the previous epoch (or is locally revoked), or its
    /// entropy does not open. No rotation can succeed until the backend
    /// removes it, so the client reports it instead of retrying.
    #[error("epoch {seq} is squatted by an invalid record: {reason}")]
    EpochSquatted { seq: u64, reason: &'static str },
    /// [CB-25] A member this client already verified in the epoch being
    /// rotated now fails verification: the store altered a record it had
    /// served intact. Rotation aborts rather than silently evicting it.
    #[error("a member this device verified in epoch {seq} no longer verifies")]
    MemberTampered { seq: u64 },
    /// Epoch `seq` was written to the mailbox store, but anchoring its head in
    /// the public directory failed. The client keeps `pending_directory_publication`
    /// set so the caller can retry [`crate::client::Labyrinth::publish_latest_keys`]
    /// or reconcile a lost race via [`crate::client::Labyrinth::recover_unanchored_fork`].
    /// `report` carries the committed [`crate::client::RotationReport`], including
    /// any replacement recovery material minted for `seq`.
    #[error("epoch {seq} was written to mailbox store but directory publication failed: {reason}")]
    EpochUnanchored {
        seq: u64,
        reason: String,
        report: Box<crate::client::RotationReport>,
    },
    /// A rotation would invalidate one or more active recovery methods (such as
    /// a passkey) that cannot be re-keyed without fresh caller-supplied material
    /// or an explicit downgrade/drop decision in [`crate::client::RecoveryRekeyPlan`].
    #[error("recovery re-key material or explicit downgrade approval is required before rotation")]
    RecoveryRekeyRequired,
    /// The backend does not provide this operation (yet), e.g. an mls-ds
    /// endpoint whose lexicon is not wired into the XRPC stores.
    #[error("operation not supported by this backend: {0}")]
    NotSupported(&'static str),
    /// [Gate 1 / I13] Archived item `(frame_nonce, payload_bytes)` or sequencer
    /// receipt does not match `receipt.payload.archive_commitment`.
    #[error("archived item commitment does not match sequencer receipt")]
    ReceiptCommitmentMismatch,
    /// Space host offered a writer commit revision older than the highest
    /// revision this client already observed for `(space, author)`.
    #[error(
        "space writer revision rolled back for {author} in {space}: pinned {pinned_rev}, offered {offered_rev}"
    )]
    WriterRollback {
        space: String,
        author: String,
        pinned_rev: String,
        offered_rev: String,
    },
    /// A Space response could not be authenticated: no host KEM key is known
    /// for the Space and the transport does not authenticate responses itself.
    /// The read is refused instead of trusting unauthenticated bytes.
    #[error("space response authentication unavailable: {0}")]
    Unauthenticated(&'static str),
    /// A writer whose repository this client already authenticated in the
    /// Space is no longer served. Its history is reported as withheld rather
    /// than silently dropped.
    #[error("space writer {author} is withheld in {space}")]
    WriterWithheld { space: String, author: String },
    /// A well-formed recovery code whose version this build cannot open;
    /// a newer app may be able to.
    #[error("recovery code version is not supported by this app")]
    UnsupportedCodeVersion,
    /// A version-3 recovery code needs its erasable share, and no share is
    /// available: no share store is configured, or the service holds none.
    #[error("recovery share unavailable")]
    RecoveryShareUnavailable,
    /// The Circle has no member list its owner has confirmed, or the stored
    /// one cannot be relied on. Nothing may be wrapped or changed until the
    /// owner confirms the list.
    #[error("circle member list is not confirmed by its owner")]
    RosterUnconfirmed,
    /// Cryptographic key material for this item or epoch was intentionally
    /// erased (a punctured GGM slot or a Hard Shred Compaction Cut boundary).
    #[error("key material was cryptographically shredded")]
    Shredded,
    /// Recovery code does not have the expected number of non-separator characters.
    #[error("recovery code has wrong length: expected {expected} characters, got {found}")]
    RecoveryCodeWrongLength { found: usize, expected: usize },
    /// Recovery code contains more unreadable characters than error correction can handle.
    #[error("recovery code has too many invalid characters: {count} (maximum {max})")]
    RecoveryCodeTooManyInvalidChars { count: usize, max: usize },
    /// Recovery code has too many typos to be corrected to any valid codeword.
    #[error("recovery code cannot be corrected to a valid codeword")]
    RecoveryCodeUncorrectable,
    /// One-time pairing code is not 6 ASCII digits (ignoring separators).
    #[error("one-time code must be 6 digits")]
    OtcInvalidFormat,
    /// One-time pairing payload failed authentication because the 6-digit code did not match.
    #[error("one-time code did not match")]
    OtcCodeMismatch,
    /// One-time pairing responder exhausted its maximum allowed attempts.
    #[error("one-time code attempts exhausted")]
    OtcAttemptsExhausted,
    /// Recovery share custodian rate-limited the request; retry after `retry_after_secs`.
    #[error("recovery share custodian rate limited; retry after {retry_after_secs}s")]
    RecoveryShareRateLimited { retry_after_secs: u64 },
    /// Recovery share custodian rejected the request because the account reached
    /// its maximum number of live recovery shares.
    #[error("maximum live recovery shares per account reached")]
    RecoveryShareLimitReached,
    /// Recovery share custodian rejected the request because the account or
    /// custodian reached its tombstone quota.
    #[error("recovery share tombstone quota reached")]
    RecoveryTombstoneLimitReached,
    /// Account storage quota on the Space host has been exceeded.
    #[error("storage limit exceeded: {0}")]
    StorageLimitExceeded(String),
    /// The Space host has run out of total storage capacity.
    #[error("host storage full: {0}")]
    HostStorageFull(String),
}

pub type Result<T> = core::result::Result<T, Error>;
