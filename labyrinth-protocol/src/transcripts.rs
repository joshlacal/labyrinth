//! Canonical domain-separation labels and transcript prefixes shared across
//! `labyrinth`, `catbird-mls`, and `mls-ds`.

/// Domain label for v2 `I13` ES256 sequencer receipts.
pub const RECEIPT_DOMAIN_V2: &[u8] = b"catbird-mls-sequencer-receipt-v2\0";

/// Required DID verification-method fragment for sequencer receipt signing keys.
pub const RECEIPT_VERIFICATION_FRAGMENT: &str = "#mls-receipt-1";

/// Domain label for v2 original-sender archive attestations binding
/// `(sender_did, sender_device_id, sender_transport_public_key, thread_id, message_id, archive_commitment)`.
pub const ORIGINAL_SENDER_ARCHIVE_DOMAIN_V2: &[u8] =
    b"catbird.labyrinth.original_sender_archive.v2\0";

/// XEdDSA self-signature prefix over `epochHead`.
pub const EPOCH_SELF_SIG_PREFIX: &[u8] = b"minos.unstructured_signature.epoch_self:";

/// XEdDSA predecessor-link signature prefix over `epochHead`.
pub const EPOCH_PREV_SIG_PREFIX: &[u8] = b"minos.unstructured_signature.epoch_prev:";

/// Canonical Partridge `promotionSig` / `recoveryChainProof` domain prefix binding
/// `(did, device_id, caller_signing_key, head)` under `prev_signing_key` or `epoch.signing_pubkey`.
pub const EPOCH_PROMOTE_SIG_PREFIX: &[u8] = b"PARTRIDGE-PROMOTE-V1:";

/// Hybrid PQ V3 recovery-share transit HKDF salt (`I16`).
pub const RECOVERY_SHARE_TRANSIT_SALT: &[u8] = b"catbird.partridge.recovery_share.seal.v2";

/// Hybrid PQ V3 recovery-share transit HKDF info prefix (`I16`).
pub const RECOVERY_SHARE_TRANSIT_INFO_PREFIX: &[u8] = b"catbird.partridge.recovery_share.seal.v2:";

/// `[CB-18]` Ed25519 chat-device attestation prefix over `did || ":" || epochHead`.
pub const EPOCH_ATTEST_PREFIX: &str = "catbird.labyrinth.epoch_head_attest:";

/// `[CB-36]` Ed25519 chat-device physical-device enrollment binding prefix.
pub const DEVICE_BINDING_PREFIX: &str = "catbird.labyrinth.device_binding:";

/// `[CB-38]` Ed25519 author message-redaction transcript prefix.
pub const AUTHOR_REDACTION_PREFIX: &str = "catbird.labyrinth.redaction:";

/// Domain label for `EpochPublic.membersHash` (`Gate 2` / `Gate 3`).
pub const MEMBERS_HASH_DOMAIN: &[u8] = b"catbird.labyrinth.members_hash.v2\0";

/// `pk_sign` domain-separation byte for `HawkEncPublic` `epochStorageKeyPubkey` (`I16`).
pub const USE_CASE_EPOCH_STORAGE_KEY_PQ: u8 = 0x32;

/// `pk_sign` domain-separation byte for physical-device `epochStorageAuthKeyPubkey`.
pub const USE_CASE_EPOCH_STORAGE_AUTH_KEY: u8 = 0x31;

/// Append a length-prefixed byte slice (`u32` big-endian length || bytes) to `out`.
pub fn push_len_prefixed(out: &mut Vec<u8>, bytes: &[u8]) {
    let len = u32::try_from(bytes.len()).expect("transcript field fits in u32");
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
}

/// Format `n` as ASCII decimal into a 20-byte stack buffer without heap allocation.
#[inline]
pub fn fmt_u64_stack(mut n: u64, buf: &mut [u8; 20]) -> &[u8] {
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

/// Canonical v2 original-sender archive transcript binding `(sender_did, sender_device_id,
/// sender_transport_public_key, thread_id, message_id, archive_commitment)`.
pub fn original_sender_archive_transcript_v2(
    sender_did: &str,
    sender_device_id: &str,
    sender_transport_public_key: &[u8; 32],
    thread_id: &str,
    message_id: &str,
    archive_commitment: &[u8; 32],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        ORIGINAL_SENDER_ARCHIVE_DOMAIN_V2.len()
            + 4 * 4
            + sender_did.len()
            + sender_device_id.len()
            + 32
            + thread_id.len()
            + message_id.len()
            + archive_commitment.len(),
    );
    out.extend_from_slice(ORIGINAL_SENDER_ARCHIVE_DOMAIN_V2);
    push_len_prefixed(&mut out, sender_did.as_bytes());
    push_len_prefixed(&mut out, sender_device_id.as_bytes());
    out.extend_from_slice(sender_transport_public_key);
    push_len_prefixed(&mut out, thread_id.as_bytes());
    push_len_prefixed(&mut out, message_id.as_bytes());
    out.extend_from_slice(archive_commitment);
    out
}
