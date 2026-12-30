//! Canonical domain-separation labels and transcript prefixes shared across
//! `labyrinth`, `catbird-mls`, and `mls-ds`.

use crate::bindings::RecoveryCustodianBinding;
use crate::epoch_chain::EpochPublicHeader;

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

/// Domain separator used by `#labyrinth_witness` when co-signing an `EpochPublicHeader` (`CB-47`).
pub const WITNESS_EPOCH_DOMAIN_V1: &[u8] = b"CATBIRD-LABYRINTH-WITNESS-EPOCH-V1\0";

/// Domain separator used by `#labyrinth_witness` when co-signing a `RecoveryCustodianBinding` (`CB-48`).
pub const WITNESS_CUSTODIAN_DOMAIN_V1: &[u8] = b"CATBIRD-LABYRINTH-WITNESS-CUSTODIAN-V1\0";

/// Domain prefix of the V3 recovery-share `fetchVerifier` SHA-256 preimage.
pub const FETCH_VERIFIER_PREFIX: &[u8] = b"catbird.labyrinth.recovery_share.fetch.v1|";

/// Header line prefix for append-only HMAC-authenticated recovery tombstone journals.
pub const TOMBSTONE_HEADER_PREFIX: &str = "catbird-labyrinth-recovery-tombstones-v1";

/// HMAC-SHA256 domain separator for recovery tombstone journal lines.
pub const TOMBSTONE_MAC_DOMAIN: &[u8] = b"catbird-labyrinth-recovery-tombstone-mac-v1\0";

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

/// Canonical domain-separated bytes co-signed by `#labyrinth_witness` for an [`EpochPublicHeader`].
pub fn witness_epoch_signing_bytes(
    witness_did: &str,
    account_did: &str,
    header: &EpochPublicHeader,
) -> Vec<u8> {
    let canonical = header.canonical_bytes();
    let mut out = Vec::with_capacity(
        WITNESS_EPOCH_DOMAIN_V1.len()
            + witness_did.len()
            + account_did.len()
            + canonical.len()
            + 16,
    );
    out.extend_from_slice(WITNESS_EPOCH_DOMAIN_V1);
    push_len_prefixed(&mut out, witness_did.as_bytes());
    push_len_prefixed(&mut out, account_did.as_bytes());
    push_len_prefixed(&mut out, &canonical);
    out
}

/// Canonical domain-separated bytes co-signed by `#labyrinth_witness` for a [`RecoveryCustodianBinding`].
pub fn witness_custodian_signing_bytes(
    witness_did: &str,
    binding: &RecoveryCustodianBinding,
) -> Vec<u8> {
    let canonical = binding.canonical_signable_bytes();
    let mut out = Vec::with_capacity(
        WITNESS_CUSTODIAN_DOMAIN_V1.len()
            + witness_did.len()
            + canonical.len()
            + binding.signature.len()
            + 16,
    );
    out.extend_from_slice(WITNESS_CUSTODIAN_DOMAIN_V1);
    push_len_prefixed(&mut out, witness_did.as_bytes());
    push_len_prefixed(&mut out, &canonical);
    push_len_prefixed(&mut out, &binding.signature);
    out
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{fetch_verifier, verifier_matches};
    use sha2::{Digest as _, Sha256};

    #[test]
    fn witness_epoch_signing_bytes_matches_canonical_layout() {
        let header = EpochPublicHeader {
            seq: 7,
            auth_pubkey: [1u8; 32],
            encryption_pubkey: vec![2u8; 1216],
            signing_pubkey: [3u8; 32],
            members_hash: [4u8; 32],
            prev_head: Some([5u8; 32]),
            head: [6u8; 32],
            self_sig: [7u8; 64],
            prev_sig: Some([8u8; 64]),
            attestation_pubkey: [9u8; 32],
            attestation_sig: [10u8; 64],
        };
        let witness_did = "did:web:witness.example";
        let account_did = "did:plc:alice1234567890abcdefg";
        let actual = witness_epoch_signing_bytes(witness_did, account_did, &header);

        let canonical = header.canonical_bytes();
        let mut expected = Vec::new();
        expected.extend_from_slice(b"CATBIRD-LABYRINTH-WITNESS-EPOCH-V1\0");
        expected.extend_from_slice(&(witness_did.len() as u32).to_be_bytes());
        expected.extend_from_slice(witness_did.as_bytes());
        expected.extend_from_slice(&(account_did.len() as u32).to_be_bytes());
        expected.extend_from_slice(account_did.as_bytes());
        expected.extend_from_slice(&(canonical.len() as u32).to_be_bytes());
        expected.extend_from_slice(&canonical);
        assert_eq!(actual, expected);
    }

    #[test]
    fn witness_custodian_signing_bytes_matches_canonical_layout() {
        let binding = RecoveryCustodianBinding {
            account_did: "did:plc:alice1234567890abcdefg".into(),
            custodian_did: "did:web:recovery.example".into(),
            share_generation: 2,
            prev_custodian_did: Some("did:web:prev.example".into()),
            epoch_number: 3,
            signer_device_id: "dev-1".into(),
            signature: [0x33u8; 64].to_vec(),
        };
        let witness_did = "did:web:witness.example";
        let actual = witness_custodian_signing_bytes(witness_did, &binding);

        let canonical = binding.canonical_signable_bytes();
        let mut expected = Vec::new();
        expected.extend_from_slice(b"CATBIRD-LABYRINTH-WITNESS-CUSTODIAN-V1\0");
        expected.extend_from_slice(&(witness_did.len() as u32).to_be_bytes());
        expected.extend_from_slice(witness_did.as_bytes());
        expected.extend_from_slice(&(canonical.len() as u32).to_be_bytes());
        expected.extend_from_slice(&canonical);
        expected.extend_from_slice(&(binding.signature.len() as u32).to_be_bytes());
        expected.extend_from_slice(&binding.signature);
        assert_eq!(actual, expected);
    }

    #[test]
    fn fetch_verifier_and_verifier_matches_match_canonical_vector() {
        let did = "did:plc:alice1234567890abcdefg";
        let vid = [
            0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54,
            0x32, 0x10,
        ];
        let token = [0x5au8; 32];
        let verifier = fetch_verifier(did, &vid, &token);

        let mut preimage = Vec::new();
        preimage.extend_from_slice(b"catbird.labyrinth.recovery_share.fetch.v1|");
        preimage.extend_from_slice(did.as_bytes());
        preimage.push(b'|');
        preimage.extend_from_slice(b"0123456789abcdeffedcba9876543210");
        preimage.push(b'|');
        preimage.extend_from_slice(&token);
        let expected: [u8; 32] = Sha256::digest(&preimage).into();
        assert_eq!(verifier, expected);
        assert!(verifier_matches(&verifier, &expected));
        assert!(!verifier_matches(&verifier[..31], &expected));
        let mut flipped = expected;
        flipped[0] ^= 0x01;
        assert!(!verifier_matches(&verifier, &flipped));
    }

    #[test]
    fn tombstone_domain_constants_match_canonical_values() {
        assert_eq!(
            TOMBSTONE_HEADER_PREFIX,
            "catbird-labyrinth-recovery-tombstones-v1"
        );
        assert_eq!(
            TOMBSTONE_MAC_DOMAIN,
            b"catbird-labyrinth-recovery-tombstone-mac-v1\0"
        );
    }
}
