//! Offline receipt/device key bindings and recovery custodian bindings (`CB-44`, `CB-48`).

use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};

use crate::{
    ProtocolError, Result,
    epoch_chain::ed25519_verify_strict,
    limits::{ED25519_PUBKEY_LEN, ED25519_SIG_LEN, MAX_EPOCH_NUMBER, MAX_SHARE_GENERATION},
    receipt::{
        AgileReceiptVerifyingKey, AgileSequencerReceipt, SignedSequencerReceipt,
        expected_receipt_key_id, receipt_key_generation, verify_agile_sequencer_receipt,
        verify_sequencer_receipt_sec1,
    },
    transcripts::push_len_prefixed,
};

/// Domain separator for [`RecoveryCustodianBinding`] Ed25519 signatures.
pub const CUSTODIAN_BINDING_DOMAIN_V1: &[u8] = b"CATBIRD-LABYRINTH-CUSTODIAN-BINDING-V1\0";

fn validate_bare_did(did: &str) -> Result<()> {
    if (!did.starts_with("did:web:") && !did.starts_with("did:plc:")) || did.contains('#') {
        return Err(ProtocolError::MalformedReceipt(
            "DID must be bare did:web or did:plc without fragment",
        ));
    }
    Ok(())
}

/// Epoch-scoped sequencer receipt public key binding persisted in encrypted mailbox
/// metadata and `LBYS` client state so historical `I13` receipts verify offline even
/// after the originating `mls-ds` is unreachable or retired (`CB-44`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SequencerReceiptKeyBinding {
    pub sequencer_did: String,
    pub key_id: String,
    pub alg: String,
    pub public_key_sec1: Vec<u8>,
    pub min_epoch: u64,
    pub max_epoch: Option<u64>,
    pub group_context_anchor: Vec<u8>,
    pub observed_at_ms: u64,
}

impl SequencerReceiptKeyBinding {
    /// Returns `true` iff this binding covers `epoch` (`[min_epoch, max_epoch]`).
    pub fn covers_epoch(&self, epoch: u64) -> bool {
        epoch >= self.min_epoch && self.max_epoch.is_none_or(|max| epoch <= max)
    }

    /// Validate structural invariants and algorithm-matched public key encoding
    /// (`"ES256"`, `"ES384"`, or `"ML-DSA-65"`).
    pub fn validate(&self) -> Result<()> {
        validate_bare_did(&self.sequencer_did)?;
        receipt_key_generation(&self.sequencer_did, &self.key_id)?;
        let _ = AgileReceiptVerifyingKey::from_alg_and_bytes(&self.alg, &self.public_key_sec1)?;
        if self.max_epoch.is_some_and(|max| max < self.min_epoch) {
            return Err(ProtocolError::MalformedReceipt(
                "sequencer receipt key binding max_epoch < min_epoch",
            ));
        }
        Ok(())
    }
}

/// Verify a `SignedSequencerReceipt` offline against archived [`SequencerReceiptKeyBinding`]
/// entries covering `signed_receipt.payload.epoch` (`CB-44`).
pub fn verify_receipt_with_bindings<'a>(
    bindings: &'a [SequencerReceiptKeyBinding],
    signed_receipt: &SignedSequencerReceipt,
) -> Result<&'a SequencerReceiptKeyBinding> {
    signed_receipt.payload.validate_structure()?;
    receipt_key_generation(
        &signed_receipt.payload.sequencer_did,
        &signed_receipt.key_id,
    )?;

    let mut matched: Option<&'a SequencerReceiptKeyBinding> = None;
    for binding in bindings {
        if binding.sequencer_did == signed_receipt.payload.sequencer_did
            && binding.key_id == signed_receipt.key_id
        {
            if let Some(prev) = matched
                && prev.public_key_sec1 != binding.public_key_sec1
            {
                return Err(ProtocolError::BadPublicKey(
                    "conflicting public keys for sequencer receipt key_id",
                ));
            }
            if binding.covers_epoch(signed_receipt.payload.epoch) && matched.is_none() {
                matched = Some(binding);
            }
        }
    }

    let Some(binding) = matched else {
        if let Some(other) = bindings
            .iter()
            .find(|b| b.covers_epoch(signed_receipt.payload.epoch))
        {
            return Err(ProtocolError::ReceiptAuthorityMismatch {
                expected: other.sequencer_did.clone(),
                got: signed_receipt.payload.sequencer_did.clone(),
            });
        }
        return Err(ProtocolError::ReceiptKeyIdMismatch {
            expected: expected_receipt_key_id(&signed_receipt.payload.sequencer_did),
            got: signed_receipt.key_id.clone(),
        });
    };

    if binding.alg != "ES256" {
        return Err(ProtocolError::MalformedReceipt(
            "unsupported receipt algorithm; expected ES256",
        ));
    }
    verify_sequencer_receipt_sec1(
        &binding.public_key_sec1,
        &binding.sequencer_did,
        signed_receipt,
    )?;
    Ok(binding)
}

/// Verify an [`AgileSequencerReceipt`] offline against archived
/// [`SequencerReceiptKeyBinding`] entries (`"ES256"`, `"ES384"`, or `"ML-DSA-65"`).
pub fn verify_agile_receipt_with_bindings<'a>(
    bindings: &'a [SequencerReceiptKeyBinding],
    signed_receipt: &AgileSequencerReceipt,
) -> Result<&'a SequencerReceiptKeyBinding> {
    signed_receipt.payload.validate_structure()?;
    receipt_key_generation(
        &signed_receipt.payload.sequencer_did,
        &signed_receipt.key_id,
    )?;

    let mut matched: Option<&'a SequencerReceiptKeyBinding> = None;
    for binding in bindings {
        if binding.sequencer_did == signed_receipt.payload.sequencer_did
            && binding.key_id == signed_receipt.key_id
        {
            if let Some(prev) = matched
                && (prev.public_key_sec1 != binding.public_key_sec1 || prev.alg != binding.alg)
            {
                return Err(ProtocolError::BadPublicKey(
                    "conflicting public keys for sequencer receipt key_id",
                ));
            }
            if binding.covers_epoch(signed_receipt.payload.epoch) && matched.is_none() {
                matched = Some(binding);
            }
        }
    }

    let Some(binding) = matched else {
        if let Some(other) = bindings
            .iter()
            .find(|b| b.covers_epoch(signed_receipt.payload.epoch))
        {
            return Err(ProtocolError::ReceiptAuthorityMismatch {
                expected: other.sequencer_did.clone(),
                got: signed_receipt.payload.sequencer_did.clone(),
            });
        }
        return Err(ProtocolError::ReceiptKeyIdMismatch {
            expected: expected_receipt_key_id(&signed_receipt.payload.sequencer_did),
            got: signed_receipt.key_id.clone(),
        });
    };

    let vk = AgileReceiptVerifyingKey::from_alg_and_bytes(&binding.alg, &binding.public_key_sec1)?;
    verify_agile_sequencer_receipt(&vk, &binding.sequencer_did, signed_receipt)?;
    Ok(binding)
}

/// Historical conversation leaf key binding archived for offline `[CB-27]`
/// sender attestation verification when the delivery service is unreachable.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct MemberDeviceKeyBinding {
    pub account_did: String,
    pub device_id: String,
    pub signing_public_key: [u8; ED25519_PUBKEY_LEN],
    pub joined_seq: u64,
    pub removed_seq: Option<u64>,
}

impl MemberDeviceKeyBinding {
    /// Returns `true` iff this device leaf was active at conversation seq `seq`.
    pub fn active_at(&self, seq: u64) -> bool {
        self.joined_seq <= seq && self.removed_seq.is_none_or(|r| seq < r)
    }

    /// Validate structural invariants and Ed25519 key encoding.
    pub fn validate(&self) -> Result<()> {
        validate_bare_did(&self.account_did)?;
        if self.device_id.is_empty() || self.device_id.contains('#') {
            return Err(ProtocolError::MalformedReceipt(
                "member device_id must be non-empty without '#'",
            ));
        }
        VerifyingKey::from_bytes(&self.signing_public_key)
            .map_err(|_| ProtocolError::BadPublicKey("invalid Ed25519 member device key"))?;
        if self.removed_seq.is_some_and(|r| r < self.joined_seq) {
            return Err(ProtocolError::MalformedReceipt(
                "member device binding removed_seq < joined_seq",
            ));
        }
        Ok(())
    }
}

/// Signed binding pinning an account's active v3 recovery custodian (`CB-48`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RecoveryCustodianBinding {
    pub account_did: String,
    pub custodian_did: String,
    pub share_generation: u64,
    pub prev_custodian_did: Option<String>,
    pub epoch_number: u64,
    pub signer_device_id: String,
    pub signature: Vec<u8>,
}

impl RecoveryCustodianBinding {
    /// Validate structural invariants (excluding signature verification).
    pub fn validate_structure(&self) -> Result<()> {
        validate_bare_did(&self.account_did)?;
        validate_bare_did(&self.custodian_did)?;
        if let Some(prev) = &self.prev_custodian_did {
            validate_bare_did(prev)?;
        }
        if self.signer_device_id.is_empty() {
            return Err(ProtocolError::MalformedEpochChain(
                "custodian binding signer_device_id must be non-empty",
            ));
        }
        if self.share_generation > MAX_SHARE_GENERATION {
            return Err(ProtocolError::MalformedEpochChain(
                "custodian binding share_generation exceeds 2^63 - 1",
            ));
        }
        if self.epoch_number > MAX_EPOCH_NUMBER {
            return Err(ProtocolError::MalformedEpochChain(
                "custodian binding epoch_number exceeds 2^40",
            ));
        }
        Ok(())
    }

    /// Domain-separated canonical signable transcript (`CATBIRD-LABYRINTH-CUSTODIAN-BINDING-V1\0`).
    pub fn canonical_signable_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(192);
        out.extend_from_slice(CUSTODIAN_BINDING_DOMAIN_V1);
        push_len_prefixed(&mut out, self.account_did.as_bytes());
        push_len_prefixed(&mut out, self.custodian_did.as_bytes());
        out.extend_from_slice(&self.share_generation.to_be_bytes());
        match &self.prev_custodian_did {
            Some(prev) => {
                out.push(1);
                push_len_prefixed(&mut out, prev.as_bytes());
            }
            None => out.push(0),
        }
        out.extend_from_slice(&self.epoch_number.to_be_bytes());
        push_len_prefixed(&mut out, self.signer_device_id.as_bytes());
        out
    }

    /// Sign this binding with `signing_key`, populating `self.signature`.
    pub fn sign(&mut self, signing_key: &SigningKey) -> Result<()> {
        self.validate_structure()?;
        let msg = self.canonical_signable_bytes();
        let sig: Signature = signing_key.sign(&msg);
        self.signature = sig.to_bytes().to_vec();
        Ok(())
    }

    /// Verify `self.signature` strictly under `verifying_key`.
    pub fn verify(&self, verifying_key: &VerifyingKey) -> Result<()> {
        self.validate_structure()?;
        let sig_bytes: [u8; ED25519_SIG_LEN] =
            self.signature.as_slice().try_into().map_err(|_| {
                ProtocolError::BadEpochSignature("custodian binding signature must be 64 bytes")
            })?;
        let sig = Signature::from_bytes(&sig_bytes);
        let msg = self.canonical_signable_bytes();
        verifying_key
            .verify_strict(&msg, &sig)
            .map_err(|_| ProtocolError::BadEpochSignature("custodian binding signature invalid"))
    }

    /// Verify `self.signature` strictly under raw 32-byte Ed25519 public key bytes.
    pub fn verify_bytes(&self, verifying_key: &[u8; ED25519_PUBKEY_LEN]) -> Result<()> {
        self.validate_structure()?;
        let sig_bytes: [u8; ED25519_SIG_LEN] =
            self.signature.as_slice().try_into().map_err(|_| {
                ProtocolError::BadEpochSignature("custodian binding signature must be 64 bytes")
            })?;
        let msg = self.canonical_signable_bytes();
        ed25519_verify_strict(verifying_key, &msg, &sig_bytes)
    }

    /// Validate strictly monotonic `share_generation` and `prev_custodian_did` chaining.
    pub fn validate_transition(prev: Option<&Self>, next: &Self) -> Result<()> {
        next.validate_structure()?;
        match prev {
            None => {
                if next.prev_custodian_did.is_some() {
                    return Err(ProtocolError::MalformedEpochChain(
                        "initial custodian binding must not set prev_custodian_did",
                    ));
                }
                Ok(())
            }
            Some(prev) => {
                prev.validate_structure()?;
                if next.account_did != prev.account_did {
                    return Err(ProtocolError::MalformedEpochChain(
                        "custodian binding account_did mismatch",
                    ));
                }
                if next.share_generation <= prev.share_generation {
                    return Err(ProtocolError::EpochRollback {
                        latest_seq: next.share_generation,
                        floor_seq: prev.share_generation,
                    });
                }
                if next.prev_custodian_did.as_deref() != Some(prev.custodian_did.as_str()) {
                    return Err(ProtocolError::MalformedEpochChain(
                        "custodian binding prev_custodian_did does not chain from prior custodian",
                    ));
                }
                if next.epoch_number < prev.epoch_number {
                    return Err(ProtocolError::EpochRollback {
                        latest_seq: next.epoch_number,
                        floor_seq: prev.epoch_number,
                    });
                }
                Ok(())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use p256::ecdsa::SigningKey as P256SigningKey;

    use super::*;
    use crate::receipt::{
        SequencerReceiptPayload, compute_archive_commitment, sign_sequencer_receipt,
    };

    #[test]
    fn receipt_binding_covers_epoch_and_verifies_migration_offline() {
        let sk1 = P256SigningKey::from_bytes((&[0x11u8; 32]).into()).unwrap();
        let sk2 = P256SigningKey::from_bytes((&[0x22u8; 32]).into()).unwrap();
        let ds1 = "did:web:ds1.example";
        let ds2 = "did:web:ds2.example";
        let kid1 = expected_receipt_key_id(ds1);
        let kid2 = expected_receipt_key_id(ds2);

        let b1 = SequencerReceiptKeyBinding {
            sequencer_did: ds1.to_owned(),
            key_id: kid1.clone(),
            alg: "ES256".to_owned(),
            public_key_sec1: sk1.verifying_key().to_sec1_point(true).as_bytes().to_vec(),
            min_epoch: 0,
            max_epoch: Some(4),
            group_context_anchor: b"gc-0".to_vec(),
            observed_at_ms: 1000,
        };
        let b2 = SequencerReceiptKeyBinding {
            sequencer_did: ds2.to_owned(),
            key_id: kid2.clone(),
            alg: "ES256".to_owned(),
            public_key_sec1: sk2.verifying_key().to_sec1_point(true).as_bytes().to_vec(),
            min_epoch: 5,
            max_epoch: None,
            group_context_anchor: b"gc-5".to_vec(),
            observed_at_ms: 2000,
        };
        assert!(b1.covers_epoch(0));
        assert!(b1.covers_epoch(4));
        assert!(!b1.covers_epoch(5));
        assert!(!b2.covers_epoch(4));
        assert!(b2.covers_epoch(5));

        let bindings = [b1, b2];
        let payload_e3 = SequencerReceiptPayload {
            sequencer_did: ds1.to_owned(),
            conversation_id: "conv-1".to_owned(),
            group_id: vec![0xaa; 32],
            epoch: 3,
            sender_device_did_url: "did:plc:alice#dev1".to_owned(),
            entry_id: "e-3".to_owned(),
            archive_commitment: compute_archive_commitment(&[7; 32], b"msg3"),
            seq: 1,
            issued_at_ms: 1500,
        };
        let r3 = sign_sequencer_receipt(&sk1, &kid1, &payload_e3).unwrap();
        assert_eq!(
            verify_receipt_with_bindings(&bindings, &r3)
                .unwrap()
                .sequencer_did,
            ds1
        );

        let payload_e5 = SequencerReceiptPayload {
            sequencer_did: ds2.to_owned(),
            epoch: 5,
            entry_id: "e-5".to_owned(),
            seq: 2,
            ..payload_e3.clone()
        };
        let r5 = sign_sequencer_receipt(&sk2, &kid2, &payload_e5).unwrap();
        assert_eq!(
            verify_receipt_with_bindings(&bindings, &r5)
                .unwrap()
                .sequencer_did,
            ds2
        );

        // Wrong epoch range for ds1 must fail closed.
        let forged_e5_with_ds1 = SequencerReceiptPayload {
            epoch: 5,
            ..payload_e3
        };
        let forged = sign_sequencer_receipt(&sk1, &kid1, &forged_e5_with_ds1).unwrap();
        assert!(matches!(
            verify_receipt_with_bindings(&bindings, &forged),
            Err(ProtocolError::ReceiptAuthorityMismatch { .. })
        ));
    }

    #[test]
    fn custodian_binding_sign_verify_and_monotonic_transition() {
        let sk = SigningKey::from_bytes(&[0x33u8; 32]);
        let vk = sk.verifying_key();

        let mut b1 = RecoveryCustodianBinding {
            account_did: "did:plc:alice0000000000000000000".to_owned(),
            custodian_did: "did:web:rec1.example".to_owned(),
            share_generation: 1,
            prev_custodian_did: None,
            epoch_number: 2,
            signer_device_id: "dev-1".to_owned(),
            signature: Vec::new(),
        };
        b1.sign(&sk).unwrap();
        b1.verify(&vk).unwrap();
        RecoveryCustodianBinding::validate_transition(None, &b1).unwrap();

        let mut b2 = RecoveryCustodianBinding {
            account_did: b1.account_did.clone(),
            custodian_did: "did:web:rec2.example".to_owned(),
            share_generation: 2,
            prev_custodian_did: Some("did:web:rec1.example".to_owned()),
            epoch_number: 3,
            signer_device_id: "dev-1".to_owned(),
            signature: Vec::new(),
        };
        b2.sign(&sk).unwrap();
        b2.verify(&vk).unwrap();
        RecoveryCustodianBinding::validate_transition(Some(&b1), &b2).unwrap();

        // Rollback of share_generation fails.
        let mut rollback = b2.clone();
        rollback.share_generation = 1;
        rollback.sign(&sk).unwrap();
        assert!(matches!(
            RecoveryCustodianBinding::validate_transition(Some(&b1), &rollback),
            Err(ProtocolError::EpochRollback { .. })
        ));

        // Broken prev_custodian_did fails.
        let mut bad_prev = b2.clone();
        bad_prev.prev_custodian_did = Some("did:web:wrong.example".to_owned());
        bad_prev.sign(&sk).unwrap();
        assert!(RecoveryCustodianBinding::validate_transition(Some(&b1), &bad_prev).is_err());

        // Tampered custodian fails signature verification.
        let mut tampered = b2.clone();
        tampered.custodian_did = "did:web:evil.example".to_owned();
        assert!(tampered.verify(&vk).is_err());
    }

    #[test]
    fn custodian_binding_numbers_are_bounded() {
        let binding = |share_generation, epoch_number| RecoveryCustodianBinding {
            account_did: "did:plc:alicealicealicealicealic".to_owned(),
            custodian_did: "did:web:rec1.catbird.test".to_owned(),
            share_generation,
            prev_custodian_did: None,
            epoch_number,
            signer_device_id: "dev-1".to_owned(),
            signature: Vec::new(),
        };
        let max_generation = i64::MAX as u64;
        let max_epoch = 1u64 << 40;
        binding(max_generation, max_epoch)
            .validate_structure()
            .unwrap();
        for bad in [binding(max_generation + 1, 0), binding(1, max_epoch + 1)] {
            assert!(matches!(
                bad.validate_structure(),
                Err(ProtocolError::MalformedEpochChain(_))
            ));
        }
    }
}
