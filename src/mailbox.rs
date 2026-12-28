//! Per-epoch mailbox keys, `membersHash` (`Gate 2`), the epoch head, and its
//! signatures (SPEC §5.2–5.3; [CB-1], [CB-10], [CB-18]).

use labyrinth_protocol::epoch_chain::{
    EpochPublicHeader, MemberBinding, compute_epoch_head, compute_members_hash,
};
use subtle::ConstantTimeEq as _;

use crate::device::DevicePublic;
use crate::encoding::{MINOS_SALT, fmt_u64_stack, kdf32};
use crate::hpke::X25519Public;
use crate::hpke::hawk::{
    HAWK_ENC_PUBLIC_LEN, HawkAuthPublic, HawkAuthSecret, HawkEncPublic, HawkEncSecret,
    hawk_derive_auth, hawk_derive_enc,
};
use crate::sign::{TransportSigner, XSigningKey, XVerifyingKey, verify_transport};
use crate::{Error, Result};

/// The three v1.1 mailbox keypairs of one epoch, derived from its root key.
#[derive(Clone)]
pub struct MailboxKeys {
    pub auth_secret: HawkAuthSecret,
    pub auth_public: HawkAuthPublic,
    pub enc_secret: HawkEncSecret,
    pub enc_public: HawkEncPublic,
    pub sig_secret: XSigningKey,
    pub sig_public: XVerifyingKey,
}

impl MailboxKeys {
    /// Derive the mailbox keypairs for epoch `seq` from its root key (p.27).
    pub fn derive(epoch_root: &[u8; 32], seq: u64) -> Self {
        let mut seq_buf = [0u8; 20];
        let seq_str = fmt_u64_stack(seq, &mut seq_buf);
        let kdf_label = |prefix: &[u8]| -> zeroize::Zeroizing<[u8; 32]> {
            let mut info = [0u8; 96];
            let len = prefix.len() + seq_str.len();
            info[..prefix.len()].copy_from_slice(prefix);
            info[prefix.len()..len].copy_from_slice(seq_str);
            zeroize::Zeroizing::new(kdf32(epoch_root, Some(&MINOS_SALT), &info[..len]))
        };
        let auth_seed = kdf_label(b"minos.kdf.export_root_key.auth_keypair:epoch_number=");
        let enc_seed = kdf_label(b"minos.kdf.export_root_key.encryption_keypair:epoch_number=");
        let sig_priv = kdf_label(b"minos.kdf.export_root_key.signing_keypair:epoch_number=");
        let (auth_secret, auth_public) = hawk_derive_auth(&auth_seed);
        let (enc_secret, enc_public) = hawk_derive_enc(&enc_seed);
        let sig_secret = XSigningKey::from_bytes(*sig_priv);
        let sig_public = sig_secret.public();
        Self {
            auth_secret,
            auth_public,
            enc_secret,
            enc_public,
            sig_secret,
            sig_public,
        }
    }

    /// The public half, as published in `epochPublic`.
    pub fn public(&self) -> MailboxPublicKeys {
        MailboxPublicKeys {
            auth: self.auth_public,
            enc: self.enc_public.clone(),
            sig: self.sig_public,
        }
    }

    /// Compare public halves without cloning the 1,184-byte ML-KEM encapsulation key.
    #[inline]
    pub(crate) fn matches_public(&self, other: &MailboxPublicKeys) -> bool {
        self.auth_public == other.auth
            && self.sig_public == other.sig
            && self.enc_public == other.enc
    }
}

/// Public mailbox keys of one epoch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MailboxPublicKeys {
    pub auth: HawkAuthPublic,
    pub enc: HawkEncPublic,
    pub sig: XVerifyingKey,
}

/// Compute `membersHash` (`SHA-256` over sorted active `(device_key_pub, epoch_storage_key_pub, is_virtual)`).
pub fn members_hash_for_devices(devices: &[DevicePublic]) -> Result<[u8; 32]> {
    let bindings: Vec<MemberBinding> = devices.iter().map(DevicePublic::member_binding).collect();
    compute_members_hash(&bindings).map_err(|_| Error::Malformed("invalid epoch member set"))
}

/// `get_epoch_head` ([CB-1], `Gate 2` `membersHash` bound) via `labyrinth-protocol`.
pub fn epoch_head(
    seq: u64,
    keys: &MailboxPublicKeys,
    members_hash: &[u8; 32],
    prev_head: Option<&[u8; 32]>,
    did: &str,
) -> [u8; 32] {
    if keys.enc.mlkem.len() == HAWK_ENC_PUBLIC_LEN - 32 {
        let mut enc_bytes = [0u8; HAWK_ENC_PUBLIC_LEN];
        enc_bytes[..32].copy_from_slice(&keys.enc.x25519.0);
        enc_bytes[32..].copy_from_slice(&keys.enc.mlkem);
        return compute_epoch_head(
            seq,
            &keys.auth.0,
            &enc_bytes,
            &keys.sig.0,
            members_hash,
            prev_head,
            did,
        );
    }
    compute_epoch_head(
        seq,
        &keys.auth.0,
        &keys.enc.to_bytes(),
        &keys.sig.0,
        members_hash,
        prev_head,
        did,
    )
}

const SELF_SIG_PREFIX: &[u8] = labyrinth_protocol::transcripts::EPOCH_SELF_SIG_PREFIX;
const PREV_SIG_PREFIX: &[u8] = labyrinth_protocol::transcripts::EPOCH_PREV_SIG_PREFIX;
const ATTEST_PREFIX: &str = labyrinth_protocol::transcripts::EPOCH_ATTEST_PREFIX;

#[inline]
fn prefixed_self(head: &[u8; 32]) -> [u8; SELF_SIG_PREFIX.len() + 32] {
    let mut out = [0u8; SELF_SIG_PREFIX.len() + 32];
    out[..SELF_SIG_PREFIX.len()].copy_from_slice(SELF_SIG_PREFIX);
    out[SELF_SIG_PREFIX.len()..].copy_from_slice(head);
    out
}

#[inline]
fn prefixed_prev(head: &[u8; 32]) -> [u8; PREV_SIG_PREFIX.len() + 32] {
    let mut out = [0u8; PREV_SIG_PREFIX.len() + 32];
    out[..PREV_SIG_PREFIX.len()].copy_from_slice(PREV_SIG_PREFIX);
    out[PREV_SIG_PREFIX.len()..].copy_from_slice(head);
    out
}

fn with_attest_message<R>(did: &str, head: &[u8; 32], f: impl FnOnce(&[u8]) -> R) -> R {
    let total = ATTEST_PREFIX.len() + did.len() + 1 + 32;
    if total <= 512 {
        let mut buf = [0u8; 512];
        let p = ATTEST_PREFIX.len();
        buf[..p].copy_from_slice(ATTEST_PREFIX.as_bytes());
        buf[p..p + did.len()].copy_from_slice(did.as_bytes());
        buf[p + did.len()] = b':';
        buf[p + did.len() + 1..total].copy_from_slice(head);
        f(&buf[..total])
    } else {
        let mut v = Vec::with_capacity(total);
        v.extend_from_slice(ATTEST_PREFIX.as_bytes());
        v.extend_from_slice(did.as_bytes());
        v.push(b':');
        v.extend_from_slice(head);
        f(&v)
    }
}

/// [CB-18] binding of an epoch head to a chat device transport key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransportAttestation {
    pub transport_public_key: [u8; 32],
    pub sig: [u8; 64],
}

/// Everything a sender needs about a recipient's epoch (`defs#epochPublic`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EpochPublic {
    pub seq: u64,
    pub keys: MailboxPublicKeys,
    pub members_hash: [u8; 32],
    pub prev_head: Option<[u8; 32]>,
    pub head: [u8; 32],
    pub self_sig: [u8; 64],
    pub prev_sig: Option<[u8; 64]>,
    pub attestation: TransportAttestation,
}

impl EpochPublic {
    /// True when this epoch starts a chain (initial epoch 0 or a post-purge
    /// restarted genesis at `restartEpochNumber` with no predecessor).
    pub fn is_genesis(&self) -> bool {
        self.prev_head.is_none() && self.prev_sig.is_none()
    }

    /// Build and sign the public record for an epoch the caller just opened.
    /// `prev_sig_key` is the previous epoch's mailbox signing key (`None` for
    /// epoch 0 or a post-purge restarted genesis).
    pub fn sign(
        did: &str,
        seq: u64,
        keys: &MailboxKeys,
        members_hash: [u8; 32],
        prev_head: Option<[u8; 32]>,
        prev_sig_key: Option<&XSigningKey>,
        transport: &dyn TransportSigner,
    ) -> Result<Self> {
        if prev_head.is_some() != prev_sig_key.is_some() || (seq == 0 && prev_head.is_some()) {
            return Err(Error::Malformed("epoch chain inputs inconsistent"));
        }
        let public = keys.public();
        let head = epoch_head(seq, &public, &members_hash, prev_head.as_ref(), did);
        let self_sig = keys.sig_secret.sign(&prefixed_self(&head))?;
        let prev_sig = prev_sig_key
            .map(|k| k.sign(&prefixed_prev(&head)))
            .transpose()?;
        let attestation = TransportAttestation {
            transport_public_key: transport.transport_public_key(),
            sig: with_attest_message(did, &head, |msg| transport.sign_transport(msg)),
        };
        Ok(Self {
            seq,
            keys: public,
            members_hash,
            prev_head,
            head,
            self_sig,
            prev_sig,
            attestation,
        })
    }

    /// Verify the head, the self signature, the attestation, and — when the
    /// previous epoch's public record is given — the chain link to it.
    pub fn verify(&self, did: &str, previous: Option<&EpochPublic>) -> Result<()> {
        self.keys.enc.validate()?;
        let expected = epoch_head(
            self.seq,
            &self.keys,
            &self.members_hash,
            self.prev_head.as_ref(),
            did,
        );
        if !bool::from(expected.ct_eq(&self.head)) {
            return Err(Error::Malformed("epoch head mismatch"));
        }
        self.keys
            .sig
            .verify(&prefixed_self(&self.head), &self.self_sig)?;
        with_attest_message(did, &self.head, |msg| {
            verify_transport(
                &self.attestation.transport_public_key,
                msg,
                &self.attestation.sig,
            )
        })?;
        if self.prev_head.is_some() != self.prev_sig.is_some() {
            return Err(Error::Malformed("epoch chain link fields inconsistent"));
        }
        if self.seq == 0 {
            if self.prev_head.is_some() {
                return Err(Error::Malformed("epoch 0 has a predecessor"));
            }
            if previous.is_some() {
                return Err(Error::Malformed("epoch 0 cannot link to a predecessor"));
            }
            return Ok(());
        }
        if let Some(prev) = previous {
            self.verify_link(prev.seq, &prev.head, &prev.keys.sig)?;
        }
        Ok(())
    }

    /// Verify that `active_devices` hashes to `self.members_hash` (`Gate 2`).
    pub fn verify_members(&self, active_devices: &[DevicePublic]) -> Result<()> {
        let computed = members_hash_for_devices(active_devices)?;
        if bool::from(computed.ct_eq(&self.members_hash)) {
            Ok(())
        } else {
            Err(Error::Malformed("epoch members_hash mismatch"))
        }
    }

    /// Check only the chain link to the previous epoch.
    pub fn verify_link(
        &self,
        prev_seq: u64,
        prev_head: &[u8; 32],
        prev_sig_key: &XVerifyingKey,
    ) -> Result<()> {
        let prev_sig = self.prev_sig.ok_or(Error::Malformed("missing prev_sig"))?;
        if prev_seq.checked_add(1) != Some(self.seq) || Some(*prev_head) != self.prev_head {
            return Err(Error::Malformed("epoch chain broken"));
        }
        prev_sig_key.verify(&prefixed_prev(&self.head), &prev_sig)
    }

    /// Sign a canonical `PARTRIDGE-PROMOTE-V1:` `promotionSig` (also reusable as
    /// `recoveryChainProof`) binding `(did, device_id, caller_signing_key, self.head)`
    /// under `epoch_signing_secret` (either this epoch's or its predecessor's signing secret).
    pub fn sign_promotion_sig(
        &self,
        epoch_signing_secret: &XSigningKey,
        did: &str,
        device_id: &str,
        caller_signing_key: &[u8; 32],
    ) -> Result<[u8; 64]> {
        sign_promotion_sig_for(
            epoch_signing_secret,
            did,
            device_id,
            caller_signing_key,
            &self.head,
        )
    }

    /// Verify a `PARTRIDGE-PROMOTE-V1:` `promotionSig` against `prev_signing_pubkey`
    /// (if provided) or `self.keys.sig`.
    pub fn verify_promotion_sig(
        &self,
        did: &str,
        device_id: &str,
        caller_signing_key: &[u8; 32],
        prev_signing_pubkey: Option<&XVerifyingKey>,
        promotion_sig: &[u8; 64],
    ) -> Result<()> {
        let caller_vk = ed25519_dalek::VerifyingKey::from_bytes(caller_signing_key)
            .map_err(|_| Error::BadPublicKey)?;
        let prev_pk = prev_signing_pubkey.map(XVerifyingKey::to_x25519_public);
        let cur_pk = self.keys.sig.to_x25519_public();
        labyrinth_protocol::epoch_chain::verify_promotion_sig_typed(
            did,
            device_id,
            &caller_vk,
            &self.head,
            prev_pk.as_ref(),
            &cur_pk,
            promotion_sig,
        )
        .map_err(|_| Error::BadSignature)
    }

    /// Convert to [`labyrinth_protocol::epoch_chain::EpochPublicHeader`].
    pub fn to_protocol_header(&self) -> EpochPublicHeader {
        EpochPublicHeader {
            seq: self.seq,
            auth_pubkey: self.keys.auth.0,
            encryption_pubkey: self.keys.enc.to_bytes(),
            signing_pubkey: self.keys.sig.0,
            members_hash: self.members_hash,
            prev_head: self.prev_head,
            head: self.head,
            self_sig: self.self_sig,
            prev_sig: self.prev_sig,
            attestation_pubkey: self.attestation.transport_public_key,
            attestation_sig: self.attestation.sig,
        }
    }

    /// Parse from [`labyrinth_protocol::epoch_chain::EpochPublicHeader`].
    pub fn from_protocol_header(h: &EpochPublicHeader) -> Result<Self> {
        Ok(Self {
            seq: h.seq,
            keys: MailboxPublicKeys {
                auth: X25519Public(h.auth_pubkey),
                enc: HawkEncPublic::from_bytes(&h.encryption_pubkey)?,
                sig: XVerifyingKey(h.signing_pubkey),
            },
            members_hash: h.members_hash,
            prev_head: h.prev_head,
            head: h.head,
            self_sig: h.self_sig,
            prev_sig: h.prev_sig,
            attestation: TransportAttestation {
                transport_public_key: h.attestation_pubkey,
                sig: h.attestation_sig,
            },
        })
    }
}

/// Sign a `PARTRIDGE-PROMOTE-V1:` `promotionSig` over an explicit `head`, drawing
/// the XEdDSA nonce from [`crate::encoding::random`] so seeded simulator runs replay.
pub(crate) fn sign_promotion_sig_for(
    epoch_signing_secret: &XSigningKey,
    did: &str,
    device_id: &str,
    caller_signing_key: &[u8; 32],
    head: &[u8; 32],
) -> Result<[u8; 64]> {
    let secret = epoch_signing_secret.to_x25519_static_secret();
    let caller_vk = ed25519_dalek::VerifyingKey::from_bytes(caller_signing_key)
        .map_err(|_| Error::BadPublicKey)?;
    let mut z = zeroize::Zeroizing::new([0u8; 64]);
    crate::encoding::random(z.as_mut())?;
    labyrinth_protocol::epoch_chain::sign_promotion_sig_with_z_typed(
        &secret, did, device_id, &caller_vk, head, &z,
    )
    .map_err(|_| Error::Malformed("invalid promotionSig inputs"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::device::DeviceSecrets;
    use crate::sign::Ed25519Transport;

    fn transport() -> Ed25519Transport {
        Ed25519Transport(ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]))
    }

    #[test]
    fn chain_of_three_verifies_and_detects_tampering() {
        let did = "did:plc:testvector";
        let t = transport();
        let dev = DeviceSecrets::generate().unwrap();
        let mh = members_hash_for_devices(std::slice::from_ref(dev.public())).unwrap();

        let k0 = MailboxKeys::derive(&[1u8; 32], 0);
        let e0 = EpochPublic::sign(did, 0, &k0, mh, None, None, &t).unwrap();
        e0.verify(did, None).unwrap();
        let k1 = MailboxKeys::derive(&[2u8; 32], 1);
        let e1 =
            EpochPublic::sign(did, 1, &k1, mh, Some(e0.head), Some(&k0.sig_secret), &t).unwrap();
        e1.verify(did, Some(&e0)).unwrap();
        let k2 = MailboxKeys::derive(&[3u8; 32], 2);
        let e2 =
            EpochPublic::sign(did, 2, &k2, mh, Some(e1.head), Some(&k1.sig_secret), &t).unwrap();
        e2.verify(did, Some(&e1)).unwrap();

        assert!(e1.verify("did:plc:other", Some(&e0)).is_err());
        assert!(e2.verify(did, Some(&e0)).is_err());
        let mut bad = e1.clone();
        bad.keys.auth.0[0] ^= 1;
        assert!(bad.verify(did, Some(&e0)).is_err());
        let forged =
            EpochPublic::sign(did, 1, &k1, mh, Some(e0.head), Some(&k2.sig_secret), &t).unwrap();
        assert!(forged.verify(did, Some(&e0)).is_err());
    }

    #[test]
    fn half_linked_above_epoch_zero_is_rejected_and_restarted_genesis_verifies_standalone() {
        let did = "did:plc:testvector";
        let t = transport();
        let mh = [0x42u8; 32];
        let k0 = MailboxKeys::derive(&[1u8; 32], 0);
        let e0 = EpochPublic::sign(did, 0, &k0, mh, None, None, &t).unwrap();
        let k1 = MailboxKeys::derive(&[2u8; 32], 1);
        let keys = k1.public();
        let head = epoch_head(1, &keys, &mh, None, did);
        let forged_half_link = EpochPublic {
            seq: 1,
            keys,
            members_hash: mh,
            prev_head: None,
            head,
            self_sig: k1.sig_secret.sign(&prefixed_self(&head)).unwrap(),
            prev_sig: Some([0u8; 64]),
            attestation: TransportAttestation {
                transport_public_key: t.transport_public_key(),
                sig: with_attest_message(did, &head, |m| t.sign_transport(m)),
            },
        };
        assert!(forged_half_link.verify(did, None).is_err());

        // Epoch 0 may never carry a predecessor.
        assert!(
            EpochPublic::sign(did, 0, &k0, mh, Some(e0.head), Some(&k0.sig_secret), &t).is_err()
        );

        // Post-purge restarted genesis at seq > 0 with neither prev_head nor prev_sig
        // verifies standalone, chains forward to seq + 1, and cannot link to an older epoch.
        let k2 = MailboxKeys::derive(&[3u8; 32], 2);
        let restart = EpochPublic::sign(did, 2, &k2, mh, None, None, &t).unwrap();
        assert!(restart.is_genesis());
        restart.verify(did, None).unwrap();
        assert!(restart.verify(did, Some(&e0)).is_err());

        let k3 = MailboxKeys::derive(&[4u8; 32], 3);
        let next = EpochPublic::sign(
            did,
            3,
            &k3,
            mh,
            Some(restart.head),
            Some(&k2.sig_secret),
            &t,
        )
        .unwrap();
        assert!(!next.is_genesis());
        next.verify(did, Some(&restart)).unwrap();
    }
}
