//! Forward and backward chaining (SPEC §5.1, §5.4–5.5, Gate 2, `I16`).

use zeroize::Zeroizing;

use super::{
    EpochKeys, EpochMemberRecord, EpochRecord, EpochSecret, METADATA_AAD, PendingEpoch,
    entropy_aad, parse_seq, root_from_entropy, verify_member, verify_public,
};
use crate::aead::{self, Suite};
use crate::device::DevicePublic;
use crate::hpke::hawk::{HawkEncSecret, hawk_decrypt_with_psk};
use crate::mailbox::EpochPublic;
use crate::vault_key_table::VaultKeyTable;
use crate::{Error, Result};

/// Outcome of stepping one epoch backward from `cur` along `record`.
#[derive(Clone, Debug)]
pub enum BackwardStep {
    /// Normal backward-chained predecessor epoch recovered from `encrypted_prev_root`.
    Previous(EpochSecret),
    /// Reached a verified explicit user-triggered Hard Shred Compaction Cut boundary
    /// (`compaction_cut == true && encrypted_prev_root.is_none() && seq > 0`).
    /// Pre-cut epoch roots are permanently unrecoverable; use the epoch's
    /// authenticated [`VaultKeyTable`] for surviving items.
    HardShredBoundary {
        cut_epoch: u64,
        compacted_through_epoch: u64,
    },
}

/// The backend's view of an epoch that a device wants to chain into.
pub struct OpenedEpoch<'a> {
    /// Backend-assigned id of the new epoch.
    pub epoch_id: &'a str,
    pub record: &'a EpochRecord,
    /// The chaining device's membership of the new epoch (with entropy).
    pub my_member: &'a EpochMemberRecord,
    /// The opener's device record (`record.opened_by`).
    pub opener: &'a DevicePublic,
    /// The opener's membership of the previous epoch (`Some` for normal rotations;
    /// `None` only when `opener` was newly enrolled via atomic Gate 3 `E -> E+1`
    /// rotation, which is still authenticated by `prev_sig` under `prev`'s mailbox
    /// signing key + `dist_psk` + `back_link` + chat attestation!).
    pub opener_prev_member: Option<&'a EpochMemberRecord>,
}

/// Derive the epoch after `prev` from `Hawk + PSK` entropy addressed to `my_storage`.
pub fn forward_chain(
    did: &str,
    prev: &EpochSecret,
    prev_public: &EpochPublic,
    opened: &OpenedEpoch<'_>,
    my_storage: &HawkEncSecret,
    my_is_virtual: bool,
) -> Result<EpochSecret> {
    let record = opened.record;
    let seq = prev
        .seq
        .checked_add(1)
        .ok_or(Error::Malformed("epoch sequence overflow"))?;
    if record.public.seq != seq || opened.my_member.seq != seq {
        return Err(Error::Malformed("epoch sequence mismatch"));
    }
    verify_public(prev, prev_public)?;

    let opener = opened.opener;
    let opener_auth = opener.verified_auth_key()?;
    if opener.device_key_pub != record.opened_by {
        return Err(Error::Malformed("epoch opener mismatch"));
    }
    if let Some(opener_prev) = opened.opener_prev_member {
        if opener_prev.device_key_pub != opener.device_key_pub {
            return Err(Error::Malformed("epoch opener mismatch"));
        }
        verify_member(prev, opener_prev, opener.is_virtual)?;
    }

    let ct = opened
        .my_member
        .encrypted_entropy
        .as_deref()
        .ok_or(Error::NotEpochMember)?;
    let (chain_key, psk) = prev.chaining_keys();
    let pt = Zeroizing::new(hawk_decrypt_with_psk(
        &my_storage.public(),
        my_storage,
        &opener_auth,
        psk.as_slice(),
        &entropy_aad(seq),
        ct,
    )?);
    let entropy: &[u8; 32] = pt
        .as_slice()
        .try_into()
        .map_err(|_| Error::Malformed("entropy length"))?;
    let epoch = PendingEpoch::new(seq, root_from_entropy(entropy, &chain_key));

    verify_public(&epoch, &record.public)?;
    record.public.verify(did, Some(prev_public))?;
    record.verify_revocations(did)?;
    verify_member(&epoch, opened.my_member, my_is_virtual)?;
    if record.compaction_cut {
        if !record.is_hard_shred_boundary() {
            return Err(Error::Malformed("invalid compaction cut epoch"));
        }
        if let Some(ref blob) = record.compacted_key_table {
            let table = VaultKeyTable::open(blob, epoch.root(), did, seq, &record.public.head)?;
            if table.compacted_through_epoch != Some(prev.seq) {
                return Err(Error::Malformed("compaction cut epoch mismatch"));
            }
        }
    } else {
        let (back_seq, back_root) = decrypt_back_link(&epoch, record)?;
        if back_seq != prev.seq || back_root.as_slice() != prev.root() {
            return Err(Error::Malformed("epoch back-link does not match"));
        }
    }
    Ok(epoch.assign_id(opened.epoch_id))
}

/// Step one epoch backward from `cur`, distinguishing a normal backward-chained
/// predecessor from a verified Hard Shred Compaction Cut boundary.
///
/// Always fails closed if `seq > 0`, `encrypted_prev_root` is `None`, and
/// `compaction_cut` is `false` (or if `compacted_key_table` fails AEAD
/// verification).
pub fn step_backward(
    did: &str,
    cur: &EpochSecret,
    record: &EpochRecord,
    prev_epoch_id: &str,
) -> Result<BackwardStep> {
    verify_public(cur, &record.public)?;
    let expected = cur
        .seq
        .checked_sub(1)
        .ok_or(Error::Malformed("epoch 0 has no predecessor"))?;
    if record.compaction_cut {
        if !record.is_hard_shred_boundary() {
            return Err(Error::Malformed("invalid compaction cut epoch"));
        }
        if let Some(ref blob) = record.compacted_key_table {
            let table = VaultKeyTable::open(blob, cur.root(), did, cur.seq, &record.public.head)?;
            if table.compacted_through_epoch != Some(expected) {
                return Err(Error::Malformed("compaction cut epoch mismatch"));
            }
        }
        return Ok(BackwardStep::HardShredBoundary {
            cut_epoch: cur.seq,
            compacted_through_epoch: expected,
        });
    }
    let (seq, root) = decrypt_back_link(cur, record)?;
    if seq != expected {
        return Err(Error::Malformed("previous sequence number mismatch"));
    }
    Ok(BackwardStep::Previous(EpochSecret::from_parts(
        seq,
        prev_epoch_id,
        *root,
    )))
}

/// Walk backward from `start` through `records` (`(epoch_id, EpochRecord)` in
/// any order) until reaching epoch 0 / genesis OR a verified Hard Shred
/// Compaction Cut boundary (`compaction_cut == true && encrypted_prev_root.is_none() && seq > 0`).
///
/// Returns `(recovered_epochs_descending_from_start, hard_shred_cut_epoch)`.
/// Any `seq > 0` epoch with `encrypted_prev_root == None` and
/// `compaction_cut == false` fails closed with [`Error::Malformed`].
pub fn walk_back(
    did: &str,
    start: &EpochSecret,
    records: &[(&str, &EpochRecord)],
) -> Result<(Vec<EpochSecret>, Option<u64>)> {
    let find_rec = |seq: u64| -> Result<(&str, &EpochRecord)> {
        records
            .iter()
            .copied()
            .find(|(_, r)| r.public.seq == seq)
            .ok_or(Error::NotFound("epoch"))
    };
    let mut out = vec![start.clone()];
    loop {
        let cur = out.last().expect("non-empty").clone();
        let (_, cur_rec) = find_rec(cur.seq)?;
        verify_public(&cur, &cur_rec.public)?;
        if cur_rec.public.is_genesis() {
            return Ok((out, None));
        }
        let prev_seq = cur
            .seq
            .checked_sub(1)
            .ok_or(Error::Malformed("epoch 0 has no predecessor"))?;
        let (prev_id, prev_rec) = find_rec(prev_seq)?;
        cur_rec.public.verify(did, Some(&prev_rec.public))?;
        match step_backward(did, &cur, cur_rec, prev_id)? {
            BackwardStep::Previous(prev) => {
                verify_public(&prev, &prev_rec.public)?;
                out.push(prev);
            }
            BackwardStep::HardShredBoundary { cut_epoch, .. } => {
                return Ok((out, Some(cut_epoch)));
            }
        }
    }
}

/// Recover the epoch before `cur` from `cur`'s record (p.36).
pub fn backward_chain(
    cur: &EpochSecret,
    record: &EpochRecord,
    prev_epoch_id: &str,
) -> Result<EpochSecret> {
    verify_public(cur, &record.public)?;
    let expected = cur
        .seq
        .checked_sub(1)
        .ok_or(Error::Malformed("epoch 0 has no predecessor"))?;
    if record.compaction_cut {
        if !record.is_hard_shred_boundary() {
            return Err(Error::Malformed("invalid compaction cut epoch"));
        }
        return Err(Error::NotRecipient);
    }
    let (seq, root) = decrypt_back_link(cur, record)?;
    if seq != expected {
        return Err(Error::Malformed("previous sequence number mismatch"));
    }
    Ok(EpochSecret::from_parts(seq, prev_epoch_id, *root))
}

fn decrypt_back_link(
    epoch: &impl EpochKeys,
    record: &EpochRecord,
) -> Result<(u64, Zeroizing<[u8; 32]>)> {
    let (Some(enc_seq), Some(enc_root)) = (&record.encrypted_prev_seq, &record.encrypted_prev_root)
    else {
        return Err(Error::Malformed("epoch has no back-link"));
    };
    let key = epoch.data_key();
    let seq = parse_seq(&aead::decrypt_suite(
        Suite::DndkGcm,
        &key,
        METADATA_AAD,
        enc_seq,
    )?)?;
    let pt = Zeroizing::new(aead::decrypt_suite(
        Suite::DndkGcm,
        &key,
        METADATA_AAD,
        enc_root,
    )?);
    let root: [u8; 32] = pt
        .as_slice()
        .try_into()
        .map_err(|_| Error::Malformed("previous root length"))?;
    Ok((seq, Zeroizing::new(root)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::device::DeviceSecrets;
    use crate::epoch::{open_genesis, open_next};
    use crate::sign::Ed25519Transport;

    #[test]
    fn back_link_refuses_the_v10_suite() {
        let did = "did:plc:chain";
        let t = Ed25519Transport(ed25519_dalek::SigningKey::from_bytes(&[5; 32]));
        let me = DeviceSecrets::generate().unwrap();
        let (p0, n0) = open_genesis(did, &me, &t).unwrap();
        let e0 = p0.assign_id("000000000000");
        let (p1, n1) = open_next(did, &e0, &n0.record.public, &n0.members, &[], &me, &t).unwrap();
        let e1 = p1.assign_id("000000000001");
        assert_eq!(
            backward_chain(&e1, &n1.record, "000000000000").unwrap().seq,
            0
        );
        let mut bad = n1.record.clone();
        bad.encrypted_prev_root = Some(
            aead::encrypt(Suite::GcmExtended, &e1.data_key(), METADATA_AAD, e0.root()).unwrap(),
        );
        assert_eq!(
            backward_chain(&e1, &bad, "000000000000").err(),
            Some(Error::Unsupported(0x01))
        );
        let mut bad = n1.record.clone();
        bad.encrypted_prev_seq =
            Some(aead::encrypt(Suite::GcmExtended, &e1.data_key(), METADATA_AAD, b"0").unwrap());
        assert_eq!(
            backward_chain(&e1, &bad, "000000000000").err(),
            Some(Error::Unsupported(0x01))
        );
    }
}
