//! Targeted mutant-killer suite for `labyrinth/src/client/owner_state.rs`.

#[path = "support/net.rs"]
mod net;

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use futures::executor::block_on;
use labyrinth::Error;
use labyrinth::client::{
    Labyrinth, ReadState, ResealOutcome, RosterConfirmation, VerifiedOwnerState,
};
use labyrinth::records::{
    Bytes, ChannelKeyringRecord, CircleOwnerStateRecord, Device, DeviceRevocationDef, Epoch,
    EpochMember, MailboxKeysRecord, OwnerBatch, ReadStateRecord, VirtualDevice, datetime_from_ms,
};
use labyrinth::sign::XVerifyingKey;
use labyrinth::store::memory::MemoryBackend;
use labyrinth::store::{AtomicEnrollBundle, MailboxStore, Stored, TimeRange};

fn conflict_mailbox_wrapper(
    inner: labyrinth::store::memory::MemoryMailbox,
    fail_puts: Arc<AtomicUsize>,
) -> (Box<dyn MailboxStore>, Arc<AtomicUsize>) {
    struct ConflictMailbox {
        inner: labyrinth::store::memory::MemoryMailbox,
        remaining_conflicts: Arc<AtomicUsize>,
        put_calls: Arc<AtomicUsize>,
    }

    #[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
    #[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
    impl MailboxStore for ConflictMailbox {
        fn owner(&self) -> &str {
            self.inner.owner()
        }
        async fn create_device(&self, d: &Device) -> labyrinth::Result<()> {
            self.inner.create_device(d).await
        }
        async fn set_device_revoked(&self, k: &XVerifyingKey, at: &str) -> labyrinth::Result<()> {
            self.inner.set_device_revoked(k, at).await
        }
        async fn set_device_revocation(
            &self,
            k: &XVerifyingKey,
            at: &str,
            rev: &DeviceRevocationDef,
        ) -> labyrinth::Result<()> {
            self.inner.set_device_revocation(k, at, rev).await
        }
        async fn get_device(&self, k: &XVerifyingKey) -> labyrinth::Result<Option<Device>> {
            self.inner.get_device(k).await
        }
        async fn list_devices(&self) -> labyrinth::Result<Vec<Device>> {
            self.inner.list_devices().await
        }
        async fn create_epoch(&self, e: &Epoch, m: &[EpochMember]) -> labyrinth::Result<String> {
            self.inner.create_epoch(e, m).await
        }
        async fn atomic_enroll(&self, bundle: &AtomicEnrollBundle) -> labyrinth::Result<String> {
            self.inner.atomic_enroll(bundle).await
        }
        async fn get_epoch(&self, s: u64) -> labyrinth::Result<Option<Stored<Epoch>>> {
            self.inner.get_epoch(s).await
        }
        async fn list_epochs(&self) -> labyrinth::Result<Vec<Stored<Epoch>>> {
            self.inner.list_epochs().await
        }
        async fn create_epoch_member(&self, m: &EpochMember) -> labyrinth::Result<()> {
            self.inner.create_epoch_member(m).await
        }
        async fn list_epoch_members(&self, s: u64) -> labyrinth::Result<Vec<EpochMember>> {
            self.inner.list_epoch_members(s).await
        }
        async fn create_virtual_device(&self, v: &VirtualDevice) -> labyrinth::Result<()> {
            self.inner.create_virtual_device(v).await
        }
        async fn get_virtual_device(
            &self,
            id: &[u8; 16],
        ) -> labyrinth::Result<Option<VirtualDevice>> {
            self.inner.get_virtual_device(id).await
        }
        async fn list_virtual_devices(&self) -> labyrinth::Result<Vec<VirtualDevice>> {
            self.inner.list_virtual_devices().await
        }
        async fn list_virtual_device_records(
            &self,
        ) -> labyrinth::Result<Vec<labyrinth::Result<VirtualDevice>>> {
            self.inner.list_virtual_device_records().await
        }
        async fn touch_virtual_device(&self, id: &[u8; 16]) -> labyrinth::Result<()> {
            self.inner.touch_virtual_device(id).await
        }
        async fn delete_virtual_device(&self, id: &[u8; 16]) -> labyrinth::Result<()> {
            self.inner.delete_virtual_device(id).await
        }
        async fn append_owner_batch(&self, b: &OwnerBatch) -> labyrinth::Result<String> {
            self.inner.append_owner_batch(b).await
        }
        async fn list_owner_batches(
            &self,
            t: &str,
            r: TimeRange,
        ) -> labyrinth::Result<Vec<Stored<OwnerBatch>>> {
            self.inner.list_owner_batches(t, r).await
        }
        async fn publish_mailbox_keys(&self, r: &MailboxKeysRecord) -> labyrinth::Result<()> {
            self.inner.publish_mailbox_keys(r).await
        }
        async fn delete_squatted_epoch(&self, seq: u64) -> labyrinth::Result<()> {
            self.inner.delete_squatted_epoch(seq).await
        }
        async fn get_read_state(
            &self,
            conversation_id: &str,
        ) -> labyrinth::Result<Option<(ReadStateRecord, Option<String>)>> {
            self.inner.get_read_state(conversation_id).await
        }
        async fn get_read_state_versioned(
            &self,
            conversation_id: &str,
        ) -> labyrinth::Result<Option<(ReadStateRecord, Option<String>, u64)>> {
            self.inner.get_read_state_versioned(conversation_id).await
        }
        #[allow(deprecated)]
        async fn put_read_state(
            &self,
            conversation_id: &str,
            record: &ReadStateRecord,
            expected_cid: Option<&str>,
        ) -> labyrinth::Result<String> {
            self.put_calls.fetch_add(1, Ordering::SeqCst);
            if self
                .remaining_conflicts
                .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |v| v.checked_sub(1))
                .is_ok()
            {
                return Err(Error::Conflict);
            }
            self.inner
                .put_read_state(conversation_id, record, expected_cid)
                .await
        }
        async fn list_read_states(
            &self,
        ) -> labyrinth::Result<Vec<(String, ReadStateRecord, Option<String>)>> {
            self.inner.list_read_states().await
        }
        async fn list_read_states_versioned(
            &self,
        ) -> labyrinth::Result<Vec<(String, ReadStateRecord, Option<String>, u64)>> {
            self.inner.list_read_states_versioned().await
        }
        async fn get_circle_owner_state(
            &self,
            circle_id: &str,
        ) -> labyrinth::Result<Option<(CircleOwnerStateRecord, Option<String>)>> {
            self.inner.get_circle_owner_state(circle_id).await
        }
        async fn get_circle_owner_state_versioned(
            &self,
            circle_id: &str,
        ) -> labyrinth::Result<Option<(CircleOwnerStateRecord, Option<String>, u64)>> {
            if self.remaining_conflicts.load(Ordering::SeqCst) == HIDE_CIRCLES {
                return Ok(None);
            }
            self.inner.get_circle_owner_state_versioned(circle_id).await
        }
        #[allow(deprecated)]
        async fn put_circle_owner_state(
            &self,
            circle_id: &str,
            record: &CircleOwnerStateRecord,
            expected_cid: Option<&str>,
        ) -> labyrinth::Result<String> {
            self.put_calls.fetch_add(1, Ordering::SeqCst);
            if self
                .remaining_conflicts
                .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |v| v.checked_sub(1))
                .is_ok()
            {
                return Err(Error::Conflict);
            }
            self.inner
                .put_circle_owner_state(circle_id, record, expected_cid)
                .await
        }
        async fn list_circle_owner_states(
            &self,
        ) -> labyrinth::Result<Vec<(String, CircleOwnerStateRecord, Option<String>)>> {
            self.inner.list_circle_owner_states().await
        }
        async fn list_circle_owner_states_versioned(
            &self,
        ) -> labyrinth::Result<Vec<(String, CircleOwnerStateRecord, Option<String>, u64)>> {
            self.inner.list_circle_owner_states_versioned().await
        }
        async fn get_channel_keyring_versioned(
            &self,
            rkey: &str,
        ) -> labyrinth::Result<Option<(ChannelKeyringRecord, Option<String>, u64)>> {
            self.inner.get_channel_keyring_versioned(rkey).await
        }
        async fn get_channel_keyring(
            &self,
            rkey: &str,
        ) -> labyrinth::Result<Option<(ChannelKeyringRecord, Option<String>)>> {
            self.inner.get_channel_keyring(rkey).await
        }
        async fn put_channel_keyring(
            &self,
            rkey: &str,
            record: &ChannelKeyringRecord,
            expected_cid: Option<&str>,
        ) -> labyrinth::Result<String> {
            self.put_calls.fetch_add(1, Ordering::SeqCst);
            if self
                .remaining_conflicts
                .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |v| v.checked_sub(1))
                .is_ok()
            {
                return Err(Error::Conflict);
            }
            self.inner
                .put_channel_keyring(rkey, record, expected_cid)
                .await
        }
        async fn list_channel_keyrings_versioned(
            &self,
        ) -> labyrinth::Result<Vec<(String, ChannelKeyringRecord, Option<String>, u64)>> {
            self.inner.list_channel_keyrings_versioned().await
        }
        async fn list_channel_keyrings(
            &self,
        ) -> labyrinth::Result<Vec<(String, ChannelKeyringRecord, Option<String>)>> {
            self.inner.list_channel_keyrings().await
        }
        fn seed_owner_state_version_floors(&self, floors: &BTreeMap<(String, String), u64>) {
            self.inner.seed_owner_state_version_floors(floors);
        }
        fn replace_owner_state_version_floors(&self, floors: &BTreeMap<(String, String), u64>) {
            self.inner.replace_owner_state_version_floors(floors);
        }
        fn export_owner_state_version_floors(&self) -> BTreeMap<(String, String), u64> {
            self.inner.export_owner_state_version_floors()
        }
    }

    let _ = Bytes::default();
    let calls = Arc::new(AtomicUsize::new(0));
    (
        Box::new(ConflictMailbox {
            inner,
            remaining_conflicts: fail_puts,
            put_calls: calls.clone(),
        }),
        calls,
    )
}

/// Conflict budget value that hides every circle record instead.
const HIDE_CIRCLES: usize = usize::MAX;

fn uri(circle: &str) -> String {
    format!("at:space/{}/blue.catbird.circle.encrypted/{circle}", net::A)
}

fn answer(approved: &[&str]) -> RosterConfirmation {
    RosterConfirmation {
        approved: approved.iter().map(|d| (*d).to_owned()).collect(),
        ..RosterConfirmation::default()
    }
}

fn confirm(device: &mut Labyrinth, circle: &str, approved: &[&str]) -> VerifiedOwnerState {
    block_on(device.confirm_circle_roster(circle, &uri(circle), &answer(approved))).unwrap()
}

#[test]
fn owner_state_read_state_validation_and_merge_boundaries() {
    let ts_early = "2026-11-15T10:00:00.000Z".to_owned();
    let ts_late = "2026-11-15T10:00:00.001Z".to_owned();
    assert!(ReadState::new("", 1, ts_early.clone()).is_err());
    let id_256 = "a".repeat(256);
    let id_257 = "a".repeat(257);
    let r256 = ReadState::new(id_256.clone(), 5, ts_early.clone()).unwrap();
    assert!(ReadState::new(id_257, 5, ts_early.clone()).is_err());
    assert!(ReadState::new("c1", 5, "not-a-timestamp".to_owned()).is_err());

    let r_other = ReadState::new("c2", 10, ts_late.clone()).unwrap();
    assert!(r256.merge(&r_other).is_err());

    let r_hi = ReadState::new(id_256.clone(), 9, ts_late.clone()).unwrap();
    let m1 = r256.merge(&r_hi).unwrap();
    let m2 = r_hi.merge(&r256).unwrap();
    assert_eq!(m1, m2);
    assert_eq!(m1.read_through_seq, 9);
    assert_eq!(m1.updated_at, ts_late);

    let ts_utc = "2026-11-15T10:00:00.000Z".to_owned();
    let ts_offset = "2026-11-15T10:00:00.000+00:00".to_owned();
    let a = ReadState::new("c1", 1, ts_utc.clone()).unwrap();
    let b = ReadState::new("c1", 1, ts_offset).unwrap();
    assert_eq!(a.merge(&b).unwrap().updated_at, ts_utc);
    assert_eq!(b.merge(&a).unwrap().updated_at, ts_utc);
}

#[test]
fn owner_state_circle_ids_are_bounded_and_a_hidden_record_is_not_absent() {
    let net = MemoryBackend::new();
    let clock = net::TestClock::default();
    let budget = Arc::new(AtomicUsize::new(0));
    let mut alice = net::init(&net, &clock, net::A, 1);
    let (store, _) = conflict_mailbox_wrapper(net.mailbox(net::A), budget.clone());
    let mut device = net::sibling_with(&net, &clock, &mut alice, 2, store);
    assert!(block_on(device.read_circle_owner_state("")).is_err());
    assert!(block_on(device.read_circle_owner_state(&"c".repeat(257))).is_err());
    let longest = "c".repeat(256);
    assert_eq!(
        block_on(device.read_circle_owner_state(&longest)).unwrap(),
        None
    );

    let made = confirm(&mut device, "circle-hidden", &[net::B]);
    assert_eq!(
        block_on(device.read_circle_owner_state("circle-hidden")).unwrap(),
        Some(made.clone())
    );
    // A store without floors of its own claims there is no record.
    budget.store(HIDE_CIRCLES, Ordering::SeqCst);
    let gone = Err(Error::Malformed("owner state version rollback"));
    assert_eq!(
        block_on(device.read_circle_owner_state("circle-hidden")),
        gone
    );
    assert_eq!(
        block_on(device.read_circle_owner_state("circle-never")),
        Ok(None)
    );
    assert_eq!(
        block_on(device.read_circle_roster("circle-never", Some(&made.state))).unwrap_err(),
        Error::Malformed("owner state version rollback")
    );
}

#[test]
fn owner_state_labyrinth_async_epoch_sync_cas_and_error_paths() {
    let net = MemoryBackend::new();
    let clock = net::TestClock::default();
    let mut alice = net::init(&net, &clock, net::A, 1);
    let mut sibling = net::sibling_with(&net, &clock, &mut alice, 2, Box::new(net.mailbox(net::A)));

    assert!(block_on(alice.get_read_state("")).is_err());
    assert!(block_on(alice.get_read_state(&"r".repeat(257))).is_err());
    assert_eq!(
        block_on(alice.get_read_state(&"r".repeat(256))).unwrap(),
        None
    );
    assert!(block_on(alice.advance_read_state("", 1)).is_err());
    assert!(block_on(alice.advance_read_state(&"r".repeat(257), 1)).is_err());

    block_on(alice.rotate_epoch()).unwrap();
    let r1 = block_on(alice.advance_read_state("conv-1", 10)).unwrap();
    assert_eq!(r1.read_through_seq, 10);

    let got = block_on(sibling.get_read_state("conv-1")).unwrap().unwrap();
    assert_eq!(got.read_through_seq, 10);

    let same = block_on(sibling.advance_read_state("conv-1", 10)).unwrap();
    assert_eq!(same.read_through_seq, 10);

    block_on(alice.rotate_epoch()).unwrap();
    let mut sibling_fresh =
        net::sibling_with(&net, &clock, &mut alice, 3, Box::new(net.mailbox(net::A)));
    let made = confirm(&mut alice, "circle-m", &[net::B]);
    let fetched = block_on(sibling_fresh.read_circle_owner_state("circle-m"))
        .unwrap()
        .unwrap();
    assert_eq!(fetched, made);

    let mut sibling_nocache =
        net::sibling_with(&net, &clock, &mut alice, 4, Box::new(net.mailbox(net::A)));
    assert_eq!(
        block_on(sibling_nocache.write_circle_owner_state(&made.state, Some("wrong-cid"))),
        Err(Error::Conflict)
    );
    let mut missing = made.state.clone();
    missing.circle_id = "missing-circle".to_owned();
    assert_eq!(
        block_on(sibling_nocache.write_circle_owner_state(&missing, Some("any-cid"))),
        Err(Error::Conflict)
    );
    let second =
        block_on(sibling_nocache.write_circle_owner_state(&made.state, made.cid.as_deref()))
            .unwrap();
    assert_eq!(second.cas_version, 2);
    assert_ne!(second.cid, made.cid);

    let mb = net.mailbox(net::A);
    let (raw_r, _) = block_on(mb.get_read_state("conv-1")).unwrap().unwrap();
    block_on(mb.put_read_state("conv-other", &raw_r, None)).unwrap();
    assert!(block_on(alice.get_read_state("conv-other")).is_err());

    let (raw_c, _) = block_on(mb.get_circle_owner_state("circle-m"))
        .unwrap()
        .unwrap();
    block_on(mb.put_circle_owner_state("circle-other", &raw_c, None)).unwrap();
    assert!(block_on(alice.read_circle_owner_state("circle-other")).is_err());

    let conflict_budget = Arc::new(AtomicUsize::new(0));
    let (mb_retry, calls1) = conflict_mailbox_wrapper(net.mailbox(net::A), conflict_budget.clone());
    let mut c_retry = net::sibling_with(&net, &clock, &mut alice, 5, mb_retry);

    conflict_budget.store(1, Ordering::SeqCst);
    assert_eq!(
        block_on(c_retry.advance_read_state("conv-retry", 50))
            .unwrap()
            .read_through_seq,
        50
    );
    assert_eq!(calls1.load(Ordering::SeqCst), 2);

    // Every roster operation starts over after losing a race, and gives up
    // after a bounded number of them.
    conflict_budget.store(1, Ordering::SeqCst);
    let made = confirm(&mut c_retry, "circle-retry", &[net::B]);
    conflict_budget.store(1, Ordering::SeqCst);
    let removed =
        block_on(c_retry.remove_circle_member("circle-retry", Some(&made.state), net::B)).unwrap();
    assert!(!removed.state.is_approved(net::B));
    conflict_budget.store(6, Ordering::SeqCst);
    assert_eq!(
        block_on(c_retry.require_circle_key_version("circle-retry", Some(&removed.state), 0)),
        Err(Error::Conflict)
    );
    conflict_budget.store(6, Ordering::SeqCst);
    assert_eq!(
        block_on(c_retry.confirm_circle_roster("circle-retry", &uri("circle-retry"), &answer(&[]))),
        Err(Error::Conflict)
    );
    conflict_budget.store(1, Ordering::SeqCst);
    block_on(c_retry.rotate_epoch()).unwrap();
    assert!(matches!(
        block_on(c_retry.reseal_circle_owner_state(&removed)).unwrap(),
        ResealOutcome::Resealed(_)
    ));

    conflict_budget.store(6, Ordering::SeqCst);
    assert_eq!(
        block_on(c_retry.advance_read_state("conv-exhaust", 1)),
        Err(Error::Conflict)
    );
}

#[test]
fn owner_state_kdf_legacy_v1_epoch_sync_list_and_cas_boundary_killers() {
    use labyrinth::aead;
    use labyrinth::encoding::{kdf32, minos_salt};
    use labyrinth::padding::pad;
    use labyrinth::records::nsid;
    use std::sync::atomic::AtomicBool;

    // 3. derive_owner_state_key lines 518 (`[0;32]` / `[1;32]` constants):
    //    Two independent mailboxes for the SAME DID with DIFFERENT epoch roots must NOT decrypt
    //    each other's sealed ReadStateRecord.
    let net1 = MemoryBackend::default();
    let clk1 = net::TestClock::default();
    let mut alice1 = net::init(&net1, &clk1, net::A, 1);
    let net2 = MemoryBackend::default();
    let clk2 = net::TestClock::default();
    let mut alice2 = net::init(&net2, &clk2, net::A, 1);

    let r1 = block_on(alice1.advance_read_state("conv-kdf", 42)).unwrap();
    assert_eq!(r1.read_through_seq, 42);
    let read_list = block_on(alice1.list_read_states()).unwrap();
    assert!(
        read_list
            .iter()
            .any(|r| r.conversation_id == "conv-kdf" && r.read_through_seq == 42)
    );
    let listed = confirm(&mut alice1, "circle-list", &[net::B]);
    assert_eq!(
        block_on(alice1.list_circle_owner_states()).unwrap(),
        vec![listed]
    );
    let (raw_rec1, _) = block_on(net1.mailbox(net::A).get_read_state("conv-kdf"))
        .unwrap()
        .unwrap();
    block_on(
        net2.mailbox(net::A)
            .put_read_state("conv-kdf", &raw_rec1, None),
    )
    .unwrap();
    assert!(
        block_on(alice2.get_read_state("conv-kdf")).is_err(),
        "different root must fail AEAD decryption (kills constant key mutants)"
    );

    // 4. owner_state_aad_legacy_v1 lines 525 (`vec![]` / `vec![0]` / `vec![1]`):
    //    Extract epoch 0 root from alice1.export_state(), seal a ReadState independently with the
    //    spec legacy-v1 AAD, and read via a cas_version == 0 mailbox wrapper.
    let epoch0_id_str = labyrinth::epoch::space_epoch_id(0);
    let epoch0_id = epoch0_id_str.as_bytes();
    let exported = alice1.export_state().unwrap();
    let pos = exported
        .windows(epoch0_id.len())
        .position(|w| w == epoch0_id)
        .expect("epoch0 id in exported state");
    let root0: [u8; 32] = exported[pos + epoch0_id.len()..pos + epoch0_id.len() + 32]
        .try_into()
        .expect("32-byte epoch root");

    let legacy_state =
        ReadState::new("conv-legacy-v1", 88, "2026-11-15T10:02:00.000Z".to_owned()).unwrap();
    let mut kdf_info = Vec::new();
    kdf_info.extend_from_slice(b"catbird.labyrinth.read_state.v1\0");
    kdf_info.extend_from_slice(&0u64.to_be_bytes());
    let key = kdf32(&root0, Some(&minos_salt()), &kdf_info);
    let mut legacy_aad = Vec::new();
    legacy_aad.extend_from_slice(b"catbird.labyrinth.owner_state_aad.v1\0");
    for part in [
        net::A.as_bytes(),
        nsid::READ_STATE.as_bytes(),
        b"conv-legacy-v1".as_slice(),
    ] {
        legacy_aad.extend_from_slice(&(part.len() as u32).to_be_bytes());
        legacy_aad.extend_from_slice(part);
    }
    legacy_aad.extend_from_slice(&0u64.to_be_bytes());
    let legacy_padded = pad(&serde_json::to_vec(&legacy_state).unwrap());
    let legacy_ct = aead::seal(&key, &legacy_aad, &legacy_padded).unwrap();
    let legacy_rec =
        ReadStateRecord::new(legacy_ct, 0, "2026-11-15T10:02:00.000Z".to_owned()).unwrap();
    block_on(
        net1.mailbox(net::A)
            .put_read_state("conv-legacy-v1", &legacy_rec, None),
    )
    .unwrap();

    struct ForceV0AndHideMailbox {
        inner: labyrinth::store::memory::MemoryMailbox,
        force_v0_rkey: &'static str,
        hide_rkey: &'static str,
        revealed: Arc<AtomicBool>,
        remaining_conflicts: Arc<AtomicUsize>,
        get_calls: Arc<AtomicUsize>,
        put_calls: Arc<AtomicUsize>,
        get_epoch_calls: Arc<AtomicUsize>,
    }

    #[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
    #[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
    impl MailboxStore for ForceV0AndHideMailbox {
        fn owner(&self) -> &str {
            self.inner.owner()
        }
        async fn create_device(&self, d: &Device) -> labyrinth::Result<()> {
            self.inner.create_device(d).await
        }
        async fn set_device_revoked(&self, k: &XVerifyingKey, at: &str) -> labyrinth::Result<()> {
            self.inner.set_device_revoked(k, at).await
        }
        async fn set_device_revocation(
            &self,
            k: &XVerifyingKey,
            at: &str,
            rev: &DeviceRevocationDef,
        ) -> labyrinth::Result<()> {
            self.inner.set_device_revocation(k, at, rev).await
        }
        async fn get_device(&self, k: &XVerifyingKey) -> labyrinth::Result<Option<Device>> {
            self.inner.get_device(k).await
        }
        async fn list_devices(&self) -> labyrinth::Result<Vec<Device>> {
            self.inner.list_devices().await
        }
        async fn create_epoch(&self, e: &Epoch, m: &[EpochMember]) -> labyrinth::Result<String> {
            self.inner.create_epoch(e, m).await
        }
        async fn atomic_enroll(&self, bundle: &AtomicEnrollBundle) -> labyrinth::Result<String> {
            self.inner.atomic_enroll(bundle).await
        }
        async fn get_epoch(&self, s: u64) -> labyrinth::Result<Option<Stored<Epoch>>> {
            self.get_epoch_calls.fetch_add(1, Ordering::SeqCst);
            self.inner.get_epoch(s).await
        }
        async fn list_epochs(&self) -> labyrinth::Result<Vec<Stored<Epoch>>> {
            self.inner.list_epochs().await
        }
        async fn create_epoch_member(&self, m: &EpochMember) -> labyrinth::Result<()> {
            self.inner.create_epoch_member(m).await
        }
        async fn list_epoch_members(&self, s: u64) -> labyrinth::Result<Vec<EpochMember>> {
            self.inner.list_epoch_members(s).await
        }
        async fn create_virtual_device(&self, v: &VirtualDevice) -> labyrinth::Result<()> {
            self.inner.create_virtual_device(v).await
        }
        async fn get_virtual_device(
            &self,
            id: &[u8; 16],
        ) -> labyrinth::Result<Option<VirtualDevice>> {
            self.inner.get_virtual_device(id).await
        }
        async fn list_virtual_devices(&self) -> labyrinth::Result<Vec<VirtualDevice>> {
            self.inner.list_virtual_devices().await
        }
        async fn list_virtual_device_records(
            &self,
        ) -> labyrinth::Result<Vec<labyrinth::Result<VirtualDevice>>> {
            self.inner.list_virtual_device_records().await
        }
        async fn touch_virtual_device(&self, id: &[u8; 16]) -> labyrinth::Result<()> {
            self.inner.touch_virtual_device(id).await
        }
        async fn delete_virtual_device(&self, id: &[u8; 16]) -> labyrinth::Result<()> {
            self.inner.delete_virtual_device(id).await
        }
        async fn append_owner_batch(&self, b: &OwnerBatch) -> labyrinth::Result<String> {
            self.inner.append_owner_batch(b).await
        }
        async fn list_owner_batches(
            &self,
            t: &str,
            r: TimeRange,
        ) -> labyrinth::Result<Vec<Stored<OwnerBatch>>> {
            self.inner.list_owner_batches(t, r).await
        }
        async fn publish_mailbox_keys(&self, r: &MailboxKeysRecord) -> labyrinth::Result<()> {
            self.inner.publish_mailbox_keys(r).await
        }
        async fn delete_squatted_epoch(&self, seq: u64) -> labyrinth::Result<()> {
            self.inner.delete_squatted_epoch(seq).await
        }
        async fn get_read_state(
            &self,
            conversation_id: &str,
        ) -> labyrinth::Result<Option<(ReadStateRecord, Option<String>)>> {
            self.inner.get_read_state(conversation_id).await
        }
        async fn get_read_state_versioned(
            &self,
            conversation_id: &str,
        ) -> labyrinth::Result<Option<(ReadStateRecord, Option<String>, u64)>> {
            self.get_calls.fetch_add(1, Ordering::SeqCst);
            if conversation_id == self.hide_rkey && !self.revealed.load(Ordering::SeqCst) {
                return Ok(None);
            }
            let res = self.inner.get_read_state_versioned(conversation_id).await?;
            Ok(res.map(|(rec, cid, ver)| {
                let out_ver = if conversation_id == self.force_v0_rkey {
                    0
                } else {
                    ver
                };
                (rec, cid, out_ver)
            }))
        }
        #[allow(deprecated)]
        async fn put_read_state(
            &self,
            conversation_id: &str,
            record: &ReadStateRecord,
            expected_cid: Option<&str>,
        ) -> labyrinth::Result<String> {
            self.put_calls.fetch_add(1, Ordering::SeqCst);
            if conversation_id == self.hide_rkey {
                self.revealed.store(true, Ordering::SeqCst);
            }
            if self
                .remaining_conflicts
                .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |v| v.checked_sub(1))
                .is_ok()
            {
                return Err(Error::Conflict);
            }
            self.inner
                .put_read_state(conversation_id, record, expected_cid)
                .await
        }
        async fn list_read_states(
            &self,
        ) -> labyrinth::Result<Vec<(String, ReadStateRecord, Option<String>)>> {
            self.inner.list_read_states().await
        }
        async fn list_read_states_versioned(
            &self,
        ) -> labyrinth::Result<Vec<(String, ReadStateRecord, Option<String>, u64)>> {
            self.inner.list_read_states_versioned().await
        }
        async fn get_circle_owner_state(
            &self,
            circle_id: &str,
        ) -> labyrinth::Result<Option<(CircleOwnerStateRecord, Option<String>)>> {
            self.inner.get_circle_owner_state(circle_id).await
        }
        async fn get_circle_owner_state_versioned(
            &self,
            circle_id: &str,
        ) -> labyrinth::Result<Option<(CircleOwnerStateRecord, Option<String>, u64)>> {
            self.inner.get_circle_owner_state_versioned(circle_id).await
        }
        async fn put_circle_owner_state(
            &self,
            circle_id: &str,
            record: &CircleOwnerStateRecord,
            expected_cid: Option<&str>,
        ) -> labyrinth::Result<String> {
            self.inner
                .put_circle_owner_state(circle_id, record, expected_cid)
                .await
        }
        async fn list_circle_owner_states(
            &self,
        ) -> labyrinth::Result<Vec<(String, CircleOwnerStateRecord, Option<String>)>> {
            self.inner.list_circle_owner_states().await
        }
        async fn list_circle_owner_states_versioned(
            &self,
        ) -> labyrinth::Result<Vec<(String, CircleOwnerStateRecord, Option<String>, u64)>> {
            self.inner.list_circle_owner_states_versioned().await
        }
        async fn get_channel_keyring_versioned(
            &self,
            rkey: &str,
        ) -> labyrinth::Result<Option<(ChannelKeyringRecord, Option<String>, u64)>> {
            self.inner.get_channel_keyring_versioned(rkey).await
        }
        async fn get_channel_keyring(
            &self,
            rkey: &str,
        ) -> labyrinth::Result<Option<(ChannelKeyringRecord, Option<String>)>> {
            self.inner.get_channel_keyring(rkey).await
        }
        async fn put_channel_keyring(
            &self,
            rkey: &str,
            record: &ChannelKeyringRecord,
            expected_cid: Option<&str>,
        ) -> labyrinth::Result<String> {
            self.put_calls.fetch_add(1, Ordering::SeqCst);
            if self
                .remaining_conflicts
                .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |v| v.checked_sub(1))
                .is_ok()
            {
                return Err(Error::Conflict);
            }
            self.inner
                .put_channel_keyring(rkey, record, expected_cid)
                .await
        }
        async fn list_channel_keyrings_versioned(
            &self,
        ) -> labyrinth::Result<Vec<(String, ChannelKeyringRecord, Option<String>, u64)>> {
            self.inner.list_channel_keyrings_versioned().await
        }
        async fn list_channel_keyrings(
            &self,
        ) -> labyrinth::Result<Vec<(String, ChannelKeyringRecord, Option<String>)>> {
            self.inner.list_channel_keyrings().await
        }
        fn seed_owner_state_version_floors(&self, floors: &BTreeMap<(String, String), u64>) {
            self.inner.seed_owner_state_version_floors(floors);
        }
        fn replace_owner_state_version_floors(&self, floors: &BTreeMap<(String, String), u64>) {
            self.inner.replace_owner_state_version_floors(floors);
        }
        fn export_owner_state_version_floors(&self) -> BTreeMap<(String, String), u64> {
            self.inner.export_owner_state_version_floors()
        }
    }

    let revealed = Arc::new(AtomicBool::new(false));
    let remaining_conflicts = Arc::new(AtomicUsize::new(0));
    let get_calls = Arc::new(AtomicUsize::new(0));
    let put_calls = Arc::new(AtomicUsize::new(0));
    let get_epoch_calls = Arc::new(AtomicUsize::new(0));
    let wrapper = Box::new(ForceV0AndHideMailbox {
        inner: net1.mailbox(net::A),
        force_v0_rkey: "conv-legacy-v1",
        hide_rkey: "conv-conflict-win",
        revealed: revealed.clone(),
        remaining_conflicts: remaining_conflicts.clone(),
        get_calls: get_calls.clone(),
        put_calls: put_calls.clone(),
        get_epoch_calls: get_epoch_calls.clone(),
    });
    let mut alice_wrapped = net::sibling_with(&net1, &clk1, &mut alice1, 9, wrapper);

    let opened_legacy = block_on(alice_wrapped.get_read_state("conv-legacy-v1"))
        .unwrap()
        .expect("legacy v1 AAD fallback at cas_version=0 must open");
    assert_eq!(opened_legacy.read_through_seq, 88);

    // 5. advance_read_state conversationId boundary (line 769: `||` -> `&&`, `>` -> `==`, `>` -> `>=`):
    assert!(matches!(
        block_on(alice_wrapped.advance_read_state("", 1)),
        Err(Error::Malformed(_))
    ));
    assert!(matches!(
        block_on(alice_wrapped.advance_read_state(&"x".repeat(257), 1)),
        Err(Error::Malformed(_))
    ));
    assert_eq!(
        block_on(alice_wrapped.advance_read_state(&"x".repeat(256), 1))
            .unwrap()
            .read_through_seq,
        1
    );

    // 6. advance_read_state early-return at equal seq (line 789: `>=` -> `<`) skips PUT:
    let calls_before = put_calls.load(Ordering::SeqCst);
    assert_eq!(
        block_on(alice_wrapped.advance_read_state("conv-kdf", 42))
            .unwrap()
            .read_through_seq,
        42
    );
    assert_eq!(put_calls.load(Ordering::SeqCst), calls_before);

    // 7. advance_read_state post-conflict early-return (line 830: `>=` -> `<`):
    assert_eq!(
        block_on(alice1.advance_read_state("conv-conflict-win", 75))
            .unwrap()
            .read_through_seq,
        75
    );
    get_calls.store(0, Ordering::SeqCst);
    put_calls.store(0, Ordering::SeqCst);
    remaining_conflicts.store(6, Ordering::SeqCst);
    let won = block_on(alice_wrapped.advance_read_state("conv-conflict-win", 40)).unwrap();
    assert_eq!(won.read_through_seq, 75);
    assert_eq!(put_calls.load(Ordering::SeqCst), 1);
    assert_eq!(get_calls.load(Ordering::SeqCst), 2);

    // 8. root_for_owner_state_epoch line 633 (`>` -> `==`, `>` -> `<`):
    //    (a) epoch > latest syncs from stale sibling; (b) with epochs cached locally, epoch == latest and
    //    epoch < latest must NOT trigger sync_epochs_for_archive (get_epoch(latest + 1)).
    assert_eq!(
        block_on(alice_wrapped.advance_read_state("conv-self-ep", 10))
            .unwrap()
            .read_through_seq,
        10
    );
    assert_eq!(
        block_on(alice_wrapped.get_read_state("conv-kdf"))
            .unwrap()
            .unwrap()
            .read_through_seq,
        42
    );
    get_epoch_calls.store(0, Ordering::SeqCst);
    assert_eq!(
        block_on(alice_wrapped.get_read_state("conv-self-ep"))
            .unwrap()
            .unwrap()
            .read_through_seq,
        10
    );
    assert_eq!(get_epoch_calls.load(Ordering::SeqCst), 0);
    assert_eq!(
        block_on(alice_wrapped.get_read_state("conv-kdf"))
            .unwrap()
            .unwrap()
            .read_through_seq,
        42
    );
    assert_eq!(get_epoch_calls.load(Ordering::SeqCst), 0);
    //    Create stale sibling at epoch 0, then rotate alice1 TWICE (latest=2) and write ReadState at epoch 2.
    let mut stale_sibling = net::sibling_with(
        &net1,
        &clk1,
        &mut alice1,
        10,
        Box::new(net1.mailbox(net::A)),
    );
    let stale_ep = stale_sibling.latest_epoch();
    block_on(alice1.rotate_epoch()).unwrap();
    block_on(alice1.rotate_epoch()).unwrap();
    assert_eq!(alice1.latest_epoch(), stale_ep + 2);
    assert_eq!(
        block_on(alice1.advance_read_state("conv-ep2", 99))
            .unwrap()
            .read_through_seq,
        99
    );
    assert_eq!(
        block_on(stale_sibling.get_read_state("conv-ep2"))
            .unwrap()
            .unwrap()
            .read_through_seq,
        99
    );
}

#[test]
fn owner_state_channel_keyring_crud_filtering_cas_retry_and_rkey_mismatch() {
    use labyrinth::channel_archive::{
        ChannelKeyringEntry, EraKeyMaterial, EraRoot, derive_era_read_secret,
    };

    fn era_entry(generation: u64, era_id: u64) -> ChannelKeyringEntry {
        let seed = ((era_id
            .wrapping_mul(37)
            .wrapping_add(generation.wrapping_mul(13)))
            & 0xff) as u8;
        let root = EraRoot::from_bytes([seed.wrapping_add(1); 32]);
        let secret = derive_era_read_secret(&root);
        ChannelKeyringEntry::Era {
            generation,
            era_id,
            opening_epoch: era_id,
            key_material: EraKeyMaterial::EraRoot { era_root: root },
            era_read_secret: secret,
            opened_at: datetime_from_ms(1_793_462_400_000 + era_id * 1_000),
        }
    }

    let cid_a = "11111111-1111-4111-8111-111111111111";
    let cid_b = "22222222-2222-4222-8222-222222222222";
    let cid_c = "33333333-3333-4333-8333-333333333333";

    let net = MemoryBackend::new();
    let clock = net::TestClock::default();
    let mut alice = net::init(&net, &clock, net::A, 1);
    let conflict_budget = Arc::new(AtomicUsize::new(0));
    let (mb_wrapped, put_calls) =
        conflict_mailbox_wrapper(net.mailbox(net::A), conflict_budget.clone());
    let mut dev = net::sibling_with(&net, &clock, &mut alice, 2, mb_wrapped);

    // 1. Seed entries across two conversations and two generations to kill filter mutants.
    let e_a0_1 = era_entry(0, 1);
    let e_a1_10 = era_entry(1, 10);
    let e_b0_20 = era_entry(0, 20);
    assert_eq!(
        block_on(dev.upsert_channel_keyring_entries(cid_a, 0, vec![e_a0_1.clone()]))
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        block_on(dev.upsert_channel_keyring_entries(cid_a, 1, vec![e_a1_10.clone()]))
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        block_on(dev.upsert_channel_keyring_entries(cid_b, 0, vec![e_b0_20.clone()]))
            .unwrap()
            .len(),
        1
    );

    let got_a0 = block_on(dev.get_channel_keyring(cid_a, 0)).unwrap();
    assert_eq!(got_a0, vec![e_a0_1.clone()]);
    assert_eq!(
        block_on(dev.get_channel_keyring(cid_a, 1)).unwrap(),
        vec![e_a1_10.clone()]
    );
    assert_eq!(
        block_on(dev.get_channel_keyring(cid_b, 0)).unwrap(),
        vec![e_b0_20.clone()]
    );

    // Upsert second entry into (cid_a, gen 0) while other convo/gen rows coexist.
    let e_a0_2 = era_entry(0, 2);
    let upserted =
        block_on(dev.upsert_channel_keyring_entries(cid_a, 0, vec![e_a0_2.clone()])).unwrap();
    assert_eq!(upserted.len(), 1);
    assert_eq!(upserted[0].entry_count, 2);
    assert_eq!(
        block_on(dev.get_channel_keyring(cid_a, 0)).unwrap(),
        vec![e_a0_1, e_a0_2]
    );
    assert_eq!(
        block_on(dev.get_channel_keyring(cid_a, 1)).unwrap(),
        vec![e_a1_10]
    );
    assert_eq!(
        block_on(dev.get_channel_keyring(cid_b, 0)).unwrap(),
        vec![e_b0_20]
    );

    // 2. Multi-shard unchanged-shard skip (kills `==` -> `!=` at line 757).
    let batch_257: Vec<_> = (1..=257).map(|era| era_entry(0, era)).collect();
    let recs_257 = block_on(dev.upsert_channel_keyring_entries(cid_a, 0, batch_257)).unwrap();
    assert_eq!(recs_257.len(), 2);
    assert_eq!(recs_257[0].entry_count, 256);
    assert_eq!(recs_257[1].entry_count, 1);

    let puts_before_incremental = put_calls.load(Ordering::SeqCst);
    let recs_258 =
        block_on(dev.upsert_channel_keyring_entries(cid_a, 0, vec![era_entry(0, 258)])).unwrap();
    assert_eq!(recs_258.len(), 2);
    assert_eq!(
        put_calls.load(Ordering::SeqCst) - puts_before_incremental,
        1,
        "unchanged shard 0000 must be skipped on O(1) incremental upsert"
    );
    assert_eq!(
        block_on(dev.get_channel_keyring(cid_a, 0)).unwrap().len(),
        258
    );

    // 3. CAS conflict retry & exhaustion (kills `!` deletion and `+` -> `-` underflow).
    let puts_before_retry = put_calls.load(Ordering::SeqCst);
    conflict_budget.store(1, Ordering::SeqCst);
    let recs_259 =
        block_on(dev.upsert_channel_keyring_entries(cid_a, 0, vec![era_entry(0, 259)])).unwrap();
    assert_eq!(recs_259.len(), 2);
    assert_eq!(put_calls.load(Ordering::SeqCst) - puts_before_retry, 2);
    assert_eq!(
        block_on(dev.get_channel_keyring(cid_a, 0)).unwrap().len(),
        259
    );

    conflict_budget.store(10, Ordering::SeqCst);
    assert_eq!(
        block_on(dev.upsert_channel_keyring_entries(cid_a, 0, vec![era_entry(0, 260)])),
        Err(Error::Conflict)
    );
    conflict_budget.store(0, Ordering::SeqCst);

    // 4. list_channel_keyrings returns all 4 chunks across (cid_a, 0), (cid_a, 1), (cid_b, 0).
    let all_chunks = block_on(dev.list_channel_keyrings()).unwrap();
    assert_eq!(all_chunks.len(), 4);

    // 5. decrypt_channel_keyring_record rejects mismatched rkey (kills `!=` -> `==` at line 636).
    struct MismatchedKeyringMailbox {
        inner: labyrinth::store::memory::MemoryMailbox,
        spoof_rkey: String,
        spoof_record: ChannelKeyringRecord,
    }
    #[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
    #[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
    impl MailboxStore for MismatchedKeyringMailbox {
        fn owner(&self) -> &str {
            self.inner.owner()
        }
        async fn create_device(&self, d: &Device) -> labyrinth::Result<()> {
            self.inner.create_device(d).await
        }
        async fn set_device_revoked(&self, k: &XVerifyingKey, at: &str) -> labyrinth::Result<()> {
            self.inner.set_device_revoked(k, at).await
        }
        async fn set_device_revocation(
            &self,
            k: &XVerifyingKey,
            at: &str,
            rev: &DeviceRevocationDef,
        ) -> labyrinth::Result<()> {
            self.inner.set_device_revocation(k, at, rev).await
        }
        async fn get_device(&self, k: &XVerifyingKey) -> labyrinth::Result<Option<Device>> {
            self.inner.get_device(k).await
        }
        async fn list_devices(&self) -> labyrinth::Result<Vec<Device>> {
            self.inner.list_devices().await
        }
        async fn create_epoch(&self, e: &Epoch, m: &[EpochMember]) -> labyrinth::Result<String> {
            self.inner.create_epoch(e, m).await
        }
        async fn atomic_enroll(&self, bundle: &AtomicEnrollBundle) -> labyrinth::Result<String> {
            self.inner.atomic_enroll(bundle).await
        }
        async fn get_epoch(&self, s: u64) -> labyrinth::Result<Option<Stored<Epoch>>> {
            self.inner.get_epoch(s).await
        }
        async fn list_epochs(&self) -> labyrinth::Result<Vec<Stored<Epoch>>> {
            self.inner.list_epochs().await
        }
        async fn create_epoch_member(&self, m: &EpochMember) -> labyrinth::Result<()> {
            self.inner.create_epoch_member(m).await
        }
        async fn list_epoch_members(&self, s: u64) -> labyrinth::Result<Vec<EpochMember>> {
            self.inner.list_epoch_members(s).await
        }
        async fn create_virtual_device(&self, v: &VirtualDevice) -> labyrinth::Result<()> {
            self.inner.create_virtual_device(v).await
        }
        async fn get_virtual_device(
            &self,
            id: &[u8; 16],
        ) -> labyrinth::Result<Option<VirtualDevice>> {
            self.inner.get_virtual_device(id).await
        }
        async fn list_virtual_devices(&self) -> labyrinth::Result<Vec<VirtualDevice>> {
            self.inner.list_virtual_devices().await
        }
        async fn list_virtual_device_records(
            &self,
        ) -> labyrinth::Result<Vec<labyrinth::Result<VirtualDevice>>> {
            self.inner.list_virtual_device_records().await
        }
        async fn touch_virtual_device(&self, id: &[u8; 16]) -> labyrinth::Result<()> {
            self.inner.touch_virtual_device(id).await
        }
        async fn delete_virtual_device(&self, id: &[u8; 16]) -> labyrinth::Result<()> {
            self.inner.delete_virtual_device(id).await
        }
        async fn append_owner_batch(&self, b: &OwnerBatch) -> labyrinth::Result<String> {
            self.inner.append_owner_batch(b).await
        }
        async fn list_owner_batches(
            &self,
            t: &str,
            r: TimeRange,
        ) -> labyrinth::Result<Vec<Stored<OwnerBatch>>> {
            self.inner.list_owner_batches(t, r).await
        }
        async fn publish_mailbox_keys(&self, r: &MailboxKeysRecord) -> labyrinth::Result<()> {
            self.inner.publish_mailbox_keys(r).await
        }
        async fn delete_squatted_epoch(&self, seq: u64) -> labyrinth::Result<()> {
            self.inner.delete_squatted_epoch(seq).await
        }
        async fn list_channel_keyrings_versioned(
            &self,
        ) -> labyrinth::Result<Vec<(String, ChannelKeyringRecord, Option<String>, u64)>> {
            Ok(vec![(
                self.spoof_rkey.clone(),
                self.spoof_record.clone(),
                None,
                1,
            )])
        }
    }

    let spoof_mb = Box::new(MismatchedKeyringMailbox {
        inner: net.mailbox(net::A),
        spoof_rkey: format!("{cid_c}-0-0000"),
        spoof_record: recs_259[0].clone(),
    });
    let mut dev_spoof = net::sibling_with(&net, &clock, &mut alice, 3, spoof_mb);
    assert_eq!(
        block_on(dev_spoof.get_channel_keyring(cid_c, 0)),
        Err(Error::Malformed("channelKeyring rkey mismatch"))
    );
}
