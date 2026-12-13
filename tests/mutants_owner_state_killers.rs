//! Targeted mutant-killer suite for `labyrinth/src/client/owner_state.rs`.

#[path = "support/net.rs"]
mod net;

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use futures::executor::block_on;
use labyrinth::Error;
use labyrinth::client::owner_state::{
    ACL_REMOVE_PENDING, ACL_REMOVE_PENDING_ROTATED, CircleOwnerState, MemberAclState, ReadState,
    from_legacy_space_uri, join_pending_op_value, mark_member_acl_remove_pending,
    merge_member_acl_state, settle_member_acl_version,
};
use labyrinth::records::{
    Bytes, CircleOwnerStateRecord, Device, DeviceRevocationDef, Epoch, EpochMember,
    MailboxKeysRecord, OwnerBatch, ReadStateRecord, VirtualDevice,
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
fn owner_state_pure_acl_crdt_kernels_kill_boundary_and_tiebreak_mutants() {
    let empty = MemberAclState {
        cleared_ver: None,
        active_tombstone: None,
        joined_at_ver: None,
    };
    assert_eq!(merge_member_acl_state(empty, empty), empty);

    let cleared_only = MemberAclState {
        cleared_ver: Some(3),
        active_tombstone: None,
        joined_at_ver: None,
    };
    assert_eq!(merge_member_acl_state(cleared_only, empty), cleared_only);
    assert_eq!(merge_member_acl_state(empty, cleared_only), cleared_only);

    let tomb_at_3 = MemberAclState {
        cleared_ver: None,
        active_tombstone: Some((ACL_REMOVE_PENDING_ROTATED, 3)),
        joined_at_ver: None,
    };
    assert_eq!(
        merge_member_acl_state(cleared_only, tomb_at_3).active_tombstone,
        None
    );
    let tomb_at_4 = MemberAclState {
        cleared_ver: None,
        active_tombstone: Some((ACL_REMOVE_PENDING, 4)),
        joined_at_ver: None,
    };
    assert_eq!(
        merge_member_acl_state(cleared_only, tomb_at_4).active_tombstone,
        Some((ACL_REMOVE_PENDING, 4))
    );

    let t_rank0 = MemberAclState {
        cleared_ver: None,
        active_tombstone: Some(("customA", 5)),
        joined_at_ver: None,
    };
    let t_rank0_hi = MemberAclState {
        cleared_ver: None,
        active_tombstone: Some(("customZ", 5)),
        joined_at_ver: None,
    };
    let t_rank1 = MemberAclState {
        cleared_ver: None,
        active_tombstone: Some((ACL_REMOVE_PENDING, 5)),
        joined_at_ver: None,
    };
    let t_rank2 = MemberAclState {
        cleared_ver: None,
        active_tombstone: Some((ACL_REMOVE_PENDING_ROTATED, 5)),
        joined_at_ver: None,
    };
    let t_rank2_other = MemberAclState {
        cleared_ver: None,
        active_tombstone: Some(("z:rotated", 5)),
        joined_at_ver: None,
    };
    assert_eq!(
        merge_member_acl_state(t_rank0, t_rank0_hi).active_tombstone,
        Some(("customZ", 5))
    );
    assert_eq!(
        merge_member_acl_state(t_rank0_hi, t_rank1).active_tombstone,
        Some((ACL_REMOVE_PENDING, 5))
    );
    assert_eq!(
        merge_member_acl_state(t_rank1, t_rank2).active_tombstone,
        Some((ACL_REMOVE_PENDING_ROTATED, 5))
    );
    assert_eq!(
        merge_member_acl_state(t_rank2, t_rank2_other).active_tombstone,
        Some(("z:rotated", 5))
    );

    let join_at_3 = MemberAclState {
        cleared_ver: None,
        active_tombstone: None,
        joined_at_ver: Some(3),
    };
    assert_eq!(
        merge_member_acl_state(cleared_only, join_at_3).joined_at_ver,
        None
    );
    let join_at_4 = MemberAclState {
        cleared_ver: None,
        active_tombstone: None,
        joined_at_ver: Some(4),
    };
    assert_eq!(
        merge_member_acl_state(cleared_only, join_at_4).joined_at_ver,
        Some(4)
    );

    let join_at_5 = MemberAclState {
        cleared_ver: None,
        active_tombstone: None,
        joined_at_ver: Some(5),
    };
    let eq_ver = merge_member_acl_state(t_rank1, join_at_5);
    assert_eq!(eq_ver.joined_at_ver, None);
    assert_eq!(eq_ver.active_tombstone, Some((ACL_REMOVE_PENDING, 5)));

    let join_at_6 = MemberAclState {
        cleared_ver: None,
        active_tombstone: None,
        joined_at_ver: Some(6),
    };
    let gt_ver = merge_member_acl_state(t_rank1, join_at_6);
    assert_eq!(gt_ver.joined_at_ver, Some(6));
    assert_eq!(gt_ver.active_tombstone, None);

    assert_eq!(
        mark_member_acl_remove_pending(2, Some(4), None, false),
        (5, ACL_REMOVE_PENDING, 5)
    );
    assert_eq!(
        mark_member_acl_remove_pending(4, Some(4), None, true),
        (5, ACL_REMOVE_PENDING_ROTATED, 5)
    );
    assert_eq!(
        mark_member_acl_remove_pending(5, Some(4), None, false),
        (5, ACL_REMOVE_PENDING, 5)
    );
    assert_eq!(
        mark_member_acl_remove_pending(10, Some(4), None, false),
        (10, ACL_REMOVE_PENDING, 10)
    );
    assert_eq!(
        mark_member_acl_remove_pending(3, None, Some((ACL_REMOVE_PENDING, 7)), true),
        (3, ACL_REMOVE_PENDING, 7)
    );
    assert_eq!(
        mark_member_acl_remove_pending(4, None, Some((ACL_REMOVE_PENDING, 4)), true),
        (4, ACL_REMOVE_PENDING_ROTATED, 4)
    );
    assert_eq!(
        mark_member_acl_remove_pending(4, None, Some(("z:rotated", 4)), true),
        (4, "z:rotated", 4)
    );

    assert_eq!(settle_member_acl_version(10, empty), 10);
    assert_eq!(
        settle_member_acl_version(
            2,
            MemberAclState {
                cleared_ver: Some(3),
                active_tombstone: Some((ACL_REMOVE_PENDING, 9)),
                joined_at_ver: Some(4),
            }
        ),
        9
    );
    assert_eq!(
        settle_member_acl_version(
            2,
            MemberAclState {
                cleared_ver: Some(3),
                active_tombstone: None,
                joined_at_ver: Some(12),
            }
        ),
        12
    );
    assert_eq!(
        settle_member_acl_version(
            2,
            MemberAclState {
                cleared_ver: Some(15),
                active_tombstone: None,
                joined_at_ver: Some(4),
            }
        ),
        15
    );

    assert_eq!(join_pending_op_value(None, None), None);
    assert_eq!(join_pending_op_value(Some("a"), None), Some("a"));
    assert_eq!(join_pending_op_value(None, Some("b")), Some("b"));
    assert_eq!(join_pending_op_value(Some("a"), Some("b")), Some("b"));
    assert_eq!(join_pending_op_value(Some("b"), Some("a")), Some("b"));
    assert_eq!(join_pending_op_value(Some("a"), Some("a")), Some("a"));
}

#[test]
fn owner_state_legacy_uri_and_circle_validation_and_ops() {
    assert_eq!(
        from_legacy_space_uri("at://did:plc:alice/space/col/rkey").as_deref(),
        Some("at:space/did:plc:alice/col/rkey")
    );
    for invalid in [
        "at:space/did:plc:alice/col/rkey",
        "at://did:plc:alice",
        "at://did:plc:alice/other/col/rkey",
        "at://alice.bsky.social/space/col/rkey",
        "at://did:plc:alice/space/",
    ] {
        assert_eq!(from_legacy_space_uri(invalid), None, "{invalid}");
    }

    assert_eq!(
        CircleOwnerState::acl_tombstone_key("did:plc:bob"),
        "__acl__:did:plc:bob"
    );
    assert_eq!(
        CircleOwnerState::acl_tombstone_ver_key("did:plc:bob"),
        "__acl_ver__:did:plc:bob"
    );
    assert_eq!(
        CircleOwnerState::acl_cleared_tombstone_key("did:plc:bob"),
        "__acl_cleared__:did:plc:bob"
    );

    let base = CircleOwnerState {
        circle_id: "c".repeat(256),
        space_uri: "s".repeat(512),
        current_key_version: 3,
        joined_at_version_by_did: BTreeMap::new(),
        pending_ops: BTreeMap::new(),
        updated_at: "2026-11-15T10:00:00.000Z".to_owned(),
    };
    base.validate().unwrap();

    let mut bad = base.clone();
    bad.circle_id = String::new();
    assert!(bad.validate().is_err());
    bad.circle_id = "c".repeat(257);
    assert!(bad.validate().is_err());

    let mut bad = base.clone();
    bad.space_uri = String::new();
    assert!(bad.validate().is_err());
    bad.space_uri = "s".repeat(513);
    assert!(bad.validate().is_err());

    let mut bad = base.clone();
    bad.joined_at_version_by_did.insert(String::new(), 1);
    assert!(bad.validate().is_err());

    for (k, v) in [
        ("", "1"),
        ("__acl__:", ACL_REMOVE_PENDING),
        ("__acl_ver__:", "1"),
        ("__acl_ver__:did:plc:bob", ""),
        ("__acl_ver__:did:plc:bob", "abc"),
        ("__acl_ver__:did:plc:bob", "999999999999999999999"),
        ("__acl_cleared__:", "1"),
        ("__acl_cleared__:did:plc:bob", "bad"),
    ] {
        let mut bad = base.clone();
        bad.pending_ops.insert(k.to_owned(), v.to_owned());
        assert!(bad.validate().is_err(), "key={k} val={v}");
    }

    let mut bad = base.clone();
    bad.updated_at = "invalid".to_owned();
    assert!(bad.validate().is_err());

    let mut legacy = base.clone();
    legacy.pending_ops.insert(
        CircleOwnerState::acl_cleared_tombstone_key("did:plc:bob"),
        "aclRemovedCleared:4".to_owned(),
    );
    assert_eq!(legacy.cleared_acl_version("did:plc:bob"), Some(4));
    assert!(!legacy.has_acl_tombstone("did:plc:bob"));

    legacy.pending_ops.insert(
        CircleOwnerState::acl_tombstone_key("did:plc:carol"),
        ACL_REMOVE_PENDING.to_owned(),
    );
    assert!(legacy.has_acl_tombstone("did:plc:carol"));
    assert_eq!(
        legacy.member_acl_state("did:plc:carol").active_tombstone,
        Some((ACL_REMOVE_PENDING, 3))
    );

    assert!(!legacy.record_acl_tombstone_cleared("did:plc:nobody"));

    let mut only_op = base.clone();
    only_op
        .pending_ops
        .insert("did:plc:op".to_owned(), "op1".to_owned());
    assert!(only_op.record_acl_tombstone_cleared("did:plc:op"));
    assert_eq!(only_op.cleared_acl_version("did:plc:op"), Some(3));

    let mut only_member = base.clone();
    only_member
        .joined_at_version_by_did
        .insert("did:plc:mem".to_owned(), 2);
    assert!(only_member.record_acl_tombstone_cleared("did:plc:mem"));
    assert_eq!(only_member.cleared_acl_version("did:plc:mem"), Some(3));

    let mut other_circle = base.clone();
    other_circle.circle_id = "other".to_owned();
    assert!(base.merge(&other_circle).is_err());

    let mut s1 = base.clone();
    s1.joined_at_version_by_did
        .insert("did:plc:dave".to_owned(), 1);
    s1.pending_ops
        .insert("did:plc:dave".to_owned(), "old-op".to_owned());
    s1.pending_ops
        .insert("did:plc:cleared".to_owned(), "stale-op".to_owned());
    let mut s2 = base.clone();
    s2.joined_at_version_by_did
        .insert("did:plc:dave".to_owned(), 2);
    s2.pending_ops.insert(
        CircleOwnerState::acl_cleared_tombstone_key("did:plc:cleared"),
        "1".to_owned(),
    );
    let merged = s1.merge(&s2).unwrap();
    assert!(!merged.pending_ops.contains_key("did:plc:dave"));
    assert!(!merged.pending_ops.contains_key("did:plc:cleared"));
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
    assert!(block_on(alice.get_circle_owner_state("")).is_err());
    assert!(block_on(alice.get_circle_owner_state(&"c".repeat(257))).is_err());
    assert_eq!(
        block_on(alice.get_circle_owner_state(&"c".repeat(256))).unwrap(),
        None
    );
    assert!(block_on(alice.clear_circle_acl_tombstone("", net::B)).is_err());
    assert!(block_on(alice.clear_circle_acl_tombstone("c1", "")).is_err());
    assert_eq!(
        block_on(alice.clear_circle_acl_tombstone("absent", net::B)).unwrap(),
        None
    );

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
    let circle = CircleOwnerState {
        circle_id: "circle-m".to_owned(),
        space_uri: "at:space/did:plc:alice/blue.catbird.circles.circle/circle-m".to_owned(),
        current_key_version: 1,
        joined_at_version_by_did: BTreeMap::from([(net::B.to_owned(), 1)]),
        pending_ops: BTreeMap::new(),
        updated_at: "2026-11-15T10:00:00.000Z".to_owned(),
    };
    let cid1 = block_on(alice.put_circle_owner_state(&circle, None)).unwrap();
    let (_, fetched_cid) = block_on(sibling_fresh.get_circle_owner_state("circle-m"))
        .unwrap()
        .unwrap();
    assert_eq!(fetched_cid.as_deref(), Some(cid1.as_str()));

    let mut sibling_nocache =
        net::sibling_with(&net, &clock, &mut alice, 4, Box::new(net.mailbox(net::A)));
    assert_eq!(
        block_on(sibling_nocache.put_circle_owner_state(&circle, Some("wrong-cid"))),
        Err(Error::Conflict)
    );
    assert_eq!(
        block_on(sibling_nocache.put_circle_owner_state(
            &{
                let mut missing = circle.clone();
                missing.circle_id = "missing-circle".to_owned();
                missing
            },
            Some("any-cid")
        )),
        Err(Error::Conflict)
    );
    let mut c2 = circle.clone();
    c2.current_key_version = 2;
    let cid2 = block_on(sibling_nocache.put_circle_owner_state(&c2, Some(&cid1))).unwrap();
    assert_ne!(cid1, cid2);

    let mut dirty_create = CircleOwnerState {
        circle_id: "circle-dirty".to_owned(),
        space_uri: "at:space/did:plc:alice/blue.catbird.circles.circle/circle-dirty".to_owned(),
        current_key_version: 2,
        joined_at_version_by_did: BTreeMap::from([(net::B.to_owned(), 1)]),
        pending_ops: BTreeMap::from([
            (
                CircleOwnerState::acl_tombstone_key(net::B),
                ACL_REMOVE_PENDING.to_owned(),
            ),
            (
                CircleOwnerState::acl_tombstone_ver_key(net::B),
                "2".to_owned(),
            ),
        ]),
        updated_at: "2026-11-15T10:00:00.000Z".to_owned(),
    };
    let (created_clean, _) = block_on(alice.merge_circle_owner_state(&dirty_create)).unwrap();
    assert!(!created_clean.joined_at_version_by_did.contains_key(net::B));
    assert!(created_clean.has_acl_tombstone(net::B));

    let (unchanged, _) =
        block_on(alice.clear_circle_acl_tombstone("circle-dirty", "did:plc:other"))
            .unwrap()
            .unwrap();
    assert!(unchanged.has_acl_tombstone(net::B));

    let mb = net.mailbox(net::A);
    let (raw_r, _) = block_on(mb.get_read_state("conv-1")).unwrap().unwrap();
    block_on(mb.put_read_state("conv-other", &raw_r, None)).unwrap();
    assert!(block_on(alice.get_read_state("conv-other")).is_err());

    let (raw_c, _) = block_on(mb.get_circle_owner_state("circle-m"))
        .unwrap()
        .unwrap();
    block_on(mb.put_circle_owner_state("circle-other", &raw_c, None)).unwrap();
    assert!(block_on(alice.get_circle_owner_state("circle-other")).is_err());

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

    dirty_create.current_key_version = 3;
    dirty_create.mark_acl_remove_pending(net::B, true);
    conflict_budget.store(1, Ordering::SeqCst);
    let (merged_retry, _) = block_on(c_retry.merge_circle_owner_state(&dirty_create)).unwrap();
    assert!(merged_retry.has_acl_tombstone(net::B));

    conflict_budget.store(1, Ordering::SeqCst);
    let (cleared_retry, _) = block_on(c_retry.clear_circle_acl_tombstone("circle-dirty", net::B))
        .unwrap()
        .unwrap();
    assert!(!cleared_retry.has_acl_tombstone(net::B));

    conflict_budget.store(6, Ordering::SeqCst);
    assert_eq!(
        block_on(c_retry.advance_read_state("conv-exhaust", 1)),
        Err(Error::Conflict)
    );
    conflict_budget.store(6, Ordering::SeqCst);
    assert_eq!(
        block_on(c_retry.merge_circle_owner_state(&dirty_create)),
        Err(Error::Conflict)
    );
    let mut re_tomb = dirty_create.clone();
    re_tomb.current_key_version = 5;
    re_tomb.mark_acl_remove_pending(net::B, false);
    block_on(alice.merge_circle_owner_state(&re_tomb)).unwrap();
    conflict_budget.store(6, Ordering::SeqCst);
    assert_eq!(
        block_on(c_retry.clear_circle_acl_tombstone("circle-dirty", net::B)),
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

    // 1. CircleOwnerState::merge line 445 (`||` -> `&&`): due to `&&` > `||` precedence, mutating the
    //    second `||` makes `is_internal_acl_key` return `false` for BOTH `__acl_ver__:` and `__acl_cleared__:`.
    //    When a v1 tombstone is superseded by a v2 rejoin (`joined_at_version_by_did`), `active_tombstones`
    //    is empty so stale `__acl_ver__:<did>` MUST be stripped and would otherwise leak into `pending_ops`.
    let base_space = "at:space/did:plc:alice/blue.catbird.circle.encrypted/circle-leak";
    let tomb_state = CircleOwnerState {
        circle_id: "circle-leak".to_owned(),
        space_uri: base_space.to_owned(),
        current_key_version: 2,
        joined_at_version_by_did: BTreeMap::new(),
        pending_ops: BTreeMap::from([
            (
                CircleOwnerState::acl_tombstone_key(net::B),
                ACL_REMOVE_PENDING.to_owned(),
            ),
            (
                CircleOwnerState::acl_tombstone_ver_key(net::B),
                "1".to_owned(),
            ),
        ]),
        updated_at: "2026-11-15T10:00:00.000Z".to_owned(),
    };
    let rejoined_state = CircleOwnerState {
        circle_id: "circle-leak".to_owned(),
        space_uri: base_space.to_owned(),
        current_key_version: 2,
        joined_at_version_by_did: BTreeMap::from([(net::B.to_owned(), 2)]),
        pending_ops: BTreeMap::new(),
        updated_at: "2026-11-15T10:01:00.000Z".to_owned(),
    };
    let merged = tomb_state.merge(&rejoined_state).unwrap();
    assert!(
        !merged
            .pending_ops
            .contains_key(&CircleOwnerState::acl_tombstone_ver_key(net::B)),
        "stale internal __acl_ver__ key leaked into pending_ops"
    );

    // 2. parse_acl_version_str line 489 (`||` -> `&&`): Rust `"+5".parse::<u64>()` succeeds without
    //    explicit ASCII-digit guard, so `||` -> `&&` wrongly accepts `"+5"`.
    let plus_ver_state = CircleOwnerState {
        circle_id: "circle-plus".to_owned(),
        space_uri: "at:space/did:plc:alice/blue.catbird.circle.encrypted/circle-plus".to_owned(),
        current_key_version: 5,
        joined_at_version_by_did: BTreeMap::new(),
        pending_ops: BTreeMap::from([
            (
                CircleOwnerState::acl_tombstone_key(net::B),
                ACL_REMOVE_PENDING.to_owned(),
            ),
            (
                CircleOwnerState::acl_tombstone_ver_key(net::B),
                "+5".to_owned(),
            ),
        ]),
        updated_at: "2026-11-15T10:00:00.000Z".to_owned(),
    };
    assert!(matches!(
        plus_ver_state.merge(&plus_ver_state),
        Err(Error::Malformed(_))
    ));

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
    let c_state = CircleOwnerState {
        circle_id: "circle-list".to_owned(),
        space_uri: "at:space/did:plc:alice/blue.catbird.circle.encrypted/circle-list".to_owned(),
        current_key_version: 3,
        joined_at_version_by_did: BTreeMap::new(),
        pending_ops: BTreeMap::new(),
        updated_at: "2026-11-15T10:03:00.000Z".to_owned(),
    };
    block_on(alice1.merge_circle_owner_state(&c_state)).unwrap();
    let circle_list = block_on(alice1.list_circle_owner_states()).unwrap();
    assert!(
        circle_list
            .iter()
            .any(|c| c.circle_id == "circle-list" && c.current_key_version == 3)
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
