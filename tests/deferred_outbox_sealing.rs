//! Tests for deferred outbox sealing and re-sealing across epoch rotations.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use futures::executor::block_on;
use labyrinth::client::{Backends, Clock, Labyrinth, RecoveryRekeyPlan};
use labyrinth::mailbox::EpochPublic;
use labyrinth::records::Batch;
use labyrinth::recovery_share::{RecoveryShare, RecoveryShares, ShareStore, fetch_verifier};
use labyrinth::sign::Ed25519Transport;
use labyrinth::store::memory::{MemoryBackend, MemoryDirectory, MemoryThreads};
use labyrinth::store::{ChatDeviceKey, MailboxDirectory, Stored, ThreadStore, TimeRange};
use labyrinth::vault_key_table::VaultKeyTable;
use labyrinth::virtual_device::Mechanism;
use labyrinth::{Error, Result};

const A: &str = "did:plc:alice0000000000000000000";
const B: &str = "did:plc:bob000000000000000000000";
const C: &str = "did:plc:carol0000000000000000000";

#[derive(Clone, Default)]
struct TestClock(Arc<AtomicU64>);

impl Clock for TestClock {
    fn now_ms(&self) -> u64 {
        1_791_000_000_000 + self.0.fetch_add(1, Ordering::Relaxed)
    }
}

fn signer(seed: u8) -> Ed25519Transport {
    Ed25519Transport(ed25519_dalek::SigningKey::from_bytes(&[seed; 32]))
}

fn tpub(seed: u8) -> [u8; 32] {
    signer(seed).0.verifying_key().to_bytes()
}

fn backends(net: &MemoryBackend, clock: &TestClock, did: &str) -> Backends {
    Backends {
        mailbox: Box::new(net.mailbox(did)),
        threads: Box::new(net.threads(did)),
        directory: Box::new(net.directory()),
        publishers: vec![],
        clock: Box::new(clock.clone()),
    }
}

fn init_device(net: &MemoryBackend, clock: &TestClock, did: &str, seed: u8) -> Labyrinth {
    net.register_chat_device(did, tpub(seed));
    block_on(Labyrinth::initialize(
        did,
        Box::new(signer(seed)),
        backends(net, clock, did),
    ))
    .unwrap()
}

fn enroll_sibling(
    net: &MemoryBackend,
    clock: &TestClock,
    existing: &mut Labyrinth,
    did: &str,
    seed: u8,
) -> Labyrinth {
    let mut r = existing.otc_offer().unwrap();
    let typed = r.code().as_str().to_owned();
    let (init, hello) = Labyrinth::otc_start(did, &typed).unwrap();
    let reply = block_on(existing.otc_respond(&mut r, &hello)).unwrap();
    net.register_chat_device(did, tpub(seed));
    block_on(Labyrinth::enroll_via_otc(
        did,
        init,
        &reply.message,
        &reply.sealed_payload,
        Box::new(signer(seed)),
        backends(net, clock, did),
    ))
    .unwrap()
    .0
}

type ShareMap = BTreeMap<[u8; 16], (RecoveryShare, [u8; 32])>;

#[derive(Clone, Default)]
struct MemoryShareStore {
    did: String,
    shares: Arc<Mutex<ShareMap>>,
}

impl MemoryShareStore {
    fn new(did: &str) -> Self {
        Self {
            did: did.to_owned(),
            shares: Arc::new(Mutex::new(BTreeMap::new())),
        }
    }
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl ShareStore for MemoryShareStore {
    async fn put_share(
        &self,
        vdevice_id: &[u8; 16],
        share: &RecoveryShare,
        verifier: &[u8; 32],
        _mechanism: Mechanism,
    ) -> Result<()> {
        self.shares
            .lock()
            .unwrap()
            .insert(*vdevice_id, (share.clone(), *verifier));
        Ok(())
    }

    async fn get_share(
        &self,
        vdevice_id: &[u8; 16],
        fetch_token: &[u8; 32],
    ) -> Result<Option<RecoveryShare>> {
        let map = self.shares.lock().unwrap();
        let Some((share, stored_verifier)) = map.get(vdevice_id) else {
            return Ok(None);
        };
        if fetch_verifier(&self.did, vdevice_id, fetch_token) != *stored_verifier {
            return Ok(None);
        }
        Ok(Some(share.clone()))
    }

    async fn delete_share(&self, vdevice_id: &[u8; 16]) -> Result<()> {
        self.shares.lock().unwrap().remove(vdevice_id);
        Ok(())
    }
}

#[test]
fn sibling_rotation_does_not_block_owner_ops_and_tombstones() {
    let net = MemoryBackend::new();
    let clock = TestClock::default();
    let mut phone = init_device(&net, &clock, A, 1);
    let mut laptop = enroll_sibling(&net, &clock, &mut phone, A, 2);
    let mut spare = enroll_sibling(&net, &clock, &mut phone, A, 3);
    let mut bob = init_device(&net, &clock, B, 4);

    // Bob writes a message in thread-checkpoint and thread-leave.
    let roster_ab = block_on(bob.resolve_roster(&[A, B])).unwrap();
    block_on(bob.archive_outgoing("t-ckpt", &roster_ab, "m-ckpt", 10, b"checkpoint me")).unwrap();
    block_on(bob.archive_outgoing("t-leave", &roster_ab, "m-leave", 11, b"leave me")).unwrap();
    block_on(bob.flush()).unwrap();

    // Phone buffers an owner item in thread "t-owner" under the old epoch.
    block_on(phone.archive_owner("t-owner", "o1", 100, b"buffered owner item")).unwrap();
    assert_eq!(phone.pending_threads(), vec!["t-owner".to_owned()]);

    // Laptop rotates the account epoch by revoking `spare`.
    block_on(laptop.revoke_device(&spare.device_public().device_key_pub)).unwrap();

    // All owner operations succeed without Error::WrongEpoch:
    // 1) archive_owner on another thread
    block_on(phone.archive_owner("t-owner-2", "o2", 101, b"second owner item")).unwrap();
    // 2) delete_for_me tombstone
    block_on(phone.delete_for_me("t-ckpt", "m-ckpt", 10, Some(B), &[])).unwrap();
    // 3) checkpoint_thread_to_owner_mailbox
    let ckpt_n = block_on(phone.checkpoint_thread_to_owner_mailbox("t-ckpt")).unwrap();
    assert_eq!(ckpt_n, 0, "tombstoned m-ckpt should not be checkpointed");
    // 4) rearchive_thread_before_leave
    let leave_n = block_on(phone.rearchive_thread_before_leave("t-leave")).unwrap();
    assert_eq!(leave_n, 1);
    // 5) flush_owner on the originally buffered thread
    let flushed = block_on(phone.flush_owner("t-owner")).unwrap();
    assert_eq!(flushed.unwrap().count, 1);
    let flushed2 = block_on(phone.flush_owner("t-owner-2")).unwrap();
    assert_eq!(flushed2.unwrap().count, 1);
    assert!(phone.pending_threads().is_empty());

    // Active sibling decrypts buffered owner items; revoked spare cannot.
    let laptop_h = block_on(laptop.load_thread("t-owner", TimeRange::ALL)).unwrap();
    assert_eq!(laptop_h.messages.len(), 1);
    assert_eq!(laptop_h.messages[0].frame, b"buffered owner item");

    let spare_h = block_on(spare.load_thread("t-owner", TimeRange::ALL)).unwrap();
    assert!(spare_h.messages.is_empty());
}

#[test]
fn peer_rotation_reseals_sender_buffer_on_flush_thread() {
    let net = MemoryBackend::new();
    let clock = TestClock::default();
    let mut alice = init_device(&net, &clock, A, 1);
    let mut bob = init_device(&net, &clock, B, 2);

    let roster = block_on(alice.resolve_roster(&[A, B])).unwrap();
    block_on(alice.archive_outgoing("t1", &roster, "m1", 10, b"before bob rotates")).unwrap();
    assert_eq!(alice.pending_threads(), vec!["t1".to_owned()]);

    // Bob rotates his epoch while Alice's item sits in outbox.
    block_on(bob.rotate_epoch()).unwrap();

    let flushed = block_on(alice.flush_thread("t1")).unwrap();
    assert_eq!(flushed.len(), 1);
    assert_eq!(flushed[0].count, 1);
    assert!(alice.pending_threads().is_empty());

    let bob_h = block_on(bob.load_thread("t1", TimeRange::ALL)).unwrap();
    assert_eq!(bob_h.messages.len(), 1);
    assert_eq!(bob_h.messages[0].frame, b"before bob rotates");
}

struct RollbackDirectory {
    inner: MemoryDirectory,
    target_did: String,
    rollback_epoch: EpochPublic,
    active: Arc<AtomicBool>,
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl MailboxDirectory for RollbackDirectory {
    async fn latest(&self, did: &str) -> Result<Option<EpochPublic>> {
        if did == self.target_did && self.active.load(Ordering::SeqCst) {
            return Ok(Some(self.rollback_epoch.clone()));
        }
        self.inner.latest(did).await
    }

    async fn epoch(&self, did: &str, seq: u64) -> Result<Option<EpochPublic>> {
        self.inner.epoch(did, seq).await
    }

    async fn device_transport_keys(&self, did: &str) -> Result<Vec<ChatDeviceKey>> {
        self.inner.device_transport_keys(did).await
    }
}

#[test]
fn peer_rollback_still_fails_sender_flush_loudly_and_writes_no_ciphertext() {
    let net = MemoryBackend::new();
    let clock = TestClock::default();
    let mut bob = init_device(&net, &clock, B, 2);
    let bob_epoch0 = block_on(net.directory().latest(B)).unwrap().unwrap();
    // Advance Bob to epoch 1 so Alice pins epoch 1.
    block_on(bob.rotate_epoch()).unwrap();

    let rollback_active = Arc::new(AtomicBool::new(false));
    net.register_chat_device(A, tpub(1));
    let mut alice = block_on(Labyrinth::initialize(
        A,
        Box::new(signer(1)),
        Backends {
            directory: Box::new(RollbackDirectory {
                inner: net.directory(),
                target_did: B.to_owned(),
                rollback_epoch: bob_epoch0,
                active: rollback_active.clone(),
            }),
            ..backends(&net, &clock, A)
        },
    ))
    .unwrap();

    let roster = block_on(alice.resolve_roster(&[A, B])).unwrap();
    block_on(alice.archive_outgoing("t-rollback", &roster, "m1", 10, b"sensitive")).unwrap();

    // Directory now serves Bob's rolled-back epoch 0.
    rollback_active.store(true, Ordering::SeqCst);
    let err = block_on(alice.flush_thread("t-rollback")).unwrap_err();
    assert!(
        matches!(err, Error::EpochRollback { .. }),
        "expected EpochRollback, got {err:?}"
    );
    // No batch was written and buffer remains pending for inspection/discard.
    let batches = block_on(
        net.threads(A)
            .list_batches("t-rollback", None, TimeRange::ALL),
    )
    .unwrap();
    assert!(batches.is_empty());
    assert_eq!(alice.pending("t-rollback"), 1);
}

struct FailOneThreadStore {
    inner: MemoryThreads,
    fail_thread: String,
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl ThreadStore for FailOneThreadStore {
    fn author(&self) -> &str {
        self.inner.author()
    }

    async fn create_mek(&self, mek: &labyrinth::records::MekDistribution) -> Result<()> {
        self.inner.create_mek(mek).await
    }

    async fn find_meks(
        &self,
        t: &str,
        id: &[u8; 12],
    ) -> Result<Vec<Stored<labyrinth::records::MekDistribution>>> {
        self.inner.find_meks(t, id).await
    }

    async fn append_batch(&self, b: &Batch) -> Result<String> {
        if b.thread_id == self.fail_thread {
            return Err(Error::Backend("simulated thread outage".into()));
        }
        self.inner.append_batch(b).await
    }

    async fn list_batches(
        &self,
        t: &str,
        s: Option<&str>,
        r: TimeRange,
    ) -> Result<Vec<Stored<Batch>>> {
        self.inner.list_batches(t, s, r).await
    }
}

#[test]
fn flush_isolates_per_thread_backend_and_trust_errors() {
    let net = MemoryBackend::new();
    let clock = TestClock::default();
    let mut bob = init_device(&net, &clock, B, 2);
    let mut carol = init_device(&net, &clock, C, 3);

    net.register_chat_device(A, tpub(1));
    let mut alice = block_on(Labyrinth::initialize(
        A,
        Box::new(signer(1)),
        Backends {
            threads: Box::new(FailOneThreadStore {
                inner: net.threads(A),
                fail_thread: "t-bad-backend".to_owned(),
            }),
            ..backends(&net, &clock, A)
        },
    ))
    .unwrap();

    let roster_ab = block_on(alice.resolve_roster(&[A, B])).unwrap();
    let roster_ac = block_on(alice.resolve_roster(&[A, C])).unwrap();
    block_on(alice.archive_outgoing("t-bad-backend", &roster_ab, "m-bad", 1, b"bad")).unwrap();
    block_on(alice.archive_outgoing("t-bad-trust", &roster_ac, "m-trust", 2, b"trust")).unwrap();
    block_on(alice.archive_outgoing("t-healthy", &roster_ab, "m-ok", 3, b"healthy")).unwrap();
    block_on(alice.archive_owner("t-owner-healthy", "o-ok", 4, b"owner healthy")).unwrap();
    assert_eq!(
        alice.pending_threads(),
        vec![
            "t-bad-backend".to_owned(),
            "t-bad-trust".to_owned(),
            "t-healthy".to_owned(),
            "t-owner-healthy".to_owned(),
        ]
    );

    // Revoke Carol's chat device so t-bad-trust fails with Error::Unattested.
    net.remove_chat_device(C, tpub(3), 1);

    let err = block_on(alice.flush()).unwrap_err();
    assert!(matches!(err, Error::Backend(_) | Error::Unattested));

    // Both healthy threads flushed cleanly; only the two failing threads remain pending.
    assert_eq!(
        alice.pending_threads(),
        vec!["t-bad-backend".to_owned(), "t-bad-trust".to_owned()]
    );
    let bob_h = block_on(bob.load_thread("t-healthy", TimeRange::ALL)).unwrap();
    assert_eq!(bob_h.messages.len(), 1);
    assert_eq!(bob_h.messages[0].frame, b"healthy");
    let alice_owner = block_on(alice.load_thread("t-owner-healthy", TimeRange::ALL)).unwrap();
    assert_eq!(alice_owner.messages.len(), 1);
    assert_eq!(alice_owner.messages[0].frame, b"owner healthy");

    // Carol's thread wrote zero batches.
    let carol_batches = block_on(
        net.threads(A)
            .list_batches("t-bad-trust", None, TimeRange::ALL),
    )
    .unwrap();
    assert!(carol_batches.is_empty());
    let _ = &mut carol;
}

#[test]
fn account_security_ops_succeed_immediately_after_flush_following_sibling_rotation() {
    let net = MemoryBackend::new();
    let clock = TestClock::default();
    let mut phone = init_device(&net, &clock, A, 1);
    let mut laptop = enroll_sibling(&net, &clock, &mut phone, A, 2);
    let spare = enroll_sibling(&net, &clock, &mut phone, A, 3);

    let queue_both = |dev: &mut Labyrinth, tag: &str| {
        let roster = block_on(dev.resolve_roster(&[A])).unwrap();
        block_on(dev.archive_outgoing("t-sec", &roster, &format!("s-{tag}"), 10, b"sender msg"))
            .unwrap();
        block_on(dev.archive_owner("t-sec-owner", &format!("o-{tag}"), 11, b"owner msg")).unwrap();
    };

    // 1) rotate_epoch after sibling rotation + flush
    queue_both(&mut phone, "1");
    block_on(laptop.rotate_epoch()).unwrap();
    assert_eq!(
        block_on(phone.rotate_epoch()).unwrap_err(),
        Error::PendingWrites
    );
    block_on(phone.flush()).unwrap();
    block_on(phone.rotate_epoch()).unwrap();

    // 2) revoke_device_with_plan_and_report after sibling rotation + flush
    queue_both(&mut phone, "2");
    block_on(laptop.rotate_epoch()).unwrap();
    block_on(phone.flush()).unwrap();
    let (rep, unfinished) = block_on(phone.revoke_device_with_plan_and_report(
        &spare.device_public().device_key_pub,
        &RecoveryRekeyPlan::default(),
    ))
    .unwrap();
    assert!(unfinished.is_none());
    assert!(rep.new_epoch > 0);

    // 3) hard_shred_compaction_cut_with_plan_and_report after sibling rotation + flush
    queue_both(&mut phone, "3");
    block_on(laptop.rotate_epoch()).unwrap();
    assert_eq!(
        block_on(phone.hard_shred_compaction_cut_with_plan_and_report(
            &VaultKeyTable::new(),
            &RecoveryRekeyPlan::default(),
        ))
        .unwrap_err(),
        Error::PendingWrites
    );
    block_on(phone.flush()).unwrap();
    let table = VaultKeyTable::new();
    let (cut_rep, cut_unfin) = block_on(
        phone.hard_shred_compaction_cut_with_plan_and_report(&table, &RecoveryRekeyPlan::default()),
    )
    .unwrap();
    assert!(cut_unfin.is_none());
    assert!(cut_rep.new_epoch > rep.new_epoch);

    // 4) stage_passkey_in_rotation (via create_passkey_recovery) after sibling rotation + flush
    queue_both(&mut phone, "4");
    block_on(laptop.rotate_epoch()).unwrap();
    assert_eq!(
        block_on(phone.create_passkey_recovery(&[0x42u8; 32], b"cred-1")).unwrap_err(),
        Error::PendingWrites
    );
    block_on(phone.flush()).unwrap();
    block_on(phone.create_passkey_recovery(&[0x42u8; 32], b"cred-1")).unwrap();

    // 5) stage_code_in_rotation (via share-backed create_recovery_code) after sibling rotation + flush
    let share_store = MemoryShareStore::new(A);
    phone.set_recovery_shares(Some(RecoveryShares::new(Box::new(share_store))));
    queue_both(&mut phone, "5");
    block_on(laptop.rotate_epoch()).unwrap();
    assert_eq!(
        block_on(phone.create_recovery_code(Mechanism::Code)).unwrap_err(),
        Error::PendingWrites
    );
    block_on(phone.flush()).unwrap();
    block_on(phone.create_recovery_code(Mechanism::Code)).unwrap();
    phone.set_recovery_shares(None);
}

#[test]
fn unsend_discard_purge_and_export_state_handle_unsealed_buffers_safely() {
    let net = MemoryBackend::new();
    let clock = TestClock::default();
    let mut alice = init_device(&net, &clock, A, 1);
    let roster = block_on(alice.resolve_roster(&[A])).unwrap();

    let secret_sender = b"ULTRA_SECRET_UNSEALED_SENDER_PAYLOAD_999";
    let secret_owner = b"ULTRA_SECRET_UNSEALED_OWNER_PAYLOAD_888";
    block_on(alice.archive_outgoing("t1", &roster, "m1", 10, secret_sender)).unwrap();
    block_on(alice.archive_owner("t2", "o1", 11, secret_owner)).unwrap();
    assert_eq!(
        alice.pending_threads(),
        vec!["t1".to_owned(), "t2".to_owned()]
    );

    // export_state must NEVER persist unsealed outbox buffers.
    let exported = alice.export_state().unwrap();
    assert!(
        !exported
            .windows(secret_sender.len())
            .any(|w| w == secret_sender),
        "export_state leaked unsealed sender plaintext"
    );
    assert!(
        !exported
            .windows(secret_owner.len())
            .any(|w| w == secret_owner),
        "export_state leaked unsealed owner plaintext"
    );

    // unsend removes matching buffered sender item.
    let removed = block_on(alice.unsend("t1", "m1")).unwrap();
    assert_eq!(removed, 1);
    assert_eq!(alice.pending("t1"), 0);
    assert_eq!(alice.pending_threads(), vec!["t2".to_owned()]);

    // discard_pending removes buffered owner item.
    assert_eq!(alice.discard_pending("t2"), 1);
    assert!(alice.pending_threads().is_empty());

    // purge_account clears all buffered items.
    block_on(alice.archive_outgoing("t3", &roster, "m3", 12, secret_sender)).unwrap();
    block_on(alice.archive_owner("t4", "o4", 13, secret_owner)).unwrap();
    assert_eq!(alice.pending_threads().len(), 2);
    block_on(alice.purge_account()).unwrap();
    assert!(alice.pending_threads().is_empty());
}
