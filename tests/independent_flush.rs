//! Tests for independent per-thread flush handling and structured `FlushReport`
//! receipts and error separation.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use futures::executor::block_on;
use labyrinth::client::{
    Backends, Clock, FlushFailureKind, Labyrinth, OutboxLane, ThreadFlushFailure,
};
use labyrinth::records::Batch;
use labyrinth::sign::Ed25519Transport;
use labyrinth::store::memory::{MemoryBackend, MemoryThreads};
use labyrinth::store::{MailboxStore, Stored, ThreadStore, TimeRange};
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

struct ToggleFailThreadStore {
    inner: MemoryThreads,
    fail_thread: String,
    fail_active: Arc<AtomicBool>,
    successful_writes: Arc<Mutex<BTreeMap<String, usize>>>,
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl ThreadStore for ToggleFailThreadStore {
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
        if b.thread_id == self.fail_thread && self.fail_active.load(Ordering::SeqCst) {
            return Err(Error::Backend("simulated thread outage".into()));
        }
        let rkey = self.inner.append_batch(b).await?;
        *self
            .successful_writes
            .lock()
            .unwrap()
            .entry(b.thread_id.clone())
            .or_insert(0) += 1;
        Ok(rkey)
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

fn run_mixed_error_flush_report_case(backend_thread: &str, trust_thread: &str) {
    let net = MemoryBackend::new();
    let clock = TestClock::default();
    let mut bob = init_device(&net, &clock, B, 2);
    let mut carol = init_device(&net, &clock, C, 3);

    let fail_active = Arc::new(AtomicBool::new(true));
    let successful_writes: Arc<Mutex<BTreeMap<String, usize>>> =
        Arc::new(Mutex::new(BTreeMap::new()));

    net.register_chat_device(A, tpub(1));
    let mut alice = block_on(Labyrinth::initialize(
        A,
        Box::new(signer(1)),
        Backends {
            threads: Box::new(ToggleFailThreadStore {
                inner: net.threads(A),
                fail_thread: backend_thread.to_owned(),
                fail_active: fail_active.clone(),
                successful_writes: successful_writes.clone(),
            }),
            ..backends(&net, &clock, A)
        },
    ))
    .unwrap();

    let healthy_thread = "t-3-healthy";
    let owner_healthy_thread = "t-4-owner-healthy";

    let roster_ab = block_on(alice.resolve_roster(&[A, B])).unwrap();
    let roster_ac = block_on(alice.resolve_roster(&[A, C])).unwrap();
    block_on(alice.archive_outgoing(backend_thread, &roster_ab, "m-bad", 1, b"backend retry"))
        .unwrap();
    block_on(alice.archive_outgoing(trust_thread, &roster_ac, "m-trust", 2, b"unattested"))
        .unwrap();
    block_on(alice.archive_outgoing(healthy_thread, &roster_ab, "m-ok", 3, b"healthy")).unwrap();
    block_on(alice.archive_owner(owner_healthy_thread, "o-ok", 4, b"owner healthy")).unwrap();

    // Revoke Carol's chat device so trust_thread fails with Error::Unattested.
    net.remove_chat_device(C, tpub(3), 1);

    let report = block_on(alice.flush_report());
    assert!(!report.is_ok());
    assert!(report.has_verification_errors());
    assert!(report.has_retryable_errors());

    // Both healthy FlushedBatch receipts are preserved in deterministic sorted order.
    assert_eq!(report.flushed.len(), 2);
    assert_eq!(report.flushed[0].thread_id, healthy_thread);
    assert!(!report.flushed[0].owner);
    assert_eq!(report.flushed[0].count, 1);
    assert_eq!(report.flushed[1].thread_id, owner_healthy_thread);
    assert!(report.flushed[1].owner);
    assert_eq!(report.flushed[1].count, 1);

    // Verification and retryable errors are strictly separated and deterministic.
    assert_eq!(
        report.verification_errors,
        vec![ThreadFlushFailure {
            thread_id: trust_thread.to_owned(),
            lane: OutboxLane::Sender,
            kind: FlushFailureKind::Verification,
            error: Error::Unattested,
        }]
    );
    assert_eq!(
        report.retryable_errors,
        vec![ThreadFlushFailure {
            thread_id: backend_thread.to_owned(),
            lane: OutboxLane::Sender,
            kind: FlushFailureKind::Retryable,
            error: Error::Backend("simulated thread outage".into()),
        }]
    );

    // Collapsing into Result deterministically surfaces the verification error in both orders.
    assert_eq!(report.clone().into_result(), Err(Error::Unattested));

    // Only the two failing threads remain pending.
    let mut expected_pending = vec![backend_thread.to_owned(), trust_thread.to_owned()];
    expected_pending.sort();
    assert_eq!(alice.pending_threads(), expected_pending);

    // Resolve the transient backend outage and retry flush_report().
    fail_active.store(false, Ordering::SeqCst);
    let retry = block_on(alice.flush_report());
    assert!(!retry.is_ok());
    assert!(retry.has_verification_errors());
    assert!(!retry.has_retryable_errors());

    // Only the previously backend-failing thread flushes on retry.
    assert_eq!(retry.flushed.len(), 1);
    assert_eq!(retry.flushed[0].thread_id, backend_thread);
    assert!(!retry.flushed[0].owner);
    assert_eq!(retry.flushed[0].count, 1);

    // Verification failure still remains isolated and un-flushed.
    assert_eq!(
        retry.verification_errors,
        vec![ThreadFlushFailure {
            thread_id: trust_thread.to_owned(),
            lane: OutboxLane::Sender,
            kind: FlushFailureKind::Verification,
            error: Error::Unattested,
        }]
    );
    assert_eq!(alice.pending_threads(), vec![trust_thread.to_owned()]);

    // Assert every healthy thread was written exactly once across initial flush + retry.
    let writes = successful_writes.lock().unwrap().clone();
    assert_eq!(writes.get(healthy_thread).copied(), Some(1));
    assert_eq!(writes.get(backend_thread).copied(), Some(1));
    assert_eq!(writes.get(trust_thread).copied(), None);

    let healthy_batches = block_on(net.threads(A).list_batches(
        healthy_thread,
        None,
        TimeRange::ALL,
    ))
    .unwrap();
    assert_eq!(healthy_batches.len(), 1);

    let backend_batches = block_on(net.threads(A).list_batches(
        backend_thread,
        None,
        TimeRange::ALL,
    ))
    .unwrap();
    assert_eq!(backend_batches.len(), 1);

    let owner_batches = block_on(
        net.mailbox(A)
            .list_owner_batches(owner_healthy_thread, TimeRange::ALL),
    )
    .unwrap();
    assert_eq!(owner_batches.len(), 1);

    let trust_batches = block_on(
        net.threads(A)
            .list_batches(trust_thread, None, TimeRange::ALL),
    )
    .unwrap();
    assert!(trust_batches.is_empty());

    // Readers decrypt every committed message cleanly.
    let bob_healthy = block_on(bob.load_thread(healthy_thread, TimeRange::ALL)).unwrap();
    assert_eq!(bob_healthy.messages.len(), 1);
    assert_eq!(bob_healthy.messages[0].frame, b"healthy");

    let bob_retried = block_on(bob.load_thread(backend_thread, TimeRange::ALL)).unwrap();
    assert_eq!(bob_retried.messages.len(), 1);
    assert_eq!(bob_retried.messages[0].frame, b"backend retry");

    let alice_owner = block_on(alice.load_thread(owner_healthy_thread, TimeRange::ALL)).unwrap();
    assert_eq!(alice_owner.messages.len(), 1);
    assert_eq!(alice_owner.messages[0].frame, b"owner healthy");

    let _ = &mut carol;
}

#[test]
fn flush_report_mixed_errors_backend_then_verification_and_retry_writes_once() {
    run_mixed_error_flush_report_case("t-1-backend", "t-2-trust");
}

#[test]
fn flush_report_mixed_errors_verification_then_backend_and_retry_writes_once() {
    run_mixed_error_flush_report_case("t-2-backend", "t-1-trust");
}

#[test]
fn flush_stops_on_early_error_and_retry_writes_later_healthy_batches_once() {
    let net = MemoryBackend::new();
    let clock = TestClock::default();
    let mut bob = init_device(&net, &clock, B, 2);

    let fail_active = Arc::new(AtomicBool::new(true));
    let successful_writes: Arc<Mutex<BTreeMap<String, usize>>> =
        Arc::new(Mutex::new(BTreeMap::new()));

    net.register_chat_device(A, tpub(1));
    let mut alice = block_on(Labyrinth::initialize(
        A,
        Box::new(signer(1)),
        Backends {
            threads: Box::new(ToggleFailThreadStore {
                inner: net.threads(A),
                fail_thread: "t-1-early-fail".to_owned(),
                fail_active: fail_active.clone(),
                successful_writes: successful_writes.clone(),
            }),
            ..backends(&net, &clock, A)
        },
    ))
    .unwrap();

    let roster_ab = block_on(alice.resolve_roster(&[A, B])).unwrap();
    block_on(alice.archive_outgoing("t-1-early-fail", &roster_ab, "m-early", 1, b"early")).unwrap();
    block_on(alice.archive_outgoing("t-2-later-healthy", &roster_ab, "m-later", 2, b"later"))
        .unwrap();
    block_on(alice.archive_owner("t-3-later-owner", "o-later", 3, b"later owner")).unwrap();

    // Legacy flush() stops on the first failing thread without writing later healthy batches.
    let err = block_on(alice.flush()).unwrap_err();
    assert_eq!(err, Error::Backend("simulated thread outage".into()));
    assert!(successful_writes.lock().unwrap().is_empty());
    assert!(
        block_on(
            net.threads(A)
                .list_batches("t-2-later-healthy", None, TimeRange::ALL)
        )
        .unwrap()
        .is_empty()
    );
    assert!(
        block_on(
            net.mailbox(A)
                .list_owner_batches("t-3-later-owner", TimeRange::ALL)
        )
        .unwrap()
        .is_empty()
    );
    assert_eq!(
        alice.pending_threads(),
        vec![
            "t-1-early-fail".to_owned(),
            "t-2-later-healthy".to_owned(),
            "t-3-later-owner".to_owned(),
        ]
    );

    // After recovery, retrying flush() writes every batch once and returns all receipts.
    fail_active.store(false, Ordering::SeqCst);
    let flushed = block_on(alice.flush()).unwrap();
    assert_eq!(flushed.len(), 3);
    assert_eq!(flushed[0].thread_id, "t-1-early-fail");
    assert!(!flushed[0].owner);
    assert_eq!(flushed[1].thread_id, "t-2-later-healthy");
    assert!(!flushed[1].owner);
    assert_eq!(flushed[2].thread_id, "t-3-later-owner");
    assert!(flushed[2].owner);
    assert!(alice.pending_threads().is_empty());

    // A subsequent flush is a no-op; each batch was written exactly once.
    assert!(block_on(alice.flush()).unwrap().is_empty());
    let writes = successful_writes.lock().unwrap().clone();
    assert_eq!(writes.get("t-1-early-fail").copied(), Some(1));
    assert_eq!(writes.get("t-2-later-healthy").copied(), Some(1));
    assert_eq!(
        block_on(
            net.threads(A)
                .list_batches("t-1-early-fail", None, TimeRange::ALL)
        )
        .unwrap()
        .len(),
        1
    );
    assert_eq!(
        block_on(
            net.threads(A)
                .list_batches("t-2-later-healthy", None, TimeRange::ALL)
        )
        .unwrap()
        .len(),
        1
    );
    assert_eq!(
        block_on(
            net.mailbox(A)
                .list_owner_batches("t-3-later-owner", TimeRange::ALL)
        )
        .unwrap()
        .len(),
        1
    );

    let bob_early = block_on(bob.load_thread("t-1-early-fail", TimeRange::ALL)).unwrap();
    assert_eq!(bob_early.messages.len(), 1);
    assert_eq!(bob_early.messages[0].frame, b"early");

    let bob_later = block_on(bob.load_thread("t-2-later-healthy", TimeRange::ALL)).unwrap();
    assert_eq!(bob_later.messages.len(), 1);
    assert_eq!(bob_later.messages[0].frame, b"later");

    let alice_owner = block_on(alice.load_thread("t-3-later-owner", TimeRange::ALL)).unwrap();
    assert_eq!(alice_owner.messages.len(), 1);
    assert_eq!(alice_owner.messages[0].frame, b"later owner");
}

#[test]
fn flush_thread_stops_on_sender_error_and_retry_writes_both_lanes_once() {
    let net = MemoryBackend::new();
    let clock = TestClock::default();
    let mut bob = init_device(&net, &clock, B, 2);

    let fail_active = Arc::new(AtomicBool::new(true));
    let successful_writes: Arc<Mutex<BTreeMap<String, usize>>> =
        Arc::new(Mutex::new(BTreeMap::new()));

    net.register_chat_device(A, tpub(1));
    let mut alice = block_on(Labyrinth::initialize(
        A,
        Box::new(signer(1)),
        Backends {
            threads: Box::new(ToggleFailThreadStore {
                inner: net.threads(A),
                fail_thread: "t-shared".to_owned(),
                fail_active: fail_active.clone(),
                successful_writes: successful_writes.clone(),
            }),
            ..backends(&net, &clock, A)
        },
    ))
    .unwrap();

    let roster_ab = block_on(alice.resolve_roster(&[A, B])).unwrap();
    block_on(alice.archive_outgoing("t-shared", &roster_ab, "m-s", 1, b"sender")).unwrap();
    block_on(alice.archive_owner("t-shared", "m-o", 2, b"owner")).unwrap();

    // Legacy flush_thread() stops on sender failure without committing the later owner batch.
    let err = block_on(alice.flush_thread("t-shared")).unwrap_err();
    assert_eq!(err, Error::Backend("simulated thread outage".into()));
    assert!(successful_writes.lock().unwrap().is_empty());
    assert!(
        block_on(
            net.mailbox(A)
                .list_owner_batches("t-shared", TimeRange::ALL)
        )
        .unwrap()
        .is_empty()
    );
    assert_eq!(alice.pending("t-shared"), 2);

    // After recovery, retrying flush_thread() writes both lanes once.
    fail_active.store(false, Ordering::SeqCst);
    let flushed = block_on(alice.flush_thread("t-shared")).unwrap();
    assert_eq!(flushed.len(), 2);
    assert_eq!(flushed[0].thread_id, "t-shared");
    assert!(!flushed[0].owner);
    assert_eq!(flushed[1].thread_id, "t-shared");
    assert!(flushed[1].owner);
    assert!(alice.pending_threads().is_empty());

    assert!(block_on(alice.flush_thread("t-shared")).unwrap().is_empty());
    let writes = successful_writes.lock().unwrap().clone();
    assert_eq!(writes.get("t-shared").copied(), Some(1));
    assert_eq!(
        block_on(
            net.mailbox(A)
                .list_owner_batches("t-shared", TimeRange::ALL)
        )
        .unwrap()
        .len(),
        1
    );

    let bob_loaded = block_on(bob.load_thread("t-shared", TimeRange::ALL)).unwrap();
    assert_eq!(bob_loaded.messages.len(), 1);
    assert_eq!(bob_loaded.messages[0].frame, b"sender");

    let alice_loaded = block_on(alice.load_thread("t-shared", TimeRange::ALL)).unwrap();
    assert_eq!(alice_loaded.messages.len(), 2);
}

#[test]
fn flush_thread_report_isolates_sender_and_owner_lanes_and_retries_once() {
    let net = MemoryBackend::new();
    let clock = TestClock::default();
    let _bob = init_device(&net, &clock, B, 2);

    let fail_active = Arc::new(AtomicBool::new(true));
    let successful_writes: Arc<Mutex<BTreeMap<String, usize>>> =
        Arc::new(Mutex::new(BTreeMap::new()));

    net.register_chat_device(A, tpub(1));
    let mut alice = block_on(Labyrinth::initialize(
        A,
        Box::new(signer(1)),
        Backends {
            threads: Box::new(ToggleFailThreadStore {
                inner: net.threads(A),
                fail_thread: "t-shared".to_owned(),
                fail_active: fail_active.clone(),
                successful_writes: successful_writes.clone(),
            }),
            ..backends(&net, &clock, A)
        },
    ))
    .unwrap();

    let roster_ab = block_on(alice.resolve_roster(&[A, B])).unwrap();
    block_on(alice.archive_outgoing("t-shared", &roster_ab, "m-s", 1, b"sender")).unwrap();
    block_on(alice.archive_owner("t-shared", "m-o", 2, b"owner")).unwrap();

    // Sender lane fails with retryable Backend error, while owner lane commits and is reported.
    let report = block_on(alice.flush_thread_report("t-shared"));
    assert!(!report.is_ok());
    assert!(!report.has_verification_errors());
    assert!(report.has_retryable_errors());
    assert_eq!(report.flushed.len(), 1);
    assert_eq!(report.flushed[0].thread_id, "t-shared");
    assert!(report.flushed[0].owner);
    assert_eq!(report.flushed[0].count, 1);
    assert_eq!(
        report.retryable_errors,
        vec![ThreadFlushFailure {
            thread_id: "t-shared".to_owned(),
            lane: OutboxLane::Sender,
            kind: FlushFailureKind::Retryable,
            error: Error::Backend("simulated thread outage".into()),
        }]
    );

    // Retry after backend recovers: sender lane commits, owner lane is not rewritten.
    fail_active.store(false, Ordering::SeqCst);
    let retry = block_on(alice.flush_thread_report("t-shared"));
    assert!(retry.is_ok());
    assert_eq!(retry.flushed.len(), 1);
    assert_eq!(retry.flushed[0].thread_id, "t-shared");
    assert!(!retry.flushed[0].owner);
    assert_eq!(retry.flushed[0].count, 1);
    assert!(alice.pending_threads().is_empty());

    let owner_batches = block_on(
        net.mailbox(A)
            .list_owner_batches("t-shared", TimeRange::ALL),
    )
    .unwrap();
    assert_eq!(owner_batches.len(), 1);
    let writes = successful_writes.lock().unwrap().clone();
    assert_eq!(writes.get("t-shared").copied(), Some(1));
}

#[test]
fn flush_report_isolates_stale_owner_epoch_verification_error_from_healthy_sender() {
    let net = MemoryBackend::new();
    let clock = TestClock::default();
    let mut phone = init_device(&net, &clock, A, 1);
    let mut laptop = enroll_sibling(&net, &clock, &mut phone, A, 2);
    let mut bob = init_device(&net, &clock, B, 3);

    // Buffer a pre-sealed owner batch under epoch 0.
    block_on(phone.archive_owner("t-1-stale-owner", "o1", 10, b"stale owner")).unwrap();

    // Sibling rotates epoch to 1, making the buffered owner batch stale (WrongEpoch).
    block_on(laptop.rotate_epoch()).unwrap();

    // Sync phone and buffer a healthy sender batch on another thread under epoch 1.
    let roster_ab = block_on(phone.resolve_roster(&[A, B])).unwrap();
    block_on(phone.archive_outgoing("t-2-healthy-sender", &roster_ab, "m1", 11, b"healthy"))
        .unwrap();

    let report = block_on(phone.flush_report());
    assert!(!report.is_ok());
    assert!(report.has_verification_errors());
    assert!(!report.has_retryable_errors());
    assert_eq!(report.flushed.len(), 1);
    assert_eq!(report.flushed[0].thread_id, "t-2-healthy-sender");
    assert!(!report.flushed[0].owner);
    assert_eq!(
        report.verification_errors,
        vec![ThreadFlushFailure {
            thread_id: "t-1-stale-owner".to_owned(),
            lane: OutboxLane::Owner,
            kind: FlushFailureKind::Verification,
            error: Error::WrongEpoch,
        }]
    );
    assert_eq!(phone.pending_threads(), vec!["t-1-stale-owner".to_owned()]);

    let bob_h = block_on(bob.load_thread("t-2-healthy-sender", TimeRange::ALL)).unwrap();
    assert_eq!(bob_h.messages.len(), 1);
    assert_eq!(bob_h.messages[0].frame, b"healthy");
}

struct PerThreadErrorStore {
    inner: MemoryThreads,
    errors: BTreeMap<String, Error>,
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl ThreadStore for PerThreadErrorStore {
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
        if let Some(err) = self.errors.get(&b.thread_id) {
            return Err(err.clone());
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
fn flush_report_classifies_persistent_recovery_quota_errors_as_non_retryable() {
    let net = MemoryBackend::new();
    let clock = TestClock::default();
    let mut bob = init_device(&net, &clock, B, 2);

    let mut errors = BTreeMap::new();
    errors.insert(
        "t-1-retryable".to_owned(),
        Error::Backend("transient outage".into()),
    );
    errors.insert(
        "t-2-share-limit".to_owned(),
        Error::RecoveryShareLimitReached,
    );
    errors.insert(
        "t-3-tombstone-limit".to_owned(),
        Error::RecoveryTombstoneLimitReached,
    );

    net.register_chat_device(A, tpub(1));
    let mut alice = block_on(Labyrinth::initialize(
        A,
        Box::new(signer(1)),
        Backends {
            threads: Box::new(PerThreadErrorStore {
                inner: net.threads(A),
                errors,
            }),
            ..backends(&net, &clock, A)
        },
    ))
    .unwrap();

    let roster_ab = block_on(alice.resolve_roster(&[A, B])).unwrap();
    block_on(alice.archive_outgoing("t-1-retryable", &roster_ab, "m1", 1, b"retry")).unwrap();
    block_on(alice.archive_outgoing("t-2-share-limit", &roster_ab, "m2", 2, b"share")).unwrap();
    block_on(alice.archive_outgoing("t-3-tombstone-limit", &roster_ab, "m3", 3, b"tomb")).unwrap();
    block_on(alice.archive_outgoing("t-4-healthy", &roster_ab, "m4", 4, b"healthy")).unwrap();

    let report = block_on(alice.flush_report());
    assert!(!report.is_ok());
    assert!(!report.has_verification_errors());
    assert!(report.has_non_retryable_errors());
    assert!(report.has_retryable_errors());

    assert_eq!(report.flushed.len(), 1);
    assert_eq!(report.flushed[0].thread_id, "t-4-healthy");
    assert!(!report.flushed[0].owner);
    assert_eq!(report.flushed[0].count, 1);

    assert_eq!(
        report.non_retryable_errors,
        vec![
            ThreadFlushFailure {
                thread_id: "t-2-share-limit".to_owned(),
                lane: OutboxLane::Sender,
                kind: FlushFailureKind::NonRetryable,
                error: Error::RecoveryShareLimitReached,
            },
            ThreadFlushFailure {
                thread_id: "t-3-tombstone-limit".to_owned(),
                lane: OutboxLane::Sender,
                kind: FlushFailureKind::NonRetryable,
                error: Error::RecoveryTombstoneLimitReached,
            },
        ]
    );
    assert_eq!(
        report.retryable_errors,
        vec![ThreadFlushFailure {
            thread_id: "t-1-retryable".to_owned(),
            lane: OutboxLane::Sender,
            kind: FlushFailureKind::Retryable,
            error: Error::Backend("transient outage".into()),
        }]
    );

    // Persistent quota failure takes deterministic precedence over retryable backend error.
    assert_eq!(report.into_result(), Err(Error::RecoveryShareLimitReached));

    assert_eq!(
        alice.pending_threads(),
        vec![
            "t-1-retryable".to_owned(),
            "t-2-share-limit".to_owned(),
            "t-3-tombstone-limit".to_owned(),
        ]
    );

    let bob_healthy = block_on(bob.load_thread("t-4-healthy", TimeRange::ALL)).unwrap();
    assert_eq!(bob_healthy.messages.len(), 1);
    assert_eq!(bob_healthy.messages[0].frame, b"healthy");
}
