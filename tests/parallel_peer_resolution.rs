//! Integration tests for bounded parallel peer resolution, concurrent
//! `CompositeDirectory` / attestation lookups, single-operation deduplication,
//! live validation across consecutive flushes, error precedence, and parallel
//! intermediate epoch fetching.

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use futures::executor::block_on;
use labyrinth::client::{Backends, Clock, CompositeDirectory, Labyrinth};
use labyrinth::mailbox::EpochPublic;
use labyrinth::sign::Ed25519Transport;
use labyrinth::store::memory::{MemoryBackend, MemoryDirectory};
use labyrinth::store::{
    ChatDeviceKey, EpochHeadRead, KeyPublisher, MailboxDirectory, MemberDeviceKey,
    SequencerReceiptKey,
};
use labyrinth::{Error, Result};
use labyrinth_protocol::EpochPublicHeader;

const ALICE: &str = "did:plc:alice";
const BOB: &str = "did:plc:bob";
const CAROL: &str = "did:plc:carol";
const DAVE: &str = "did:plc:dave";

/// Deterministic manual clock for testing live validation without wall-clock sleeps.
#[derive(Clone)]
struct ManualClock(Arc<AtomicU64>);

impl ManualClock {
    fn new(start_ms: u64) -> Self {
        Self(Arc::new(AtomicU64::new(start_ms)))
    }
}

impl Clock for ManualClock {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

/// Future that yields `remaining` times before completing so concurrent
/// combinators (`join2`, `join3`, `map_bounded`) overlap under single-threaded
/// `futures::executor::block_on`.
struct YieldN {
    remaining: usize,
}

impl YieldN {
    fn new(remaining: usize) -> Self {
        Self { remaining }
    }
}

impl Future for YieldN {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        if self.remaining == 0 {
            Poll::Ready(())
        } else {
            self.remaining -= 1;
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    }
}

fn signer(seed: u8) -> Ed25519Transport {
    Ed25519Transport(ed25519_dalek::SigningKey::from_bytes(&[seed; 32]))
}

fn tpub(seed: u8) -> [u8; 32] {
    signer(seed).0.verifying_key().to_bytes()
}

fn init_member(net: &MemoryBackend, clock: &ManualClock, did: &str, seed: u8) -> Labyrinth {
    net.register_chat_device(did, tpub(seed));
    let b = Backends {
        mailbox: Box::new(net.mailbox(did)),
        threads: Box::new(net.threads(did)),
        directory: Box::new(net.directory()),
        publishers: vec![],
        clock: Box::new(clock.clone()),
    };
    block_on(Labyrinth::initialize(did, Box::new(signer(seed)), b)).unwrap()
}

fn init_member_with_dir(
    net: &MemoryBackend,
    clock: &ManualClock,
    did: &str,
    seed: u8,
    directory: Box<dyn MailboxDirectory>,
    publishers: Vec<Box<dyn KeyPublisher>>,
) -> Labyrinth {
    net.register_chat_device(did, tpub(seed));
    let b = Backends {
        mailbox: Box::new(net.mailbox(did)),
        threads: Box::new(net.threads(did)),
        directory,
        publishers,
        clock: Box::new(clock.clone()),
    };
    block_on(Labyrinth::initialize(did, Box::new(signer(seed)), b)).unwrap()
}

// ---------------------------------------------------------------------------
// Instrumented yielding directory for concurrency & phase assertions
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum RpcKind {
    PdsLatest,
    DsEpochChain,
    DsLatest,
    DsPairedHead,
    DeviceTransportKeys,
    PdsEpoch,
    DsEpoch,
}

#[derive(Default)]
struct ConcurrencyTrackerInner {
    active_rpcs: HashMap<RpcKind, usize>,
    max_simultaneous_rpcs: usize,
    saw_latest_strict_triple_overlap: bool,
    saw_all_four_peer_rpcs_overlap: bool,
    saw_epoch_pair_overlap: bool,
    active_peer_dids: HashMap<String, usize>,
    peak_in_flight_peers: usize,
    active_epoch_seqs: HashSet<u64>,
    peak_in_flight_epochs: usize,
    /// Counts distinct serial round-trip phases (incremented when a new batch
    /// of peer lookups begins after all previous in-flight peer RPCs drained,
    /// or when the wave advances).
    total_rpc_calls: HashMap<RpcKind, usize>,
    peer_latest_calls: HashMap<String, usize>,
    peer_transport_calls: HashMap<String, usize>,
    /// Tracks wave index: every time a peer RPC starts while `wave_open` is
    /// false, we open a new phase; when any RPC in the phase completes, we
    /// close `wave_open` so the next batch starts a new phase.
    wave_open: bool,
    phases: usize,
}

#[derive(Clone, Default)]
struct ConcurrencyTracker(Arc<Mutex<ConcurrencyTrackerInner>>);

impl ConcurrencyTracker {
    fn reset(&self) {
        let mut g = self.0.lock().unwrap();
        *g = ConcurrencyTrackerInner::default();
    }

    fn enter(&self, kind: RpcKind, did: &str, seq: Option<u64>, track_peer_wave: bool) {
        let mut g = self.0.lock().unwrap();
        *g.total_rpc_calls.entry(kind).or_insert(0) += 1;
        match kind {
            RpcKind::PdsLatest | RpcKind::DsLatest => {
                *g.peer_latest_calls.entry(did.to_owned()).or_insert(0) += 1;
            }
            RpcKind::DeviceTransportKeys => {
                *g.peer_transport_calls.entry(did.to_owned()).or_insert(0) += 1;
            }
            _ => {}
        }
        *g.active_rpcs.entry(kind).or_insert(0) += 1;
        let total_active: usize = g.active_rpcs.values().sum();
        g.max_simultaneous_rpcs = g.max_simultaneous_rpcs.max(total_active);

        let pds_l = g.active_rpcs.get(&RpcKind::PdsLatest).copied().unwrap_or(0) > 0;
        let ds_c = g
            .active_rpcs
            .get(&RpcKind::DsEpochChain)
            .copied()
            .unwrap_or(0)
            > 0;
        let ds_l = g.active_rpcs.get(&RpcKind::DsLatest).copied().unwrap_or(0) > 0;
        let dtk = g
            .active_rpcs
            .get(&RpcKind::DeviceTransportKeys)
            .copied()
            .unwrap_or(0)
            > 0;
        if pds_l && ds_c && ds_l {
            g.saw_latest_strict_triple_overlap = true;
        }
        if pds_l && ds_c && ds_l && dtk {
            g.saw_all_four_peer_rpcs_overlap = true;
        }
        let pds_e = g.active_rpcs.get(&RpcKind::PdsEpoch).copied().unwrap_or(0) > 0;
        let ds_e = g.active_rpcs.get(&RpcKind::DsEpoch).copied().unwrap_or(0) > 0;
        if pds_e && ds_e {
            g.saw_epoch_pair_overlap = true;
        }

        if track_peer_wave {
            if !g.wave_open {
                g.wave_open = true;
                g.phases += 1;
            }
            *g.active_peer_dids.entry(did.to_owned()).or_insert(0) += 1;
            let active_peers = g.active_peer_dids.len();
            g.peak_in_flight_peers = g.peak_in_flight_peers.max(active_peers);
        }

        if let Some(s) = seq {
            g.active_epoch_seqs.insert(s);
            let active_epochs = g.active_epoch_seqs.len();
            g.peak_in_flight_epochs = g.peak_in_flight_epochs.max(active_epochs);
        }
    }

    fn exit(&self, kind: RpcKind, did: &str, seq: Option<u64>, track_peer_wave: bool) {
        let mut g = self.0.lock().unwrap();
        if let Some(c) = g.active_rpcs.get_mut(&kind) {
            *c = c.saturating_sub(1);
            if *c == 0 {
                g.active_rpcs.remove(&kind);
            }
        }
        if track_peer_wave {
            if let Some(c) = g.active_peer_dids.get_mut(did) {
                *c = c.saturating_sub(1);
                if *c == 0 {
                    g.active_peer_dids.remove(did);
                }
            }
            if g.active_peer_dids.is_empty() {
                g.wave_open = false;
            }
        }
        if let Some(s) = seq {
            g.active_epoch_seqs.remove(&s);
        }
    }
}

struct InstrumentedDir {
    inner: MemoryDirectory,
    tracker: ConcurrencyTracker,
    is_pds: bool,
    yields: usize,
    /// Optional DID to ignore in peer wave tracking (e.g., own DID).
    ignore_did: Option<String>,
    /// Optional epoch overrides for adversarial chain tests.
    epoch_overrides: Arc<Mutex<HashMap<(String, u64), EpochPublic>>>,
    /// When true, `epoch_chain` returns `Ok(None)` (legacy DS mode) vs empty/real chain.
    return_chain: Arc<AtomicBool>,
    paired_read: Option<Arc<Mutex<Option<EpochHeadRead>>>>,
}

impl InstrumentedDir {
    fn new(inner: MemoryDirectory, tracker: ConcurrencyTracker, is_pds: bool) -> Self {
        Self {
            inner,
            tracker,
            is_pds,
            yields: 2,
            ignore_did: Some(ALICE.to_owned()),
            epoch_overrides: Arc::new(Mutex::new(HashMap::new())),
            return_chain: Arc::new(AtomicBool::new(false)),
            paired_read: None,
        }
    }

    fn should_track_peer(&self, did: &str) -> bool {
        self.ignore_did.as_deref() != Some(did)
    }
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl MailboxDirectory for InstrumentedDir {
    async fn latest(&self, did: &str) -> Result<Option<EpochPublic>> {
        let kind = if self.is_pds {
            RpcKind::PdsLatest
        } else {
            RpcKind::DsLatest
        };
        let track = self.should_track_peer(did);
        self.tracker.enter(kind, did, None, track);
        YieldN::new(self.yields).await;
        let res = self.inner.latest(did).await;
        self.tracker.exit(kind, did, None, track);
        res
    }

    async fn epoch(&self, did: &str, seq: u64) -> Result<Option<EpochPublic>> {
        let kind = if self.is_pds {
            RpcKind::PdsEpoch
        } else {
            RpcKind::DsEpoch
        };
        let track_seq = if self.should_track_peer(did) {
            Some(seq)
        } else {
            None
        };
        self.tracker.enter(kind, did, track_seq, false);
        YieldN::new(self.yields).await;
        let override_epoch = self
            .epoch_overrides
            .lock()
            .unwrap()
            .get(&(did.to_owned(), seq))
            .cloned();
        let res = match override_epoch {
            Some(e) => Ok(Some(e)),
            None => self.inner.epoch(did, seq).await,
        };
        self.tracker.exit(kind, did, track_seq, false);
        res
    }

    async fn epoch_chain(&self, did: &str) -> Result<Option<(Vec<EpochPublicHeader>, u64)>> {
        let track = self.should_track_peer(did);
        self.tracker.enter(RpcKind::DsEpochChain, did, None, track);
        YieldN::new(self.yields).await;
        let res = if self.return_chain.load(Ordering::SeqCst) {
            self.inner.epoch_chain(did).await
        } else {
            Ok(None)
        };
        self.tracker.exit(RpcKind::DsEpochChain, did, None, track);
        res
    }

    async fn epoch_chain_and_latest(&self, did: &str) -> Option<EpochHeadRead> {
        let response = self.paired_read.as_ref()?;
        self.tracker.enter(RpcKind::DsPairedHead, did, None, false);
        YieldN::new(self.yields).await;
        self.tracker.exit(RpcKind::DsPairedHead, did, None, false);
        Some(
            response
                .lock()
                .unwrap()
                .take()
                .expect("unexpected witness retry"),
        )
    }

    async fn device_transport_keys(&self, did: &str) -> Result<Vec<ChatDeviceKey>> {
        let track = self.should_track_peer(did);
        self.tracker
            .enter(RpcKind::DeviceTransportKeys, did, None, track);
        YieldN::new(self.yields).await;
        let res = self.inner.device_transport_keys(did).await;
        self.tracker
            .exit(RpcKind::DeviceTransportKeys, did, None, track);
        res
    }

    async fn member_device_keys(
        &self,
        thread_id: &str,
        did: &str,
    ) -> Result<Option<Vec<MemberDeviceKey>>> {
        self.inner.member_device_keys(thread_id, did).await
    }

    async fn sequencer_receipt_key(&self, thread_id: &str) -> Result<Option<SequencerReceiptKey>> {
        self.inner.sequencer_receipt_key(thread_id).await
    }
}

// ---------------------------------------------------------------------------
// 1. Concurrency overlap test for `latest_strict` and `accept_for_addressing`
// ---------------------------------------------------------------------------

#[test]
fn latest_strict_and_peer_addressing_overlap_all_four_directory_rpcs() {
    let net = MemoryBackend::new();
    let clock = ManualClock::new(1_791_000_000_000);
    let tracker = ConcurrencyTracker::default();

    let pds_dir = InstrumentedDir::new(net.directory(), tracker.clone(), true);
    let ds_dir = InstrumentedDir::new(net.directory(), tracker.clone(), false);
    let composite = CompositeDirectory::new(Box::new(pds_dir), Box::new(ds_dir));

    let mut alice = init_member_with_dir(&net, &clock, ALICE, 1, Box::new(composite), vec![]);
    let _bob = init_member(&net, &clock, BOB, 2);

    // Direct `CompositeDirectory::latest` starts pds.latest, ds.epoch_chain, ds.latest concurrently.
    tracker.reset();
    let pds2 = InstrumentedDir::new(net.directory(), tracker.clone(), true);
    let ds2 = InstrumentedDir::new(net.directory(), tracker.clone(), false);
    let comp2 = CompositeDirectory::new(Box::new(pds2), Box::new(ds2));
    let bob_epoch = block_on(comp2.latest(BOB)).unwrap().expect("bob enrolled");
    assert_eq!(bob_epoch.seq, 0);
    {
        let g = tracker.0.lock().unwrap();
        assert!(
            g.saw_latest_strict_triple_overlap,
            "latest_strict must run pds.latest, ds.epoch_chain, and ds.latest concurrently"
        );
        assert!(g.max_simultaneous_rpcs >= 3);
    }

    // `resolve_roster` overlaps `device_transport_keys` with `latest_strict` (all 4 RPCs in flight).
    tracker.reset();
    let roster = block_on(alice.resolve_roster(&[ALICE, BOB])).unwrap();
    assert_eq!(roster.len(), 2);
    {
        let g = tracker.0.lock().unwrap();
        assert!(
            g.saw_latest_strict_triple_overlap,
            "latest_strict must overlap pds.latest, ds.epoch_chain, ds.latest"
        );
        assert!(
            g.saw_all_four_peer_rpcs_overlap,
            "peer resolution must overlap device_transport_keys with latest_strict (4-way overlap)"
        );
        assert!(g.max_simultaneous_rpcs >= 4);
    }
}

struct PairedDirectory {
    directory: CompositeDirectory,
    next: Arc<Mutex<Option<EpochHeadRead>>>,
    tracker: ConcurrencyTracker,
}

impl PairedDirectory {
    fn new(net: &MemoryBackend) -> Self {
        let tracker = ConcurrencyTracker::default();
        let pds = InstrumentedDir::new(net.directory(), tracker.clone(), true);
        let mut witness = InstrumentedDir::new(net.directory(), tracker.clone(), false);
        let next = Arc::new(Mutex::new(None));
        witness.paired_read = Some(next.clone());
        let directory = CompositeDirectory::new(Box::new(pds), Box::new(witness))
            .with_offline_own_chain_fallback(ALICE, None);
        Self {
            directory,
            next,
            tracker,
        }
    }

    fn read(&self, response: EpochHeadRead, strict: bool) -> Result<Option<EpochPublic>> {
        self.tracker.reset();
        *self.next.lock().unwrap() = Some(response);
        let result = if strict {
            block_on(self.directory.latest_two_source(ALICE))
        } else {
            block_on(self.directory.latest(ALICE))
        };
        let g = self.tracker.0.lock().unwrap();
        assert_eq!(g.total_rpc_calls.get(&RpcKind::PdsLatest), Some(&1));
        assert_eq!(g.total_rpc_calls.get(&RpcKind::DsPairedHead), Some(&1));
        assert!(!g.total_rpc_calls.contains_key(&RpcKind::DsLatest));
        assert!(!g.total_rpc_calls.contains_key(&RpcKind::DsEpochChain));
        if strict {
            assert_eq!(g.max_simultaneous_rpcs, 2);
        }
        result
    }
}

fn witness_response(net: &MemoryBackend) -> EpochHeadRead {
    let ds = net.ds_directory();
    EpochHeadRead {
        chain: block_on(ds.epoch_chain(ALICE)),
        latest: block_on(ds.latest(ALICE)),
    }
}

#[test]
fn paired_witness_reads_once_per_lookup_and_observes_rotation() {
    let net = MemoryBackend::new();
    let mut alice = init_member_with_dir(
        &net,
        &ManualClock::new(1_791_000_000_000),
        ALICE,
        1,
        Box::new(net.directory()),
        vec![Box::new(net.ds_publisher(ALICE))],
    );
    let paired = PairedDirectory::new(&net);
    for seq in 0..=1 {
        if seq > 0 {
            block_on(alice.rotate_epoch()).unwrap();
        }
        for strict in [true, false] {
            let head = paired
                .read(witness_response(&net), strict)
                .unwrap()
                .unwrap();
            assert_eq!(head.seq, seq);
            assert_eq!(head.head, alice.latest_public().unwrap().head);
        }
    }
}

#[test]
fn paired_witness_preserves_chain_checks_and_independent_pds_evidence() {
    let net = MemoryBackend::new();
    let alice = init_member(&net, &ManualClock::new(1_791_000_000_000), ALICE, 1);
    let head = alice.latest_public().unwrap();
    let paired = PairedDirectory::new(&net);
    let response = |latest, floor| EpochHeadRead {
        chain: Ok(Some((vec![head.to_protocol_header()], floor))),
        latest,
    };
    let other = init_member(
        &MemoryBackend::new(),
        &ManualClock::new(1_791_000_000_000),
        ALICE,
        2,
    )
    .latest_public()
    .unwrap();
    for strict in [true, false] {
        assert_eq!(
            paired
                .read(response(Ok(Some(other.clone())), 0), strict)
                .unwrap_err(),
            Error::Malformed("ds latest diverges from ds epoch_chain")
        );
        assert_eq!(
            paired.read(response(Ok(None), 0), strict).unwrap_err(),
            Error::Malformed("ds epoch_chain non-empty without latest")
        );
        assert!(matches!(
            paired.read(response(Err(Error::Backend("latest".into())), 1), strict),
            Err(Error::EpochRollback { .. })
        ));
        let fork = EpochHeadRead {
            chain: Ok(Some((vec![other.to_protocol_header()], 0))),
            latest: Ok(Some(other.clone())),
        };
        assert!(matches!(
            paired.read(fork, strict),
            Err(Error::DirectoryFork { .. })
        ));
    }
}

#[test]
fn paired_witness_errors_and_absence_do_not_retry_or_implicitly_fall_back() {
    let net = MemoryBackend::new();
    let alice = init_member(&net, &ManualClock::new(1_791_000_000_000), ALICE, 1);
    let head = alice.latest_public().unwrap();
    let paired = PairedDirectory::new(&net);
    let offline = Error::Backend("witness offline".into());
    assert_eq!(
        paired
            .read(EpochHeadRead::failed(offline.clone()), true)
            .unwrap_err(),
        offline
    );
    // The explicitly enabled own-account fallback is still available.
    let own = paired
        .read(EpochHeadRead::failed(offline), false)
        .unwrap()
        .unwrap();
    assert_eq!(own.head, head.head);
    for strict in [true, false] {
        assert!(matches!(
            paired.read(EpochHeadRead::missing(), strict),
            Err(Error::DirectoryIncomplete {
                pds_present: true,
                ds_present: false
            })
        ));
        assert_eq!(
            paired
                .read(EpochHeadRead::failed(Error::BadSignature), strict)
                .unwrap_err(),
            Error::BadSignature
        );
        let recovered = EpochHeadRead {
            chain: Ok(None),
            latest: Ok(Some(head.clone())),
        };
        assert_eq!(
            paired.read(recovered, strict).unwrap().unwrap().head,
            head.head
        );
    }
}

// ---------------------------------------------------------------------------
// 2. 20-member group roster: bounded concurrency <= 8 and <= 3 phases
// ---------------------------------------------------------------------------

#[test]
fn group_roster_of_20_peers_caps_in_flight_at_8_and_completes_in_3_phases() {
    let net = MemoryBackend::new();
    let clock = ManualClock::new(1_791_000_000_000);
    let tracker = ConcurrencyTracker::default();

    let pds_dir = InstrumentedDir::new(net.directory(), tracker.clone(), true);
    let ds_dir = InstrumentedDir::new(net.directory(), tracker.clone(), false);
    let composite = CompositeDirectory::new(Box::new(pds_dir), Box::new(ds_dir));

    let mut alice = init_member_with_dir(&net, &clock, ALICE, 1, Box::new(composite), vec![]);

    let peer_dids: Vec<String> = (1..=19).map(|i| format!("did:plc:peer-{i:02}")).collect();
    for (idx, did) in peer_dids.iter().enumerate() {
        let _peer = init_member(&net, &clock, did, (idx as u8) + 10);
    }

    let mut group: Vec<&str> = Vec::with_capacity(20);
    group.push(ALICE);
    for did in &peer_dids {
        group.push(did.as_str());
    }

    tracker.reset();
    let roster = block_on(alice.resolve_roster(&group)).unwrap();
    assert_eq!(roster.len(), 20);
    // Deterministic ordering: peers in exact input order followed by self.
    for (idx, did) in peer_dids.iter().enumerate() {
        assert_eq!(roster[idx].0, *did);
    }
    assert_eq!(roster[19].0, ALICE);

    {
        let g = tracker.0.lock().unwrap();
        assert_eq!(
            g.peak_in_flight_peers, 8,
            "peak in-flight peers should hit and never exceed concurrency limit 8"
        );
        assert!(
            g.phases <= 3,
            "expected at most 3 parallel round-trip phases for 19 peers at concurrency 8, got {}",
            g.phases
        );
        assert!(g.saw_all_four_peer_rpcs_overlap);
    }

    // Verify `resolve_roster_report` preserves order and excludes only a bad peer.
    let bad_did = "did:plc:peer-05";
    net.remove_chat_device(bad_did, tpub(14), 1);
    tracker.reset();
    let report = block_on(alice.resolve_roster_report(&group)).unwrap();
    assert_eq!(report.excluded.len(), 1);
    assert_eq!(report.excluded[0].did, bad_did);
    assert_eq!(report.excluded[0].error, Error::Unattested);
    assert_eq!(report.roster.len(), 19);
    let expected_order: Vec<&str> = peer_dids
        .iter()
        .map(String::as_str)
        .filter(|d| *d != bad_did)
        .chain(std::iter::once(ALICE))
        .collect();
    let actual_order: Vec<&str> = report.roster.iter().map(|(d, _)| d.as_str()).collect();
    assert_eq!(actual_order, expected_order);
    {
        let g = tracker.0.lock().unwrap();
        assert!(g.peak_in_flight_peers <= 8);
        assert!(g.phases <= 3);
    }
}

// ---------------------------------------------------------------------------
// 3. Consecutive immediate flushes validate live & observe directory changes,
//    while deduplicating repeated peers within a single operation
// ---------------------------------------------------------------------------

#[test]
fn consecutive_immediate_flushes_validate_live_and_observe_directory_changes() {
    let net = MemoryBackend::new();
    let clock = ManualClock::new(1_791_000_000_000);
    let tracker = ConcurrencyTracker::default();

    let dir = InstrumentedDir::new(net.directory(), tracker.clone(), false);
    let mut alice = init_member_with_dir(&net, &clock, ALICE, 1, Box::new(dir), vec![]);
    let mut bob = init_member(&net, &clock, BOB, 2);
    let _carol = init_member(&net, &clock, CAROL, 3);
    let _dave = init_member(&net, &clock, DAVE, 4);

    // Deduplication within a single `resolve_roster` call when DIDs repeat.
    tracker.reset();
    let dup_roster =
        block_on(alice.resolve_roster(&[ALICE, BOB, CAROL, BOB, DAVE, CAROL])).unwrap();
    let dup_order: Vec<&str> = dup_roster.iter().map(|(d, _)| d.as_str()).collect();
    assert_eq!(dup_order, vec![BOB, CAROL, BOB, DAVE, CAROL, ALICE]);
    {
        let g = tracker.0.lock().unwrap();
        for peer in [BOB, CAROL, DAVE] {
            assert_eq!(
                g.peer_latest_calls.get(peer).copied().unwrap_or(0),
                1,
                "duplicate peer {peer} must be fetched once within a single resolve_roster"
            );
            assert_eq!(
                g.peer_transport_calls.get(peer).copied().unwrap_or(0),
                1,
                "duplicate peer {peer} transport keys must be fetched once within resolve_roster"
            );
        }
    }

    let group = [ALICE, BOB, CAROL, DAVE];
    let roster = block_on(alice.resolve_roster(&group)).unwrap();

    // Queue messages on two threads sharing the same peers and flush once:
    // within a single `flush()` call, each peer is validated live once across threads.
    block_on(alice.archive_outgoing("t1", &roster, "m1", 1, b"first")).unwrap();
    block_on(alice.archive_outgoing("t2", &roster, "m1b", 1, b"first-t2")).unwrap();
    tracker.reset();
    let flushed1 = block_on(alice.flush()).unwrap();
    assert_eq!(flushed1.len(), 2);
    {
        let g = tracker.0.lock().unwrap();
        for peer in [BOB, CAROL, DAVE] {
            assert_eq!(
                g.peer_latest_calls.get(peer).copied().unwrap_or(0),
                1,
                "single multi-thread flush must query live directory once per peer {peer}"
            );
            assert_eq!(
                g.peer_transport_calls.get(peer).copied().unwrap_or(0),
                1,
                "single multi-thread flush must query device transport keys once per peer {peer}"
            );
        }
    }

    // Immediate second flush (0ms clock delta, no directory change): must still validate live.
    block_on(alice.archive_outgoing("t1", &roster, "m2", 2, b"second")).unwrap();
    tracker.reset();
    let flushed2 = block_on(alice.flush()).unwrap();
    assert_eq!(flushed2.len(), 1);
    {
        let g = tracker.0.lock().unwrap();
        for peer in [BOB, CAROL, DAVE] {
            assert_eq!(
                g.peer_latest_calls.get(peer).copied().unwrap_or(0),
                1,
                "second immediate flush must re-validate live directory for {peer}"
            );
            assert_eq!(
                g.peer_transport_calls.get(peer).copied().unwrap_or(0),
                1,
                "second immediate flush must re-validate device transport keys for {peer}"
            );
        }
    }

    // Regression 1: directory epoch rotates between two immediate flushes (0ms elapsed).
    // Queue message 3, rotate Bob's epoch before the immediate flush, and verify flush observes it.
    block_on(alice.archive_outgoing("t1", &roster, "m3", 3, b"third")).unwrap();
    block_on(bob.rotate_epoch()).unwrap();
    assert_eq!(
        block_on(alice.flush()).unwrap_err(),
        Error::RosterMismatch,
        "immediate flush must observe peer epoch rotation without stale cache"
    );
    assert_eq!(alice.discard_pending("t1"), 1);

    // Regression 2: peer chat device key is revoked between two immediate flushes (0ms elapsed).
    let fresh_roster = block_on(alice.resolve_roster(&group)).unwrap();
    block_on(alice.archive_outgoing("t1", &fresh_roster, "m4", 4, b"fourth")).unwrap();
    assert_eq!(block_on(alice.flush()).unwrap().len(), 1);
    block_on(alice.archive_outgoing("t1", &fresh_roster, "m5", 5, b"fifth")).unwrap();
    net.remove_chat_device(CAROL, tpub(3), 1);
    assert_eq!(
        block_on(alice.flush()).unwrap_err(),
        Error::Unattested,
        "second immediate flush must observe peer chat device revocation"
    );
    assert_eq!(alice.discard_pending("t1"), 1);
}

// ---------------------------------------------------------------------------
// 4. Error-precedence tests for concurrent directory and peer lookups
// ---------------------------------------------------------------------------

type EpochErrMap = HashMap<(String, u64), (usize, Error)>;
type EpochOverrideMap = HashMap<(String, u64), (usize, EpochPublic)>;

struct ErrorPrecedenceDir {
    inner: MemoryDirectory,
    latest_err: Mutex<HashMap<String, (usize, Error)>>,
    latest_override: Mutex<HashMap<String, (usize, EpochPublic)>>,
    epoch_err: Arc<Mutex<EpochErrMap>>,
    epoch_override: Arc<Mutex<EpochOverrideMap>>,
    epoch_completed_order: Arc<Mutex<Vec<u64>>>,
    chain_err: Mutex<HashMap<String, (usize, Error)>>,
    keys_err: Mutex<HashMap<String, (usize, Error)>>,
}

impl ErrorPrecedenceDir {
    fn new(inner: MemoryDirectory) -> Self {
        Self {
            inner,
            latest_err: Mutex::new(HashMap::new()),
            latest_override: Mutex::new(HashMap::new()),
            epoch_err: Arc::new(Mutex::new(HashMap::new())),
            epoch_override: Arc::new(Mutex::new(HashMap::new())),
            epoch_completed_order: Arc::new(Mutex::new(Vec::new())),
            chain_err: Mutex::new(HashMap::new()),
            keys_err: Mutex::new(HashMap::new()),
        }
    }
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl MailboxDirectory for ErrorPrecedenceDir {
    async fn latest(&self, did: &str) -> Result<Option<EpochPublic>> {
        let err = self.latest_err.lock().unwrap().get(did).cloned();
        if let Some((yields, e)) = err {
            YieldN::new(yields).await;
            return Err(e);
        }
        let ov = self.latest_override.lock().unwrap().get(did).cloned();
        if let Some((yields, epoch)) = ov {
            YieldN::new(yields).await;
            return Ok(Some(epoch));
        }
        self.inner.latest(did).await
    }

    async fn epoch(&self, did: &str, seq: u64) -> Result<Option<EpochPublic>> {
        let err = self
            .epoch_err
            .lock()
            .unwrap()
            .get(&(did.to_owned(), seq))
            .cloned();
        if let Some((yields, e)) = err {
            YieldN::new(yields).await;
            self.epoch_completed_order.lock().unwrap().push(seq);
            return Err(e);
        }
        let ov = self
            .epoch_override
            .lock()
            .unwrap()
            .get(&(did.to_owned(), seq))
            .cloned();
        if let Some((yields, epoch)) = ov {
            YieldN::new(yields).await;
            self.epoch_completed_order.lock().unwrap().push(seq);
            return Ok(Some(epoch));
        }
        let res = self.inner.epoch(did, seq).await;
        self.epoch_completed_order.lock().unwrap().push(seq);
        res
    }

    async fn epoch_chain(&self, did: &str) -> Result<Option<(Vec<EpochPublicHeader>, u64)>> {
        let err = self.chain_err.lock().unwrap().get(did).cloned();
        if let Some((yields, e)) = err {
            YieldN::new(yields).await;
            return Err(e);
        }
        Ok(None)
    }

    async fn device_transport_keys(&self, did: &str) -> Result<Vec<ChatDeviceKey>> {
        let err = self.keys_err.lock().unwrap().get(did).cloned();
        if let Some((yields, e)) = err {
            YieldN::new(yields).await;
            return Err(e);
        }
        self.inner.device_transport_keys(did).await
    }

    async fn member_device_keys(
        &self,
        thread_id: &str,
        did: &str,
    ) -> Result<Option<Vec<MemberDeviceKey>>> {
        self.inner.member_device_keys(thread_id, did).await
    }

    async fn sequencer_receipt_key(&self, thread_id: &str) -> Result<Option<SequencerReceiptKey>> {
        self.inner.sequencer_receipt_key(thread_id).await
    }
}

#[test]
fn parallel_resolution_preserves_error_precedence() {
    let net = MemoryBackend::new();
    let clock = ManualClock::new(1_791_000_000_000);

    // 1. CompositeDirectory::latest_strict: pds.latest error precedes ds.epoch_chain and ds.latest,
    //    even when ds finishes faster (0 yields vs 3 yields).
    let pds = ErrorPrecedenceDir::new(net.directory());
    pds.latest_err.lock().unwrap().insert(
        BOB.to_owned(),
        (3, Error::Backend("pds-latest-failed".into())),
    );
    let ds = ErrorPrecedenceDir::new(net.directory());
    ds.chain_err.lock().unwrap().insert(
        BOB.to_owned(),
        (1, Error::Backend("ds-chain-failed".into())),
    );
    ds.latest_err.lock().unwrap().insert(
        BOB.to_owned(),
        (0, Error::Backend("ds-latest-failed".into())),
    );
    let composite = CompositeDirectory::new(Box::new(pds), Box::new(ds));
    assert_eq!(
        block_on(composite.latest(BOB)).unwrap_err(),
        Error::Backend("pds-latest-failed".into())
    );

    // ds.epoch_chain error precedes ds.latest error when pds succeeds.
    let pds2 = ErrorPrecedenceDir::new(net.directory());
    let ds2 = ErrorPrecedenceDir::new(net.directory());
    ds2.chain_err.lock().unwrap().insert(
        BOB.to_owned(),
        (3, Error::Backend("ds-chain-failed".into())),
    );
    ds2.latest_err.lock().unwrap().insert(
        BOB.to_owned(),
        (0, Error::Backend("ds-latest-failed".into())),
    );
    let composite2 = CompositeDirectory::new(Box::new(pds2), Box::new(ds2));
    assert_eq!(
        block_on(composite2.latest(BOB)).unwrap_err(),
        Error::Backend("ds-chain-failed".into())
    );

    // 2. Peer resolution: input order error precedence (earlier peer wins over faster later peer),
    //    and epoch.verify (BadSignature) precedes device_transport_keys transport error.
    let _bob = init_member(&net, &clock, BOB, 2);
    let _carol = init_member(&net, &clock, CAROL, 3);
    let mut bad_bob_epoch = block_on(net.directory().latest(BOB)).unwrap().unwrap();
    bad_bob_epoch.attestation.sig = [0xEE; 64];

    let peer_dir = ErrorPrecedenceDir::new(net.directory());
    peer_dir
        .latest_override
        .lock()
        .unwrap()
        .insert(BOB.to_owned(), (3, bad_bob_epoch));
    peer_dir
        .keys_err
        .lock()
        .unwrap()
        .insert(BOB.to_owned(), (0, Error::Backend("keys-failed".into())));
    peer_dir.latest_err.lock().unwrap().insert(
        CAROL.to_owned(),
        (0, Error::Backend("carol-failed-first".into())),
    );

    let mut alice = init_member_with_dir(&net, &clock, ALICE, 1, Box::new(peer_dir), vec![]);
    assert_eq!(
        block_on(alice.resolve_roster(&[ALICE, BOB, CAROL])).unwrap_err(),
        Error::BadSignature,
        "earlier peer's epoch signature error must precede both its own keys error and later peer's faster error"
    );
}

// ---------------------------------------------------------------------------
// 4. Pin-advance with 10-epoch gap: parallel fetch + rejection of bad chain
// ---------------------------------------------------------------------------

#[test]
fn pin_advance_10_epoch_gap_fetches_in_parallel_and_rejects_tampered_intermediate() {
    let net = MemoryBackend::new();
    let clock = ManualClock::new(1_791_000_000_000);
    let tracker = ConcurrencyTracker::default();

    let pds_dir = InstrumentedDir::new(net.directory(), tracker.clone(), true);
    let ds_dir = InstrumentedDir::new(net.directory(), tracker.clone(), false);
    let pds_overrides = pds_dir.epoch_overrides.clone();
    let ds_overrides = ds_dir.epoch_overrides.clone();
    let composite = CompositeDirectory::new(Box::new(pds_dir), Box::new(ds_dir));

    let mut alice = init_member_with_dir(&net, &clock, ALICE, 1, Box::new(composite), vec![]);
    let mut bob = init_member(&net, &clock, BOB, 2);

    // Pin Bob at epoch 0.
    block_on(alice.resolve_roster(&[ALICE, BOB])).unwrap();
    assert_eq!(alice.peer_pin(BOB).unwrap().seq, 0);

    // Bob rotates 10 times (epochs 1..=10, 9 intermediate epochs).
    for _ in 0..10 {
        block_on(bob.rotate_epoch()).unwrap();
    }
    assert_eq!(bob.latest_epoch(), 10);

    // First: inject a wrong sequence number at slot 5 (serve epoch 4 under seq 5).
    let epoch4 = block_on(net.directory().epoch(BOB, 4)).unwrap().unwrap();
    pds_overrides
        .lock()
        .unwrap()
        .insert((BOB.to_owned(), 5), epoch4.clone());
    ds_overrides
        .lock()
        .unwrap()
        .insert((BOB.to_owned(), 5), epoch4);
    assert_eq!(
        block_on(alice.resolve_roster(&[ALICE, BOB])).unwrap_err(),
        Error::Malformed("directory epoch under the wrong number")
    );
    assert_eq!(alice.peer_pin(BOB).unwrap().seq, 0);

    // Next: inject a broken `prev_sig` at slot 5.
    let mut bad_link = block_on(net.directory().epoch(BOB, 5)).unwrap().unwrap();
    bad_link.prev_sig = Some([0xFF; 64]);
    pds_overrides
        .lock()
        .unwrap()
        .insert((BOB.to_owned(), 5), bad_link.clone());
    ds_overrides
        .lock()
        .unwrap()
        .insert((BOB.to_owned(), 5), bad_link);
    assert_eq!(
        block_on(alice.resolve_roster(&[ALICE, BOB])).unwrap_err(),
        Error::BadSignature
    );
    assert_eq!(alice.peer_pin(BOB).unwrap().seq, 0);

    // Remove overrides: valid 10-epoch gap advances pin using parallel intermediate fetches.
    pds_overrides.lock().unwrap().clear();
    ds_overrides.lock().unwrap().clear();
    tracker.reset();
    let roster = block_on(alice.resolve_roster(&[ALICE, BOB])).unwrap();
    assert_eq!(roster.len(), 2);
    assert_eq!(alice.peer_pin(BOB).unwrap().seq, 10);
    {
        let g = tracker.0.lock().unwrap();
        assert_eq!(
            g.peak_in_flight_epochs, 8,
            "9 intermediate epochs should fan out with concurrency cap 8"
        );
        assert!(
            g.saw_epoch_pair_overlap,
            "CompositeDirectory::epoch must fetch pds.epoch and ds.epoch concurrently"
        );
    }
}

#[test]
fn pin_advance_preserves_earlier_sequence_error_when_later_lookup_completes_first() {
    let net = MemoryBackend::new();
    let clock = ManualClock::new(1_791_000_000_000);

    let dir = ErrorPrecedenceDir::new(net.directory());
    let epoch_err = dir.epoch_err.clone();
    let epoch_override = dir.epoch_override.clone();
    let completed_order = dir.epoch_completed_order.clone();

    let mut alice = init_member_with_dir(&net, &clock, ALICE, 1, Box::new(dir), vec![]);
    let mut bob = init_member(&net, &clock, BOB, 2);

    // Pin Bob at epoch 0.
    block_on(alice.resolve_roster(&[ALICE, BOB])).unwrap();
    assert_eq!(alice.peer_pin(BOB).unwrap().seq, 0);

    // Bob rotates 4 times (epochs 1..=4; intermediate epochs are 1, 2, 3).
    for _ in 0..4 {
        block_on(bob.rotate_epoch()).unwrap();
    }
    assert_eq!(bob.latest_epoch(), 4);

    // Case 1: Two lookup errors where seq 3 fails immediately (0 yields) while
    // seq 1 fails later (3 yields). Seq 1's error must still be reported.
    completed_order.lock().unwrap().clear();
    epoch_err.lock().unwrap().insert(
        (BOB.to_owned(), 1),
        (3, Error::Backend("seq-1-lookup-failed".into())),
    );
    epoch_err.lock().unwrap().insert(
        (BOB.to_owned(), 3),
        (0, Error::Backend("seq-3-lookup-failed-first".into())),
    );
    assert_eq!(
        block_on(alice.resolve_roster(&[ALICE, BOB])).unwrap_err(),
        Error::Backend("seq-1-lookup-failed".into()),
        "earlier sequence lookup error must precede faster later sequence lookup error"
    );
    assert_eq!(alice.peer_pin(BOB).unwrap().seq, 0);
    {
        let order = completed_order.lock().unwrap();
        let pos3 = order.iter().position(|&s| s == 3).expect("seq 3 completed");
        let pos1 = order.iter().position(|&s| s == 1).expect("seq 1 completed");
        assert!(
            pos3 < pos1,
            "seq 3 lookup must deterministically complete before seq 1 (order={order:?})"
        );
    }

    // Case 2: Earlier sequence check error (wrong seq at slot 1, 3 yields) vs
    // faster later lookup error (seq 3 fails immediately, 0 yields).
    // The sequence-ordered loop must observe slot 1's sequence error instead of
    // short-circuiting on slot 3's lookup error.
    epoch_err.lock().unwrap().clear();
    completed_order.lock().unwrap().clear();
    let epoch0 = block_on(net.directory().epoch(BOB, 0)).unwrap().unwrap();
    epoch_override
        .lock()
        .unwrap()
        .insert((BOB.to_owned(), 1), (3, epoch0));
    epoch_err.lock().unwrap().insert(
        (BOB.to_owned(), 3),
        (0, Error::Backend("seq-3-lookup-failed-first".into())),
    );
    assert_eq!(
        block_on(alice.resolve_roster(&[ALICE, BOB])).unwrap_err(),
        Error::Malformed("directory epoch under the wrong number"),
        "earlier sequence check error must remain observable when later lookup fails first"
    );
    assert_eq!(alice.peer_pin(BOB).unwrap().seq, 0);
    {
        let order = completed_order.lock().unwrap();
        let pos3 = order.iter().position(|&s| s == 3).expect("seq 3 completed");
        let pos1 = order.iter().position(|&s| s == 1).expect("seq 1 completed");
        assert!(
            pos3 < pos1,
            "seq 3 lookup must deterministically complete before seq 1 (order={order:?})"
        );
    }
}

#[test]
fn composite_reconcile_preserves_earlier_sequence_error_when_later_lookup_completes_first() {
    let net = MemoryBackend::new();
    let clock = ManualClock::new(1_791_000_000_000);
    let mut bob = init_member(&net, &clock, BOB, 2);

    // Bob rotates 4 times (epochs 1..=4; intermediate epochs between 0 and 4 are 1, 2, 3).
    for _ in 0..4 {
        block_on(bob.rotate_epoch()).unwrap();
    }
    assert_eq!(bob.latest_epoch(), 4);

    let epoch0 = block_on(net.directory().epoch(BOB, 0)).unwrap().unwrap();

    // PDS lags at epoch 0 while DS is at epoch 4, triggering CompositeDirectory::reconcile
    // over intermediate epochs 1, 2, 3 (after verifying endpoint seq 4).
    let pds = ErrorPrecedenceDir::new(net.directory());
    pds.latest_override
        .lock()
        .unwrap()
        .insert(BOB.to_owned(), (0, epoch0));
    let pds_epoch_err = pds.epoch_err.clone();
    let pds_epoch_override = pds.epoch_override.clone();
    let pds_completed_order = pds.epoch_completed_order.clone();

    let ds = ErrorPrecedenceDir::new(net.directory());
    let ds_epoch_override = ds.epoch_override.clone();

    let composite = CompositeDirectory::new(Box::new(pds), Box::new(ds));

    // Case 1: Two lookup errors where seq 3 fails immediately (0 yields) while
    // seq 1 fails later (3 yields). Seq 1's error must still be reported.
    pds_completed_order.lock().unwrap().clear();
    pds_epoch_err.lock().unwrap().insert(
        (BOB.to_owned(), 1),
        (3, Error::Backend("seq-1-reconcile-lookup-failed".into())),
    );
    pds_epoch_err.lock().unwrap().insert(
        (BOB.to_owned(), 3),
        (
            0,
            Error::Backend("seq-3-reconcile-lookup-failed-first".into()),
        ),
    );
    assert_eq!(
        block_on(composite.latest(BOB)).unwrap_err(),
        Error::Backend("seq-1-reconcile-lookup-failed".into()),
        "earlier sequence lookup error in reconcile must precede faster later lookup error"
    );
    {
        let order = pds_completed_order.lock().unwrap();
        let pos3 = order.iter().position(|&s| s == 3).expect("seq 3 completed");
        let pos1 = order.iter().position(|&s| s == 1).expect("seq 1 completed");
        assert!(
            pos3 < pos1,
            "seq 3 lookup must deterministically complete before seq 1 (order={order:?})"
        );
    }

    // Case 2: Earlier fork error (tampered prev_sig at slot 1, 3 yields) vs
    // faster later lookup error (seq 3 fails immediately, 0 yields).
    // Both PDS and DS agree on the tampered slot 1 so `self.epoch(BOB, 1)` succeeds,
    // and `reconcile`'s sequence-ordered `verify_link` loop must report `DirectoryFork`
    // instead of short-circuiting on slot 3's lookup error.
    pds_epoch_err.lock().unwrap().clear();
    pds_completed_order.lock().unwrap().clear();
    let mut bad_link_epoch1 = block_on(net.directory().epoch(BOB, 1)).unwrap().unwrap();
    bad_link_epoch1.prev_sig = Some([0xFF; 64]);
    pds_epoch_override
        .lock()
        .unwrap()
        .insert((BOB.to_owned(), 1), (3, bad_link_epoch1.clone()));
    ds_epoch_override
        .lock()
        .unwrap()
        .insert((BOB.to_owned(), 1), (3, bad_link_epoch1));
    pds_epoch_err.lock().unwrap().insert(
        (BOB.to_owned(), 3),
        (
            0,
            Error::Backend("seq-3-reconcile-lookup-failed-first".into()),
        ),
    );
    assert_eq!(
        block_on(composite.latest(BOB)).unwrap_err(),
        Error::DirectoryFork { pds: 0, ds: 4 },
        "earlier reconcile fork error must remain observable when later lookup fails first"
    );
    {
        let order = pds_completed_order.lock().unwrap();
        let pos3 = order.iter().position(|&s| s == 3).expect("seq 3 completed");
        let pos1 = order.iter().position(|&s| s == 1).expect("seq 1 completed");
        assert!(
            pos3 < pos1,
            "seq 3 lookup must deterministically complete before seq 1 (order={order:?})"
        );
    }
}
