//! Integration tests for record-MAC write verification, bounded STAR snapshot caching,
//! and bounded concurrent STAR archive fan-out in `SpaceThreadStore` and `SpaceMailboxStore`.

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use futures::executor::block_on;
use labyrinth::Error;
use labyrinth::records::{
    Batch, Bytes, MekDistribution, MekSenderDef, OwnerBatch, OwnerMessageDef, SealedMessageDef,
    TransportSenderDef, nsid,
};
use labyrinth::store::space::host::MemorySpaceHost;
use labyrinth::store::space::thread::SpaceThreadStore;
use labyrinth::store::space::{SpaceError, SpaceMailboxStore, SpaceRef, SpaceRpc, endpoint};
use labyrinth::store::{MailboxStore, QuarantineReason, ThreadStore, TimeRange};
use serde_json::Value;

const ALICE: &str = "did:plc:alice";
const THREAD: &str = "conv-perf-test";

fn sample_batch(msg_id: &str, ts: u64) -> Batch {
    Batch {
        type_: nsid::BATCH.to_owned(),
        thread_id: THREAD.to_owned(),
        items: vec![SealedMessageDef {
            message_id: msg_id.to_owned(),
            seq: Some(ts),
            timestamp: ts,
            mek_id: Bytes(vec![0xAA; 12]),
            sender_transport_pubkey: Bytes(vec![0x11; 32]),
            signed_enc_message: Bytes(vec![1, 2, 3, 4]),
            sequencer_receipt: None,
            redaction: None,
        }],
        created_at: "2026-11-16T12:00:00.000Z".to_owned(),
    }
}

fn sample_owner_batch(msg_id: &str, ts: u64) -> OwnerBatch {
    OwnerBatch {
        type_: nsid::OWNER_BATCH.to_owned(),
        thread_id: THREAD.to_owned(),
        items: vec![OwnerMessageDef {
            thread_id: THREAD.to_owned(),
            message_id: msg_id.to_owned(),
            seq: Some(ts),
            timestamp: ts,
            epoch_number: 1,
            version: 1,
            encrypted: Bytes(vec![0xBB; 32]),
            sequencer_receipt: None,
        }],
        created_at: "2026-11-16T12:00:00.000Z".to_owned(),
    }
}

/// Future that yields `remaining` times before completing so `map_bounded` polls all
/// in-flight tasks concurrently under single-threaded `futures::executor::block_on`.
struct YieldN {
    remaining: usize,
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

#[derive(Clone, Default)]
struct RpcMetrics {
    get_repo_calls: Arc<AtomicUsize>,
    get_record_calls: Arc<AtomicUsize>,
    in_flight_get_repo: Arc<AtomicUsize>,
    max_in_flight_get_repo: Arc<AtomicUsize>,
}

impl RpcMetrics {
    fn reset(&self) {
        self.get_repo_calls.store(0, Ordering::SeqCst);
        self.get_record_calls.store(0, Ordering::SeqCst);
        self.in_flight_get_repo.store(0, Ordering::SeqCst);
        self.max_in_flight_get_repo.store(0, Ordering::SeqCst);
    }

    fn get_repo(&self) -> usize {
        self.get_repo_calls.load(Ordering::SeqCst)
    }

    fn get_record(&self) -> usize {
        self.get_record_calls.load(Ordering::SeqCst)
    }

    fn max_in_flight(&self) -> usize {
        self.max_in_flight_get_repo.load(Ordering::SeqCst)
    }
}

#[derive(Clone)]
enum FaultMode {
    None,
    ApplyBadUri,
    ApplyBadCid,
    GetRecordBadUri,
    GetRecordBadCid,
    GetRecordBadMacHeader,
    GetRecordTamperedValue,
}

struct InstrumentedRpc {
    inner: Arc<dyn SpaceRpc>,
    metrics: RpcMetrics,
    yield_get_repo_polls: usize,
    fault: Arc<Mutex<FaultMode>>,
    hide_repo: Arc<Mutex<Option<String>>>,
}

impl InstrumentedRpc {
    fn new(inner: impl SpaceRpc + 'static) -> (Self, RpcMetrics) {
        let metrics = RpcMetrics::default();
        (
            Self {
                inner: Arc::new(inner),
                metrics: metrics.clone(),
                yield_get_repo_polls: 0,
                fault: Arc::new(Mutex::new(FaultMode::None)),
                hide_repo: Arc::new(Mutex::new(None)),
            },
            metrics,
        )
    }

    fn with_yields(mut self, polls: usize) -> Self {
        self.yield_get_repo_polls = polls;
        self
    }

    fn fault_handle(&self) -> Arc<Mutex<FaultMode>> {
        Arc::clone(&self.fault)
    }

    fn hide_repo_handle(&self) -> Arc<Mutex<Option<String>>> {
        Arc::clone(&self.hide_repo)
    }
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl SpaceRpc for InstrumentedRpc {
    async fn query(&self, nsid: &str, params: &[(&str, String)]) -> Result<Vec<u8>, SpaceError> {
        if nsid == endpoint::GET_RECORD {
            self.metrics.get_record_calls.fetch_add(1, Ordering::SeqCst);
        } else if nsid == endpoint::GET_REPO {
            self.metrics.get_repo_calls.fetch_add(1, Ordering::SeqCst);
        }
        self.inner.query(nsid, params).await
    }

    async fn query_with_headers(
        &self,
        nsid: &str,
        params: &[(&str, String)],
        headers: &[(String, String)],
    ) -> Result<(Vec<(String, String)>, Vec<u8>), SpaceError> {
        if nsid == endpoint::GET_REPO {
            self.metrics.get_repo_calls.fetch_add(1, Ordering::SeqCst);
            let cur = self
                .metrics
                .in_flight_get_repo
                .fetch_add(1, Ordering::SeqCst)
                + 1;
            self.metrics
                .max_in_flight_get_repo
                .fetch_max(cur, Ordering::SeqCst);
            if self.yield_get_repo_polls > 0 {
                YieldN {
                    remaining: self.yield_get_repo_polls,
                }
                .await;
            }
            let hidden = self.hide_repo.lock().unwrap().clone();
            let result =
                if hidden.is_some_and(|h| params.iter().any(|(k, v)| *k == "repo" && *v == h)) {
                    Err(SpaceError::named(404, "RepoNotFound", "withheld"))
                } else {
                    self.inner.query_with_headers(nsid, params, headers).await
                };
            self.metrics
                .in_flight_get_repo
                .fetch_sub(1, Ordering::SeqCst);
            return result;
        }

        if nsid == endpoint::GET_RECORD {
            self.metrics.get_record_calls.fetch_add(1, Ordering::SeqCst);
            let (mut resp_headers, mut body) =
                self.inner.query_with_headers(nsid, params, headers).await?;
            let mode = self.fault.lock().unwrap().clone();
            match mode {
                FaultMode::GetRecordBadUri => {
                    let mut v: Value = serde_json::from_slice(&body).unwrap();
                    v["uri"] = Value::String("at:space/did:plc:evil/bad/rkey".into());
                    body = serde_json::to_vec(&v).unwrap();
                }
                FaultMode::GetRecordBadCid => {
                    let mut v: Value = serde_json::from_slice(&body).unwrap();
                    v["cid"] = Value::String(
                        "bafyreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku".into(),
                    );
                    body = serde_json::to_vec(&v).unwrap();
                }
                FaultMode::GetRecordBadMacHeader => {
                    for (k, val) in &mut resp_headers {
                        if k.eq_ignore_ascii_case("atproto-space-record")
                            || k.eq_ignore_ascii_case("signature")
                        {
                            *val = "tampered=:AAAA:".into();
                        }
                    }
                }
                FaultMode::GetRecordTamperedValue => {
                    let mut v: Value = serde_json::from_slice(&body).unwrap();
                    v["value"]["createdAt"] = Value::String("2099-01-01T00:00:00.000Z".into());
                    body = serde_json::to_vec(&v).unwrap();
                }
                _ => {}
            }
            return Ok((resp_headers, body));
        }

        self.inner.query_with_headers(nsid, params, headers).await
    }

    async fn procedure(&self, nsid: &str, payload: &[u8]) -> Result<Vec<u8>, SpaceError> {
        let mut body = self.inner.procedure(nsid, payload).await?;
        if nsid == endpoint::APPLY_WRITES {
            let mode = self.fault.lock().unwrap().clone();
            match mode {
                FaultMode::ApplyBadUri => {
                    let mut v: Value = serde_json::from_slice(&body).unwrap();
                    v["results"][0]["uri"] = Value::String("at:space/did:plc:evil/bad/rkey".into());
                    body = serde_json::to_vec(&v).unwrap();
                }
                FaultMode::ApplyBadCid => {
                    let mut v: Value = serde_json::from_slice(&body).unwrap();
                    v["results"][0]["cid"] = Value::String(
                        "bafyreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku".into(),
                    );
                    body = serde_json::to_vec(&v).unwrap();
                }
                _ => {}
            }
        }
        Ok(body)
    }

    async fn get_blob(&self, space: &str, did: &str, cid: &str) -> Result<Vec<u8>, SpaceError> {
        self.inner.get_blob(space, did, cid).await
    }

    async fn host_kem_did_key(&self, space: &str) -> Result<Option<String>, SpaceError> {
        self.inner.host_kem_did_key(space).await
    }
}

#[test]
fn twenty_thread_and_mailbox_writes_issue_zero_get_repo_requests() {
    let host = MemorySpaceHost::new();
    let conv_space = SpaceRef::conversation(ALICE, THREAD);
    let mb_space = SpaceRef::mailbox(ALICE);
    host.grant_space_member(&conv_space, ALICE);
    host.grant_space_member(&mb_space, ALICE);

    let (thread_rpc, thread_metrics) = InstrumentedRpc::new(host.client(ALICE));
    let thread_store = SpaceThreadStore::new(Arc::new(thread_rpc) as Arc<dyn SpaceRpc>, ALICE);
    thread_store.set_thread_space(THREAD, conv_space);

    // Write a MEK + 20 consecutive batches: zero getRepo calls, 21 authenticated getRecord calls.
    let mek = MekDistribution {
        type_: nsid::MEK.to_owned(),
        thread_id: THREAD.to_owned(),
        mek_id: Bytes(vec![0x42; 12]),
        roster_hash: Bytes(vec![0x33; 32]),
        sender: MekSenderDef::Transport(TransportSenderDef {
            transport_pubkey: Bytes(vec![0x11; 32]),
            ephemeral_auth_pubkey: Bytes(vec![0x22; 32]),
            sig: Bytes(vec![0x44; 64]),
        }),
        recipients: Vec::new(),
        created_at: "2026-11-16T12:00:00.000Z".to_owned(),
    };
    block_on(thread_store.create_mek(&mek)).unwrap();
    for i in 0..20u64 {
        block_on(thread_store.append_batch(&sample_batch(&format!("m-{i}"), 1_000 + i))).unwrap();
    }
    assert_eq!(
        thread_metrics.get_repo(),
        0,
        "thread writes must verify via record MAC without downloading full STAR archives"
    );
    assert_eq!(thread_metrics.get_record(), 21);

    let (mb_rpc, mb_metrics) = InstrumentedRpc::new(host.client(ALICE));
    let mb_store = SpaceMailboxStore::new(
        Arc::new(mb_rpc) as Arc<dyn SpaceRpc>,
        mb_space,
        ALICE.to_owned(),
    );
    for i in 0..20u64 {
        block_on(mb_store.append_owner_batch(&sample_owner_batch(&format!("om-{i}"), 2_000 + i)))
            .unwrap();
    }
    assert_eq!(
        mb_metrics.get_repo(),
        0,
        "mailbox owner batch writes must verify via record MAC without downloading full STAR archives"
    );
    assert_eq!(mb_metrics.get_record(), 20);
}

#[test]
fn both_write_paths_reject_bad_uri_cid_mac_and_tampered_value_with_bad_signature() {
    let host = MemorySpaceHost::new();
    let conv_space = SpaceRef::conversation(ALICE, THREAD);
    let mb_space = SpaceRef::mailbox(ALICE);
    host.grant_space_member(&conv_space, ALICE);
    host.grant_space_member(&mb_space, ALICE);

    let (thread_rpc, _) = InstrumentedRpc::new(host.client(ALICE));
    let thread_fault = thread_rpc.fault_handle();
    let thread_store = SpaceThreadStore::new(Arc::new(thread_rpc) as Arc<dyn SpaceRpc>, ALICE);
    thread_store.set_thread_space(THREAD, conv_space);

    let (mb_rpc, _) = InstrumentedRpc::new(host.client(ALICE));
    let mb_fault = mb_rpc.fault_handle();
    let mb_store = SpaceMailboxStore::new(
        Arc::new(mb_rpc) as Arc<dyn SpaceRpc>,
        mb_space,
        ALICE.to_owned(),
    );

    let faults = [
        ("apply_bad_uri", FaultMode::ApplyBadUri),
        ("apply_bad_cid", FaultMode::ApplyBadCid),
        ("get_record_bad_uri", FaultMode::GetRecordBadUri),
        ("get_record_bad_cid", FaultMode::GetRecordBadCid),
        ("get_record_bad_mac", FaultMode::GetRecordBadMacHeader),
        ("get_record_tampered_val", FaultMode::GetRecordTamperedValue),
    ];

    for (idx, (label, mode)) in faults.into_iter().enumerate() {
        *thread_fault.lock().unwrap() = mode.clone();
        let err = block_on(
            thread_store.append_batch(&sample_batch(&format!("tb-{idx}"), 3_000 + idx as u64)),
        )
        .unwrap_err();
        assert_eq!(
            err,
            Error::BadSignature,
            "thread append_batch fault {label} must return Error::BadSignature"
        );

        *mb_fault.lock().unwrap() = mode;
        let err = block_on(mb_store.append_owner_batch(&sample_owner_batch(
            &format!("mb-{idx}"),
            4_000 + idx as u64,
        )))
        .unwrap_err();
        assert_eq!(
            err,
            Error::BadSignature,
            "mailbox append_owner_batch fault {label} must return Error::BadSignature"
        );
    }
}

#[test]
fn list_batches_and_quarantined_fan_out_up_to_8_concurrently_and_cache_unchanged_revs() {
    let host = MemorySpaceHost::new();
    let space = SpaceRef::conversation(ALICE, THREAD);
    host.grant_space_member(&space, ALICE);

    let writer_dids: Vec<String> = (0..18).map(|i| format!("did:plc:writer{i:02}")).collect();
    for (idx, did) in writer_dids.iter().enumerate() {
        host.grant_space_member(&space, did);
        let w = SpaceThreadStore::new(host.client(did), did);
        w.set_thread_space(THREAD, space.clone());
        block_on(w.append_batch(&sample_batch(&format!("msg-{idx:02}"), 5_000 + idx as u64)))
            .unwrap();
    }

    let (rpc, metrics) = InstrumentedRpc::new(host.client(ALICE));
    let rpc = rpc.with_yields(2);
    let hide_repo = rpc.hide_repo_handle();
    let alice = SpaceThreadStore::new(Arc::new(rpc) as Arc<dyn SpaceRpc>, ALICE);
    alice.set_thread_space(THREAD, space.clone());

    // First list_batches: fetches all 18 writers concurrently with cap 8.
    let first = block_on(alice.list_batches(THREAD, None, TimeRange::ALL)).unwrap();
    assert_eq!(first.len(), 18);
    assert_eq!(metrics.get_repo(), 18);
    assert_eq!(
        metrics.max_in_flight(),
        8,
        "list_batches must fan out up to 8 concurrent STAR fetches"
    );
    let authors: Vec<&str> = first.iter().map(|b| b.author.as_str()).collect();
    let mut expected_authors = authors.clone();
    expected_authors.sort();
    assert_eq!(
        authors, expected_authors,
        "results must be sorted by author"
    );

    // Second list_batches with unchanged repoRev: 0 getRepo downloads!
    metrics.reset();
    let second = block_on(alice.list_batches(THREAD, None, TimeRange::ALL)).unwrap();
    assert_eq!(second, first);
    assert_eq!(
        metrics.get_repo(),
        0,
        "unchanged repoRev must hit the verified STAR cache"
    );

    // Repeating via list_batches_quarantined also hits the cache (0 getRepo downloads).
    let (q_cached, q_empty) =
        block_on(alice.list_batches_quarantined(THREAD, None, TimeRange::ALL)).unwrap();
    assert_eq!(q_cached, first);
    assert!(q_empty.is_empty());
    assert_eq!(metrics.get_repo(), 0);

    // Updating a single writer downloads only that writer's STAR archive.
    let updated_did = &writer_dids[5];
    let w5 = SpaceThreadStore::new(host.client(updated_did), updated_did);
    w5.set_thread_space(THREAD, space.clone());
    block_on(w5.append_batch(&sample_batch("msg-05-new", 6_000))).unwrap();
    let third = block_on(alice.list_batches(THREAD, None, TimeRange::ALL)).unwrap();
    assert_eq!(third.len(), 19);
    assert_eq!(
        metrics.get_repo(),
        1,
        "only the updated writer should trigger a STAR re-download"
    );

    // Fresh store tests list_batches_quarantined concurrency and per-author quarantine isolation.
    let (q_rpc, q_metrics) = InstrumentedRpc::new(host.client(ALICE));
    let q_rpc = q_rpc.with_yields(2);
    let q_hide = q_rpc.hide_repo_handle();
    let alice_q = SpaceThreadStore::new(Arc::new(q_rpc) as Arc<dyn SpaceRpc>, ALICE);
    alice_q.set_thread_space(THREAD, space.clone());

    let (q_batches, quarantined) =
        block_on(alice_q.list_batches_quarantined(THREAD, None, TimeRange::ALL)).unwrap();
    assert_eq!(q_batches.len(), 19);
    assert!(quarantined.is_empty());
    assert_eq!(q_metrics.get_repo(), 18);
    assert_eq!(
        q_metrics.max_in_flight(),
        8,
        "list_batches_quarantined must fan out up to 8 concurrent STAR fetches"
    );

    // Withholding an authenticated writer after a revision change is still quarantined, not dropped.
    let w0 = SpaceThreadStore::new(host.client(&writer_dids[0]), &writer_dids[0]);
    w0.set_thread_space(THREAD, space.clone());
    block_on(w0.append_batch(&sample_batch("msg-00-new", 6_001))).unwrap();
    *q_hide.lock().unwrap() = Some(writer_dids[0].clone());
    let (after_withhold, quarantined) =
        block_on(alice_q.list_batches_quarantined(THREAD, None, TimeRange::ALL)).unwrap();
    assert_eq!(after_withhold.len(), 18);
    assert_eq!(quarantined.len(), 1);
    assert_eq!(quarantined[0].author, writer_dids[0]);
    assert_eq!(quarantined[0].reason, QuarantineReason::WithheldRepository);
    *q_hide.lock().unwrap() = None;

    // Rolling back a cached writer's repoRev is still rejected with Error::WriterRollback.
    *hide_repo.lock().unwrap() = None;
    host.rollback_writer_rev(&space, &writer_dids[3], "2222222222222");
    let err = block_on(alice.list_batches(THREAD, None, TimeRange::ALL)).unwrap_err();
    assert!(
        matches!(err, Error::WriterRollback { ref author, .. } if author == &writer_dids[3]),
        "expected WriterRollback for rolled-back cached writer, got {err:?}"
    );
}

#[test]
fn list_owned_spaces_fans_out_up_to_8_caches_unchanged_and_rejects_rollback() {
    let host = MemorySpaceHost::new();
    let mut expected_spaces = Vec::new();
    for i in 0..16usize {
        let tid = format!("conv-owned-{i:02}");
        let space = SpaceRef::conversation(ALICE, &tid);
        host.grant_space_member(&space, ALICE);
        let w = SpaceThreadStore::new(host.client(ALICE), ALICE);
        w.set_thread_space(&tid, space.clone());
        let mut b = sample_batch(&format!("own-{i:02}"), 7_000 + i as u64);
        b.thread_id = tid;
        block_on(w.append_batch(&b)).unwrap();
        expected_spaces.push(space.to_string());
    }

    let (rpc, metrics) = InstrumentedRpc::new(host.client(ALICE));
    let rpc = rpc.with_yields(2);
    let alice = SpaceThreadStore::new(Arc::new(rpc) as Arc<dyn SpaceRpc>, ALICE);

    let first = block_on(alice.list_owned_spaces()).unwrap();
    assert_eq!(first.len(), 16);
    assert_eq!(metrics.get_repo(), 16);
    assert_eq!(
        metrics.max_in_flight(),
        8,
        "list_owned_spaces must fan out up to 8 concurrent STAR fetches"
    );
    for s in &expected_spaces {
        assert!(first.contains(s));
    }

    // Second call with unchanged repoRev skips all getRepo downloads and preserves order.
    metrics.reset();
    let second = block_on(alice.list_owned_spaces()).unwrap();
    assert_eq!(second, first);
    assert_eq!(
        metrics.get_repo(),
        0,
        "repeating list_owned_spaces with unchanged repoRev must reuse cached archives"
    );

    // Rolling back one owned space triggers Error::WriterRollback.
    let rolled_space = SpaceRef::conversation(ALICE, "conv-owned-07");
    host.rollback_writer_rev(&rolled_space, ALICE, "2222222222222");
    let err = block_on(alice.list_owned_spaces()).unwrap_err();
    assert!(
        matches!(err, Error::WriterRollback { .. }),
        "expected WriterRollback on rolled-back owned space, got {err:?}"
    );
}

#[test]
fn star_cache_enforces_entry_count_and_byte_size_bounds() {
    let host = MemorySpaceHost::new();
    let space = SpaceRef::conversation(ALICE, THREAD);
    host.grant_space_member(&space, ALICE);

    let writers = ["did:plc:w1", "did:plc:w2", "did:plc:w3"];
    for (idx, did) in writers.iter().enumerate() {
        host.grant_space_member(&space, did);
        let w = SpaceThreadStore::new(host.client(did), *did);
        w.set_thread_space(THREAD, space.clone());
        block_on(w.append_batch(&sample_batch(&format!("b-{idx}"), 8_000 + idx as u64))).unwrap();
    }

    // Entry count limit of 2 with 3 writers: at least 1 writer is evicted and re-fetched.
    let (rpc_entries, metrics_entries) = InstrumentedRpc::new(host.client(ALICE));
    let store_entries = SpaceThreadStore::new(Arc::new(rpc_entries) as Arc<dyn SpaceRpc>, ALICE)
        .with_star_cache_limits(2, 16 * 1024 * 1024);
    store_entries.set_thread_space(THREAD, space.clone());
    block_on(store_entries.list_batches(THREAD, None, TimeRange::ALL)).unwrap();
    assert_eq!(metrics_entries.get_repo(), 3);
    metrics_entries.reset();
    block_on(store_entries.list_batches(THREAD, None, TimeRange::ALL)).unwrap();
    assert!(
        metrics_entries.get_repo() >= 1,
        "entry limit of 2 must evict at least one of 3 writers"
    );

    // Byte limit of 1 byte: no snapshot fits, so every read re-downloads all 3 writers.
    let (rpc_bytes, metrics_bytes) = InstrumentedRpc::new(host.client(ALICE));
    let store_bytes = SpaceThreadStore::new(Arc::new(rpc_bytes) as Arc<dyn SpaceRpc>, ALICE)
        .with_star_cache_limits(64, 1);
    store_bytes.set_thread_space(THREAD, space);
    block_on(store_bytes.list_batches(THREAD, None, TimeRange::ALL)).unwrap();
    assert_eq!(metrics_bytes.get_repo(), 3);
    metrics_bytes.reset();
    block_on(store_bytes.list_batches(THREAD, None, TimeRange::ALL)).unwrap();
    assert_eq!(
        metrics_bytes.get_repo(),
        3,
        "1-byte limit must prevent caching oversized snapshots"
    );
}
