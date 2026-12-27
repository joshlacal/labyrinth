//! Integration tests verifying shared directory caching, lazy owner reads,
//! O(R + M) redaction indexing, and session-scoped `SpaceMailboxStore`
//! `ownerBatch` caching.

#[path = "support/net.rs"]
mod net;

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use futures::executor::block_on;
use labyrinth::client::{Backends, Clock, Labyrinth, MessageSource};
use labyrinth::deletion::Redaction;
use labyrinth::mailbox::EpochPublic;
use labyrinth::message::{ArchivedReceipt, OriginalSenderArchiveAttestation, seal_owner_committed};
use labyrinth::protocol::receipt::{
    SequencerReceiptPayload, compute_archive_commitment, expected_receipt_key_id,
    sign_sequencer_receipt,
};
use labyrinth::records::{AuthorRedaction, Batch, Bytes, OwnerBatch, SealedMessageDef, nsid};
use labyrinth::store::memory::MemoryBackend;
use labyrinth::store::space::host::MemorySpaceHost;
use labyrinth::store::space::{
    SpaceError, SpaceMailboxStore, SpaceRef, SpaceRpc, SpaceThreadStore, endpoint,
};
use labyrinth::store::{
    ChatDeviceKey, KeyPublisher, MailboxDirectory, MailboxStore as _, MemberDeviceKey,
    QuarantineReason, SequencerReceiptKey, ThreadStore as _, TimeRange,
};
use net::{A, B, TestClock, init, signer, tpub};
use p256::ecdsa::SigningKey;

const SEQUENCER: &str = "did:web:ds.example";
const DEVICE: &str = "6f1d2c3b-4a59-4687-8796-a5b4c3d2e1f0";

type DirCounter = Arc<Mutex<HashMap<String, usize>>>;

/// Counting wrapper around any `MailboxDirectory` to assert directory lookup counts.
struct CountingDirectory {
    inner: Box<dyn MailboxDirectory>,
    member_leaf_calls: DirCounter,
    device_key_calls: DirCounter,
}

impl CountingDirectory {
    fn new(inner: Box<dyn MailboxDirectory>) -> (Self, DirCounter, DirCounter) {
        let member_leaf_calls = Arc::new(Mutex::new(HashMap::new()));
        let device_key_calls = Arc::new(Mutex::new(HashMap::new()));
        (
            Self {
                inner,
                member_leaf_calls: member_leaf_calls.clone(),
                device_key_calls: device_key_calls.clone(),
            },
            member_leaf_calls,
            device_key_calls,
        )
    }
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl MailboxDirectory for CountingDirectory {
    async fn latest(&self, did: &str) -> labyrinth::Result<Option<EpochPublic>> {
        self.inner.latest(did).await
    }

    async fn epoch(&self, did: &str, seq: u64) -> labyrinth::Result<Option<EpochPublic>> {
        self.inner.epoch(did, seq).await
    }

    async fn device_transport_keys(&self, did: &str) -> labyrinth::Result<Vec<ChatDeviceKey>> {
        *self
            .device_key_calls
            .lock()
            .unwrap()
            .entry(did.to_owned())
            .or_insert(0) += 1;
        self.inner.device_transport_keys(did).await
    }

    async fn member_device_keys(
        &self,
        thread_id: &str,
        did: &str,
    ) -> labyrinth::Result<Option<Vec<MemberDeviceKey>>> {
        *self
            .member_leaf_calls
            .lock()
            .unwrap()
            .entry(did.to_owned())
            .or_insert(0) += 1;
        self.inner.member_device_keys(thread_id, did).await
    }

    async fn sequencer_receipt_key(
        &self,
        thread_id: &str,
    ) -> labyrinth::Result<Option<SequencerReceiptKey>> {
        self.inner.sequencer_receipt_key(thread_id).await
    }

    async fn sequencer_receipt_key_by_id(
        &self,
        thread_id: &str,
        sequencer_did: &str,
        key_id: &str,
    ) -> labyrinth::Result<Option<SequencerReceiptKey>> {
        self.inner
            .sequencer_receipt_key_by_id(thread_id, sequencer_did, key_id)
            .await
    }
}

#[allow(clippy::too_many_arguments)]
fn make_receipt(
    seq_sk: &SigningKey,
    thread_id: &str,
    sender_did: &str,
    sender_seed: u8,
    message_id: &str,
    seq: u64,
    ts_ms: u64,
    nonce: &[u8; 32],
    frame: &[u8],
) -> ArchivedReceipt {
    let commitment = compute_archive_commitment(nonce, frame);
    let payload = SequencerReceiptPayload {
        sequencer_did: SEQUENCER.to_owned(),
        conversation_id: thread_id.to_owned(),
        group_id: vec![0x99; 32],
        epoch: 1,
        sender_device_did_url: format!("{sender_did}#{DEVICE}"),
        entry_id: format!("entry-{message_id}"),
        archive_commitment: commitment,
        seq,
        issued_at_ms: i64::try_from(ts_ms).unwrap(),
    };
    let signed = sign_sequencer_receipt(seq_sk, &expected_receipt_key_id(SEQUENCER), &payload)
        .expect("sign receipt");
    let att = OriginalSenderArchiveAttestation::sign(
        sender_did.to_owned(),
        DEVICE.to_owned(),
        thread_id,
        message_id,
        &commitment,
        &signer(sender_seed),
    );
    ArchivedReceipt::new(signed, att)
}

#[test]
fn healthy_load_thread_skips_committed_owner_decryption_and_applies_tombstones() {
    let net = MemoryBackend::new();
    net.enable_server_order();
    let clock = TestClock::default();
    let seq_sk = SigningKey::from_bytes((&[0x33u8; 32]).into()).unwrap();
    let thread_id = "thread-healthy-fast-path";

    net.set_sequencer_receipt_key(
        thread_id,
        SequencerReceiptKey {
            did: SEQUENCER.to_owned(),
            public_key_sec1: seq_sk
                .verifying_key()
                .to_encoded_point(true)
                .as_bytes()
                .to_vec(),
        },
    );

    let (counting_dir, leaf_calls, key_calls) = CountingDirectory::new(Box::new(net.directory()));
    net.register_chat_device(A, tpub(1));
    let mut alice = block_on(Labyrinth::initialize(
        A,
        Box::new(signer(1)),
        Backends {
            mailbox: Box::new(net.mailbox(A)),
            threads: Box::new(net.threads(A)),
            directory: Box::new(counting_dir),
            publishers: vec![],
            clock: Box::new(clock.clone()),
        },
    ))
    .unwrap();
    let mut bob = init(&net, &clock, B, 2);
    net.add_leaf(thread_id, A, tpub(1));
    net.add_leaf(thread_id, B, tpub(2));

    // Send 2 committed messages into the healthy conversation Space.
    clock.advance(10);
    let ts1 = clock.now_ms();
    let seq1 = net.append_chat_entry(thread_id);
    let r1 = make_receipt(
        &seq_sk, thread_id, A, 1, "m1", seq1, ts1, &[1u8; 32], b"hello",
    );
    let roster_a = block_on(alice.resolve_roster(&[A, B])).unwrap();
    block_on(
        alice
            .archive_outgoing_committed(thread_id, &roster_a, "m1", ts1, &[1u8; 32], b"hello", &r1),
    )
    .unwrap();
    block_on(alice.flush()).unwrap();

    clock.advance(10);
    let ts2 = clock.now_ms();
    let seq2 = net.append_chat_entry(thread_id);
    let r2 = make_receipt(
        &seq_sk, thread_id, B, 2, "m2", seq2, ts2, &[2u8; 32], b"secret",
    );
    let roster_b = block_on(bob.resolve_roster(&[A, B])).unwrap();
    block_on(
        bob.archive_outgoing_committed(thread_id, &roster_b, "m2", ts2, &[2u8; 32], b"secret", &r2),
    )
    .unwrap();
    block_on(bob.flush()).unwrap();

    // Plant a committed ownerBatch item attributed to Carol (not in Space batches) whose
    // ciphertext is corrupted (would fail AEAD decryption if the healthy fast path tried to
    // decrypt it), plus a valid delete-for-me tombstone hiding m2.
    const CAROL: &str = "did:plc:carol";
    let carol_receipt = make_receipt(
        &seq_sk, thread_id, CAROL, 3, "m-carol", 3, ts2, &[3u8; 32], b"carol",
    );
    let mut corrupt_owner_msg = seal_owner_committed(
        &[0xAA; 32], // wrong epoch root — decryption would fail with Aead
        alice.latest_epoch(),
        thread_id,
        "m-carol",
        ts2,
        &[3u8; 32],
        b"carol",
        &carol_receipt,
    )
    .unwrap();
    corrupt_owner_msg.encrypted[0] ^= 0xFF;
    let owner_batch =
        OwnerBatch::from_messages(&[corrupt_owner_msg], "2026-01-01T00:00:00Z".into()).unwrap();
    block_on(net.mailbox(A).append_owner_batch(&owner_batch)).unwrap();

    block_on(alice.delete_for_me(thread_id, "m2", ts2, None, &[])).unwrap();

    // Reset counters right before load_thread.
    leaf_calls.lock().unwrap().clear();
    key_calls.lock().unwrap().clear();

    let history = block_on(alice.load_thread(thread_id, TimeRange::ALL)).unwrap();
    assert!(history.space_readable);
    assert!(history.quarantined.is_empty());
    assert!(history.missing_receipt_seqs.is_empty());
    assert!(
        history.undecryptable.is_empty(),
        "corrupted committed owner copy must never be decrypted on healthy fast path, got {:?}",
        history.undecryptable
    );
    assert_eq!(history.messages.len(), 1);
    assert_eq!(history.messages[0].message_id, "m1");
    assert_eq!(history.messages[0].source, MessageSource::Sender);
    assert_eq!(history.deleted_for_me, vec!["m2".to_owned()]);

    // Zero directory lookups for Carol's committed owner copy.
    assert_eq!(
        leaf_calls.lock().unwrap().get(CAROL).copied().unwrap_or(0),
        0,
        "committed owner copy must trigger zero member_leaves lookups on healthy fast path"
    );
    assert_eq!(
        key_calls.lock().unwrap().get(CAROL).copied().unwrap_or(0),
        0,
        "committed owner copy must trigger zero device_keys lookups on healthy fast path"
    );
    // Each Space participant's member_leaves was queried at most once across compute_receipts_required + open_batches.
    assert!(
        leaf_calls.lock().unwrap().get(A).copied().unwrap_or(0) <= 1,
        "Alice member_leaves queried more than once: {:?}",
        leaf_calls.lock().unwrap()
    );
    assert!(
        leaf_calls.lock().unwrap().get(B).copied().unwrap_or(0) <= 1,
        "Bob member_leaves queried more than once: {:?}",
        leaf_calls.lock().unwrap()
    );
}

#[test]
fn degraded_load_thread_caches_directory_lookups_for_50_committed_owner_messages() {
    let net = MemoryBackend::new();
    net.enable_server_order();
    let clock = TestClock::default();
    let seq_sk = SigningKey::from_bytes((&[0x44u8; 32]).into()).unwrap();
    let thread_id = "thread-degraded-50-owner";

    net.set_sequencer_receipt_key(
        thread_id,
        SequencerReceiptKey {
            did: SEQUENCER.to_owned(),
            public_key_sec1: seq_sk
                .verifying_key()
                .to_encoded_point(true)
                .as_bytes()
                .to_vec(),
        },
    );

    let (counting_dir, leaf_calls, key_calls) = CountingDirectory::new(Box::new(net.directory()));
    net.register_chat_device(A, tpub(1));
    net.register_chat_device(B, tpub(2));
    let mut alice = block_on(Labyrinth::initialize(
        A,
        Box::new(signer(1)),
        Backends {
            mailbox: Box::new(net.mailbox(A)),
            threads: Box::new(net.threads(A)),
            directory: Box::new(counting_dir),
            publishers: vec![],
            clock: Box::new(clock.clone()),
        },
    ))
    .unwrap();
    net.add_leaf(thread_id, A, tpub(1));
    net.add_leaf(thread_id, B, tpub(2));

    let roster = block_on(alice.resolve_roster(&[A])).unwrap();

    // Put seq 1 and seq 52 in the conversation Space so seqs 2..=51 form a gap.
    clock.advance(10);
    let ts_first = clock.now_ms();
    let seq_first = net.append_chat_entry(thread_id);
    let r_first = make_receipt(
        &seq_sk,
        thread_id,
        A,
        1,
        "space-first",
        seq_first,
        ts_first,
        &[10u8; 32],
        b"first",
    );
    block_on(alice.archive_outgoing_committed(
        thread_id,
        &roster,
        "space-first",
        ts_first,
        &[10u8; 32],
        b"first",
        &r_first,
    ))
    .unwrap();

    // Archive 50 committed owner messages all from Bob (seqs 2..=51).
    for _ in 0..50u64 {
        clock.advance(10);
        let ts = clock.now_ms();
        let seq = net.append_chat_entry(thread_id);
        let msg_id = format!("bob-owner-{seq}");
        let body = format!("body-{seq}");
        let mut nonce = [0u8; 32];
        nonce[0] = (seq & 0xFF) as u8;
        let receipt = make_receipt(
            &seq_sk,
            thread_id,
            B,
            2,
            &msg_id,
            seq,
            ts,
            &nonce,
            body.as_bytes(),
        );
        block_on(alice.archive_owner_committed(
            thread_id,
            &msg_id,
            ts,
            &nonce,
            body.as_bytes(),
            &receipt,
        ))
        .unwrap();
    }
    block_on(alice.flush_owner(thread_id)).unwrap();

    clock.advance(10);
    let ts_last = clock.now_ms();
    let seq_last = net.append_chat_entry(thread_id);
    let r_last = make_receipt(
        &seq_sk,
        thread_id,
        A,
        1,
        "space-last",
        seq_last,
        ts_last,
        &[52u8; 32],
        b"last",
    );
    block_on(alice.archive_outgoing_committed(
        thread_id,
        &roster,
        "space-last",
        ts_last,
        &[52u8; 32],
        b"last",
        &r_last,
    ))
    .unwrap();
    block_on(alice.flush()).unwrap();

    // Also delete-for-me `space-first` (which IS in space_message_ids) to ensure
    // degraded mode still decrypts tombstones even when message_id is in the Space.
    block_on(alice.delete_for_me(thread_id, "space-first", ts_first, None, &[])).unwrap();

    leaf_calls.lock().unwrap().clear();
    key_calls.lock().unwrap().clear();

    let history = block_on(alice.load_thread(thread_id, TimeRange::ALL)).unwrap();
    assert!(history.space_readable);
    assert!(history.undecryptable.is_empty());
    // 50 owner messages + space-last (space-first was deleted_for_me)
    assert_eq!(history.messages.len(), 51);
    assert_eq!(history.deleted_for_me, vec!["space-first".to_owned()]);

    // Bob's directory lookups happened at most ONCE across all 50 committed owner messages.
    assert_eq!(
        leaf_calls.lock().unwrap().get(B).copied().unwrap_or(0),
        1,
        "expected exactly 1 member_leaves lookup for Bob across 50 owner messages"
    );
    assert_eq!(
        key_calls.lock().unwrap().get(B).copied().unwrap_or(0),
        1,
        "expected exactly 1 device_keys lookup for Bob across 50 owner messages"
    );
}

struct TransportOnlyRpc(Arc<dyn SpaceRpc>);

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl SpaceRpc for TransportOnlyRpc {
    async fn query(&self, nsid: &str, params: &[(&str, String)]) -> Result<Vec<u8>, SpaceError> {
        self.0.query(nsid, params).await
    }

    async fn query_with_headers(
        &self,
        nsid: &str,
        params: &[(&str, String)],
        headers: &[(String, String)],
    ) -> Result<(Vec<(String, String)>, Vec<u8>), SpaceError> {
        self.0.query_with_headers(nsid, params, headers).await
    }

    async fn procedure(&self, nsid: &str, payload: &[u8]) -> Result<Vec<u8>, SpaceError> {
        self.0.procedure(nsid, payload).await
    }

    async fn host_kem_did_key(&self, _space: &str) -> Result<Option<String>, SpaceError> {
        Ok(None)
    }

    fn authenticates_responses(&self) -> bool {
        true
    }
}

#[test]
fn list_batches_quarantined_overlays_many_redactions_and_isolates_invalid_in_star_and_transport() {
    for enable_kem in [true, false] {
        let host = MemorySpaceHost::new();
        let space = SpaceRef::conversation(A, "conv-redact-index");
        host.grant_space_member(&space, A);
        host.grant_space_member(&space, B);

        let alice_rpc: Arc<dyn SpaceRpc> = if enable_kem {
            Arc::new(host.client(A))
        } else {
            Arc::new(TransportOnlyRpc(Arc::new(host.client(A))))
        };
        let bob_rpc: Arc<dyn SpaceRpc> = if enable_kem {
            Arc::new(host.client(B))
        } else {
            Arc::new(TransportOnlyRpc(Arc::new(host.client(B))))
        };
        let alice_store = SpaceThreadStore::new(alice_rpc, A).with_device_pubkey(&tpub(1));
        alice_store.set_thread_space("t-redact", space.clone());
        let bob_store = SpaceThreadStore::new(bob_rpc, B).with_device_pubkey(&tpub(2));
        bob_store.set_thread_space("t-redact", space.clone());

        // Alice writes 5 batches x 40 items = 200 messages.
        let mut ts = 1_791_200_000_000u64;
        for batch_idx in 0..5usize {
            let mut items = Vec::with_capacity(40);
            for item_idx in 0..40usize {
                ts += 1;
                items.push(SealedMessageDef {
                    message_id: format!("m-{batch_idx}-{item_idx}"),
                    seq: None,
                    timestamp: ts,
                    mek_id: Bytes(vec![1; 12]),
                    sender_transport_pubkey: Bytes(tpub(1).to_vec()),
                    signed_enc_message: Bytes(vec![7; 64]),
                    sequencer_receipt: None,
                    redaction: None,
                });
            }
            let batch = Batch {
                type_: nsid::BATCH.into(),
                thread_id: "t-redact".into(),
                items,
                created_at: "2026-01-01T00:00:00Z".into(),
            };
            block_on(alice_store.append_batch(&batch)).unwrap();
        }

        // Bob writes 1 clean batch.
        let bob_batch = Batch {
            type_: nsid::BATCH.into(),
            thread_id: "t-redact".into(),
            items: vec![SealedMessageDef {
                message_id: "bob-m-0".into(),
                seq: None,
                timestamp: ts + 1,
                mek_id: Bytes(vec![2; 12]),
                sender_transport_pubkey: Bytes(tpub(2).to_vec()),
                signed_enc_message: Bytes(vec![8; 64]),
                sequencer_receipt: None,
                redaction: None,
            }],
            created_at: "2026-01-01T00:00:00Z".into(),
        };
        block_on(bob_store.append_batch(&bob_batch)).unwrap();

        // Alice publishes 100 valid redactions (20 per batch) + 1 synthetic redaction for an
        // unbatched message id.
        let alice_signer = signer(1);
        for batch_idx in 0..5usize {
            for item_idx in 0..20usize {
                let mid = format!("m-{batch_idx}-{item_idx}");
                let r = Redaction::sign(A, "t-redact", &mid, &alice_signer);
                block_on(alice_store.redact_item("t-redact", &mid, &r)).unwrap();
            }
        }
        let synth = Redaction::sign(A, "t-redact", "queued-only-id", &alice_signer);
        block_on(alice_store.redact_item("t-redact", "queued-only-id", &synth)).unwrap();

        // Plant 1 invalid (forged signature) AuthorRedaction in Alice's repo directly.
        let bad_r = Redaction::sign(A, "t-redact", "m-0-39", &signer(99));
        let mut bad_rec =
            AuthorRedaction::new("t-redact", "m-0-39", &bad_r, "2026-01-01T00:00:01Z".into());
        bad_rec.redaction.sig.as_mut().unwrap().0[0] ^= 0xFF;
        let bad_rkey = bad_rec.rkey();
        let payload = serde_json::json!({
            "space": space.to_string(),
            "repo": A,
            "validate": false,
            "writes": [{
                "$type": "com.atproto.space.applyWrites#create",
                "collection": nsid::AUTHOR_REDACTION,
                "rkey": bad_rkey,
                "value": serde_json::to_value(&bad_rec).unwrap(),
            }]
        });
        block_on(host.client(A).procedure(
            endpoint::APPLY_WRITES,
            &serde_json::to_vec(&payload).unwrap(),
        ))
        .unwrap();

        let (batches, quarantined) =
            block_on(bob_store.list_batches_quarantined("t-redact", None, TimeRange::ALL)).unwrap();

        // Alice is quarantined once for InvalidRedaction, Bob is unaffected.
        assert_eq!(quarantined.len(), 1, "enable_kem={enable_kem}");
        assert_eq!(quarantined[0].author, A);
        assert_eq!(quarantined[0].reason, QuarantineReason::InvalidRedaction);

        // All 100 valid in-batch redactions + 1 synthetic redaction were applied, while m-0-39
        // (forged redaction) remains unredacted, and Bob's batch is intact.
        let mut redacted_ids = Vec::new();
        let mut bob_present = false;
        for b in &batches {
            if b.author == B {
                bob_present = true;
            }
            for item in &b.value.items {
                if item.redaction.is_some() {
                    redacted_ids.push(item.message_id.clone());
                }
            }
        }
        assert!(bob_present, "Bob's batch must remain readable");
        assert_eq!(redacted_ids.len(), 101, "enable_kem={enable_kem}");
        assert!(redacted_ids.iter().any(|id| id == "queued-only-id"));
        assert!(!redacted_ids.iter().any(|id| id == "m-0-39"));
    }
}

struct CountingOwnerBatchRpc {
    inner: Arc<dyn SpaceRpc>,
    owner_batch_lists: Arc<AtomicUsize>,
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl SpaceRpc for CountingOwnerBatchRpc {
    async fn query(&self, nsid: &str, params: &[(&str, String)]) -> Result<Vec<u8>, SpaceError> {
        if nsid == endpoint::LIST_RECORDS
            && params
                .iter()
                .any(|(k, v)| *k == "collection" && v == nsid::OWNER_BATCH)
        {
            self.owner_batch_lists.fetch_add(1, Ordering::SeqCst);
        }
        self.inner.query(nsid, params).await
    }

    async fn query_with_headers(
        &self,
        nsid: &str,
        params: &[(&str, String)],
        headers: &[(String, String)],
    ) -> Result<(Vec<(String, String)>, Vec<u8>), SpaceError> {
        self.inner.query_with_headers(nsid, params, headers).await
    }

    async fn procedure(&self, nsid: &str, payload: &[u8]) -> Result<Vec<u8>, SpaceError> {
        self.inner.procedure(nsid, payload).await
    }

    async fn host_kem_did_key(&self, space: &str) -> Result<Option<String>, SpaceError> {
        self.inner.host_kem_did_key(space).await
    }
}

struct NoopPub;
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl KeyPublisher for NoopPub {
    async fn publish(&self, _: &labyrinth::records::MailboxKeysRecord) -> labyrinth::Result<()> {
        Ok(())
    }
    async fn retract(&self) -> labyrinth::Result<()> {
        Ok(())
    }
}

#[test]
fn space_mailbox_store_reuses_owner_batch_cache_across_threads_and_invalidates_on_writes() {
    let host = MemorySpaceHost::new();
    let mb_space = SpaceRef::mailbox(A);
    host.grant_space_member(&mb_space, A);

    let owner_batch_lists = Arc::new(AtomicUsize::new(0));
    let spy_rpc: Arc<dyn SpaceRpc> = Arc::new(CountingOwnerBatchRpc {
        inner: Arc::new(host.client(A)),
        owner_batch_lists: owner_batch_lists.clone(),
    });
    let store1 = SpaceMailboxStore::for_owner(A, spy_rpc, Box::new(NoopPub));
    let store2 = SpaceMailboxStore::for_owner(A, host.client(A), Box::new(NoopPub));

    let make_owner_batch = |thread_id: &str, msg_id: &str, ts: u64| {
        let m = labyrinth::message::seal_owner(&[0x55; 32], 1, thread_id, msg_id, ts, b"payload")
            .unwrap();
        OwnerBatch::from_messages(&[m], "2026-01-01T00:00:00Z".into()).unwrap()
    };

    block_on(store1.append_owner_batch(&make_owner_batch("thread-a", "a1", 100))).unwrap();
    block_on(store1.append_owner_batch(&make_owner_batch("thread-b", "b1", 200))).unwrap();
    owner_batch_lists.store(0, Ordering::SeqCst);

    // First thread open populates the session cache (1 OWNER_BATCH listRecords call).
    let a_batches = block_on(store1.list_owner_batches("thread-a", TimeRange::ALL)).unwrap();
    assert_eq!(a_batches.len(), 1);
    assert_eq!(owner_batch_lists.load(Ordering::SeqCst), 1);

    // Opening a second thread reuses the session cache with ZERO additional OWNER_BATCH listRecords calls.
    let b_batches = block_on(store1.list_owner_batches("thread-b", TimeRange::ALL)).unwrap();
    assert_eq!(b_batches.len(), 1);
    assert_eq!(b_batches[0].value.items[0].message_id, "b1");
    assert_eq!(
        owner_batch_lists.load(Ordering::SeqCst),
        1,
        "second thread open must reuse cached ownerBatch index"
    );

    // Local append_owner_batch invalidates the cache.
    block_on(store1.append_owner_batch(&make_owner_batch("thread-b", "b2", 300))).unwrap();
    let b_batches_after_local =
        block_on(store1.list_owner_batches("thread-b", TimeRange::ALL)).unwrap();
    assert_eq!(b_batches_after_local.len(), 2);
    assert_eq!(owner_batch_lists.load(Ordering::SeqCst), 2);

    // Remote write from a second device advances repoRev and invalidates store1's cache.
    block_on(store2.append_owner_batch(&make_owner_batch("thread-a", "a2", 400))).unwrap();
    let a_batches_after_remote =
        block_on(store1.list_owner_batches("thread-a", TimeRange::ALL)).unwrap();
    assert_eq!(a_batches_after_remote.len(), 2);
    assert_eq!(owner_batch_lists.load(Ordering::SeqCst), 3);
}
