//! Integration tests verifying shared directory caching, lazy owner reads,
//! O(R + M) redaction indexing, and session-scoped `SpaceMailboxStore`
//! `ownerBatch` caching.

#[path = "support/net.rs"]
mod net;

use std::collections::HashMap;
use std::future::Future;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::Context;

use futures::executor::block_on;
use futures::task::noop_waker_ref;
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
use labyrinth::vault_key_table::{GgmBucket, VaultKeyTable, seal_owner_ggm_item};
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
                .to_sec1_point(true)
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

    // Plant a duplicate committed ownerBatch item under in-Space message_id `m1`
    // attributed to Carol whose ciphertext is corrupted (would fail AEAD decryption
    // if FillSpaceGaps tried to decrypt it), plus a valid delete-for-me tombstone
    // hiding m2.
    const CAROL: &str = "did:plc:carol";
    let carol_receipt = make_receipt(
        &seq_sk, thread_id, CAROL, 3, "m1", seq1, ts1, &[3u8; 32], b"carol",
    );
    let mut corrupt_owner_msg = seal_owner_committed(
        &[0xAA; 32], // wrong epoch root — decryption would fail with Aead
        alice.latest_epoch(),
        thread_id,
        "m1",
        ts1,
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
        "duplicate committed owner copy for in-Space m1 must never be decrypted, got {:?}",
        history.undecryptable
    );
    assert_eq!(history.messages.len(), 1);
    assert_eq!(history.messages[0].message_id, "m1");
    assert_eq!(history.messages[0].source, MessageSource::Sender);
    assert_eq!(history.deleted_for_me, vec!["m2".to_owned()]);

    // Zero directory lookups for Carol's duplicate committed owner copy.
    assert_eq!(
        leaf_calls.lock().unwrap().get(CAROL).copied().unwrap_or(0),
        0,
        "duplicate committed owner copy must trigger zero member_leaves lookups"
    );
    assert_eq!(
        key_calls.lock().unwrap().get(CAROL).copied().unwrap_or(0),
        0,
        "duplicate committed owner copy must trigger zero device_keys lookups"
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

    // Paginated and single-message reads also skip Carol's duplicate committed owner copy.
    leaf_calls.lock().unwrap().clear();
    key_calls.lock().unwrap().clear();
    let page = block_on(alice.load_thread_page(thread_id, None, 10)).unwrap();
    assert!(page.history.space_readable);
    assert!(page.history.undecryptable.is_empty());
    assert_eq!(page.history.messages.len(), 1);
    assert_eq!(page.history.messages[0].message_id, "m1");
    assert_eq!(page.history.deleted_for_me, vec!["m2".to_owned()]);
    assert_eq!(
        leaf_calls.lock().unwrap().get(CAROL).copied().unwrap_or(0),
        0
    );
    assert_eq!(
        key_calls.lock().unwrap().get(CAROL).copied().unwrap_or(0),
        0
    );

    leaf_calls.lock().unwrap().clear();
    key_calls.lock().unwrap().clear();
    let single = block_on(alice.load_message(thread_id, "m1")).unwrap();
    assert!(single.space_readable);
    assert!(single.undecryptable.is_empty());
    assert_eq!(single.messages.len(), 1);
    assert_eq!(single.messages[0].message_id, "m1");
    assert_eq!(
        leaf_calls.lock().unwrap().get(CAROL).copied().unwrap_or(0),
        0
    );
    assert_eq!(
        key_calls.lock().unwrap().get(CAROL).copied().unwrap_or(0),
        0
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
                .to_sec1_point(true)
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

#[test]
fn space_readable_reads_recover_interior_gaps_edge_sequences_and_empty_space() {
    let net = MemoryBackend::new();
    net.enable_server_order();
    let clock = TestClock::default();
    let seq_sk = SigningKey::from_bytes((&[0x55u8; 32]).into()).unwrap();
    let thread_id = "thread-edge-and-interior-gaps";
    let empty_space_thread = "thread-empty-readable-space";

    for tid in [thread_id, empty_space_thread] {
        net.set_sequencer_receipt_key(
            tid,
            SequencerReceiptKey {
                did: SEQUENCER.to_owned(),
                public_key_sec1: seq_sk
                    .verifying_key()
                    .to_sec1_point(true)
                    .as_bytes()
                    .to_vec(),
            },
        );
        net.add_leaf(tid, A, tpub(1));
        net.add_leaf(tid, B, tpub(2));
    }

    let mut alice = init(&net, &clock, A, 1);
    let _bob = init(&net, &clock, B, 2);
    let roster_a = block_on(alice.resolve_roster(&[A, B])).unwrap();

    // Thread 1: Space has seqs 2 and 4; owner archive has leading edge seq 1,
    // interior gap seq 3, and trailing edge seq 5 (all from Bob).
    for (idx, in_space) in [(1u8, false), (2, true), (3, false), (4, true), (5, false)] {
        clock.advance(10);
        let ts = clock.now_ms();
        let seq = net.append_chat_entry(thread_id);
        let msg_id = format!("m{idx}");
        let body = format!("body-{idx}");
        let nonce = [idx; 32];
        if in_space {
            let r = make_receipt(
                &seq_sk,
                thread_id,
                A,
                1,
                &msg_id,
                seq,
                ts,
                &nonce,
                body.as_bytes(),
            );
            block_on(alice.archive_outgoing_committed(
                thread_id,
                &roster_a,
                &msg_id,
                ts,
                &nonce,
                body.as_bytes(),
                &r,
            ))
            .unwrap();
        } else {
            let r = make_receipt(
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
                &r,
            ))
            .unwrap();
        }
    }
    block_on(alice.flush()).unwrap();
    block_on(alice.flush_owner(thread_id)).unwrap();

    // Full read recovers all 5 messages (leading edge, interior gap, trailing edge).
    let full = block_on(alice.load_thread(thread_id, TimeRange::ALL)).unwrap();
    assert!(full.space_readable);
    assert!(full.undecryptable.is_empty());
    assert!(full.missing_receipt_seqs.is_empty());
    let full_ids: Vec<&str> = full
        .messages
        .iter()
        .map(|m| m.message_id.as_str())
        .collect();
    assert_eq!(full_ids, vec!["m1", "m2", "m3", "m4", "m5"]);

    // Paginated reads walk newest-first across all 5 messages without skipping or duplicating.
    let mut cursor = None;
    let mut paged_ids = Vec::new();
    let mut page_sizes = Vec::new();
    loop {
        let page = block_on(alice.load_thread_page(thread_id, cursor.as_ref(), 2)).unwrap();
        assert!(page.history.space_readable);
        assert!(page.history.undecryptable.is_empty());
        page_sizes.push(page.history.messages.len());
        paged_ids.extend(page.history.messages.into_iter().map(|m| m.message_id));
        match page.next {
            Some(c) => cursor = Some(c),
            None => break,
        }
    }
    assert_eq!(page_sizes, vec![2, 2, 1]);
    assert_eq!(paged_ids, vec!["m5", "m4", "m3", "m2", "m1"]);

    // Single-message reads recover leading edge, interior gap, trailing edge, and Space messages.
    for (id, expected_source) in [
        ("m1", MessageSource::Owner),
        ("m2", MessageSource::Sender),
        ("m3", MessageSource::Owner),
        ("m4", MessageSource::Sender),
        ("m5", MessageSource::Owner),
    ] {
        let one = block_on(alice.load_message(thread_id, id)).unwrap();
        assert!(one.space_readable);
        assert!(one.undecryptable.is_empty());
        assert_eq!(one.messages.len(), 1, "load_message failed to recover {id}");
        assert_eq!(one.messages[0].message_id, id);
        assert_eq!(one.messages[0].source, expected_source);
    }

    // Thread 2: Empty readable Space with committed owner-archived messages only.
    for idx in 1u8..=2 {
        clock.advance(10);
        let ts = clock.now_ms();
        let seq = net.append_chat_entry(empty_space_thread);
        let msg_id = format!("e{idx}");
        let body = format!("empty-space-{idx}");
        let nonce = [idx + 10; 32];
        let r = make_receipt(
            &seq_sk,
            empty_space_thread,
            B,
            2,
            &msg_id,
            seq,
            ts,
            &nonce,
            body.as_bytes(),
        );
        block_on(alice.archive_owner_committed(
            empty_space_thread,
            &msg_id,
            ts,
            &nonce,
            body.as_bytes(),
            &r,
        ))
        .unwrap();
    }
    block_on(alice.flush_owner(empty_space_thread)).unwrap();

    let empty_full = block_on(alice.load_thread(empty_space_thread, TimeRange::ALL)).unwrap();
    assert!(empty_full.space_readable);
    assert_eq!(
        empty_full
            .messages
            .iter()
            .map(|m| m.message_id.as_str())
            .collect::<Vec<_>>(),
        vec!["e1", "e2"]
    );
    let empty_page = block_on(alice.load_thread_page(empty_space_thread, None, 10)).unwrap();
    assert!(empty_page.history.space_readable);
    assert_eq!(
        empty_page
            .history
            .messages
            .iter()
            .map(|m| m.message_id.as_str())
            .collect::<Vec<_>>(),
        vec!["e2", "e1"]
    );
    let empty_one = block_on(alice.load_message(empty_space_thread, "e1")).unwrap();
    assert!(empty_one.space_readable);
    assert_eq!(empty_one.messages.len(), 1);
    assert_eq!(empty_one.messages[0].message_id, "e1");
}

#[test]
fn space_readable_reads_recover_owner_only_records_and_shredded_markers() {
    let net = MemoryBackend::new();
    let clock = TestClock::default();
    let thread_id = "thread-owner-only-and-shredded";

    let mut alice = init(&net, &clock, A, 1);
    let roster_a = block_on(alice.resolve_roster(&[A])).unwrap();

    // Archive a Space message (ts=200) and keep its MEK in the VaultKeyTable
    // so it survives the Hard Shred compaction cut.
    let space_out =
        block_on(alice.archive_outgoing(thread_id, &roster_a, "space-m", 200, b"space body"))
            .unwrap();
    block_on(alice.flush()).unwrap();
    let space_mek_id = space_out.mek_written.expect("minted Space MEK").mek_id;
    let space_mek = alice
        .cached_meks(thread_id)
        .iter()
        .find(|m| *m.id() == space_mek_id)
        .expect("cached Space MEK");

    // Seed a VaultKeyTable with the Space MEK and bucket 0 for GGM owner items.
    let mut table = VaultKeyTable::new();
    table.ingest_conversation_mek(space_mek);
    table.insert_bucket(thread_id, 0, GgmBucket::new([0x77u8; 32]));

    let ggm_shred_old = seal_owner_ggm_item(
        &table,
        0,
        thread_id,
        0,
        1,
        "ggm-shred-old",
        150,
        b"shredded old",
    )
    .unwrap();
    let ggm_shred_deleted = seal_owner_ggm_item(
        &table,
        0,
        thread_id,
        0,
        2,
        "ggm-shred-deleted",
        250,
        b"shredded and deleted-for-me",
    )
    .unwrap();
    let ggm_live =
        seal_owner_ggm_item(&table, 0, thread_id, 0, 3, "ggm-live", 300, b"live ggm").unwrap();
    let ggm_shred_new = seal_owner_ggm_item(
        &table,
        0,
        thread_id,
        0,
        4,
        "ggm-shred-new",
        400,
        b"shredded new",
    )
    .unwrap();

    let ggm_batch = OwnerBatch::from_messages(
        &[ggm_shred_old, ggm_shred_deleted, ggm_live, ggm_shred_new],
        "2026-01-01T00:00:00Z".into(),
    )
    .unwrap();
    block_on(net.mailbox(A).append_owner_batch(&ggm_batch)).unwrap();

    // Puncture slots 1, 2, 4 and perform Hard Shred compaction cut (Epoch 0 -> Epoch 1).
    table.puncture_slot(thread_id, 0, 1).unwrap();
    table.puncture_slot(thread_id, 0, 2).unwrap();
    table.puncture_slot(thread_id, 0, 4).unwrap();
    block_on(alice.hard_shred_compaction_cut(&table)).unwrap();

    // Archive a live owner-only message (ts=100, in Epoch 1) and a
    // delete-for-me tombstone hiding `ggm-shred-deleted`.
    block_on(alice.archive_owner(thread_id, "owner-plain", 100, b"owner plain")).unwrap();
    block_on(alice.flush_owner(thread_id)).unwrap();
    block_on(alice.delete_for_me(thread_id, "ggm-shred-deleted", 250, None, &[])).unwrap();

    // 1. Full read (`load_thread`) returns oldest-first messages and shredded markers.
    let full = block_on(alice.load_thread(thread_id, TimeRange::ALL)).unwrap();
    assert!(full.space_readable);
    assert!(full.undecryptable.is_empty());
    assert_eq!(
        full.messages
            .iter()
            .map(|m| (m.message_id.as_str(), m.timestamp))
            .collect::<Vec<_>>(),
        vec![("owner-plain", 100), ("space-m", 200), ("ggm-live", 300)]
    );
    assert_eq!(
        full.shredded
            .iter()
            .map(|s| (s.message_id.as_str(), s.timestamp))
            .collect::<Vec<_>>(),
        vec![("ggm-shred-old", 150), ("ggm-shred-new", 400)]
    );

    // 2. Full-page `load_thread_page` returns newest-first messages AND newest-first shredded markers.
    let all_page = block_on(alice.load_thread_page(thread_id, None, 10)).unwrap();
    assert!(all_page.history.space_readable);
    assert!(all_page.history.undecryptable.is_empty());
    assert_eq!(
        all_page
            .history
            .messages
            .iter()
            .map(|m| (m.message_id.as_str(), m.timestamp))
            .collect::<Vec<_>>(),
        vec![("ggm-live", 300), ("space-m", 200), ("owner-plain", 100)]
    );
    assert_eq!(
        all_page
            .history
            .shredded
            .iter()
            .map(|s| (s.message_id.as_str(), s.timestamp))
            .collect::<Vec<_>>(),
        vec![("ggm-shred-new", 400), ("ggm-shred-old", 150)]
    );

    // 3. Narrow page (`limit=2`) filters `shredded` to only markers belonging to that page.
    let page1 = block_on(alice.load_thread_page(thread_id, None, 2)).unwrap();
    assert_eq!(
        page1
            .history
            .messages
            .iter()
            .map(|m| m.message_id.as_str())
            .collect::<Vec<_>>(),
        vec!["ggm-live"]
    );
    assert_eq!(
        page1
            .history
            .shredded
            .iter()
            .map(|s| s.message_id.as_str())
            .collect::<Vec<_>>(),
        vec!["ggm-shred-new"]
    );
    assert!(page1.next.is_some());

    // 4. `load_message` recovers owner-only messages, filters shredded markers to the requested ID,
    //    and preserves delete-for-me tombstone precedence over shredded markers.
    let one_owner = block_on(alice.load_message(thread_id, "owner-plain")).unwrap();
    assert_eq!(one_owner.messages.len(), 1);
    assert_eq!(one_owner.messages[0].message_id, "owner-plain");
    assert!(one_owner.shredded.is_empty());

    let one_shred = block_on(alice.load_message(thread_id, "ggm-shred-new")).unwrap();
    assert!(one_shred.messages.is_empty());
    assert_eq!(one_shred.shredded.len(), 1);
    assert_eq!(one_shred.shredded[0].message_id, "ggm-shred-new");

    let one_deleted_shred = block_on(alice.load_message(thread_id, "ggm-shred-deleted")).unwrap();
    assert!(one_deleted_shred.messages.is_empty());
    assert!(one_deleted_shred.shredded.is_empty());
}

#[test]
fn space_readable_reads_recover_quarantined_peer_messages_across_all_apis() {
    let net = MemoryBackend::new();
    net.enable_server_order();
    let clock = TestClock::default();
    let seq_sk = SigningKey::from_bytes((&[0x66u8; 32]).into()).unwrap();
    let thread_id = "thread-quarantined-peer-recovery";

    net.set_sequencer_receipt_key(
        thread_id,
        SequencerReceiptKey {
            did: SEQUENCER.to_owned(),
            public_key_sec1: seq_sk
                .verifying_key()
                .to_sec1_point(true)
                .as_bytes()
                .to_vec(),
        },
    );
    net.add_leaf(thread_id, A, tpub(1));
    net.add_leaf(thread_id, B, tpub(2));

    let mut alice = init(&net, &clock, A, 1);
    let _bob = init(&net, &clock, B, 2);
    let roster_a = block_on(alice.resolve_roster(&[A, B])).unwrap();

    // Alice writes seq 1 to Space.
    clock.advance(10);
    let ts1 = clock.now_ms();
    let seq1 = net.append_chat_entry(thread_id);
    let r1 = make_receipt(
        &seq_sk, thread_id, A, 1, "m1", seq1, ts1, &[1u8; 32], b"from-a",
    );
    block_on(
        alice.archive_outgoing_committed(
            thread_id, &roster_a, "m1", ts1, &[1u8; 32], b"from-a", &r1,
        ),
    )
    .unwrap();
    block_on(alice.flush()).unwrap();

    // Bob's Space shard contains a malformed batch (out-of-range timestamp) that quarantines Bob,
    // while Alice holds Bob's valid committed owner copy for seq 2 (`m2`).
    let bad_bob_batch = Batch {
        type_: nsid::BATCH.into(),
        thread_id: thread_id.into(),
        items: vec![SealedMessageDef {
            message_id: "m2-bad-space".into(),
            seq: None,
            timestamp: u64::MAX,
            mek_id: Bytes(vec![2; 12]),
            sender_transport_pubkey: Bytes(tpub(2).to_vec()),
            signed_enc_message: Bytes(vec![8; 64]),
            sequencer_receipt: None,
            redaction: None,
        }],
        created_at: "2026-01-01T00:00:00Z".into(),
    };
    block_on(net.threads(B).append_batch(&bad_bob_batch)).unwrap();

    clock.advance(10);
    let ts2 = clock.now_ms();
    let seq2 = net.append_chat_entry(thread_id);
    let r2 = make_receipt(
        &seq_sk, thread_id, B, 2, "m2", seq2, ts2, &[2u8; 32], b"from-b",
    );
    block_on(alice.archive_owner_committed(thread_id, "m2", ts2, &[2u8; 32], b"from-b", &r2))
        .unwrap();
    block_on(alice.flush_owner(thread_id)).unwrap();

    let full = block_on(alice.load_thread(thread_id, TimeRange::ALL)).unwrap();
    assert!(full.space_readable);
    assert!(full.quarantined.iter().any(|q| q.author == B));
    assert_eq!(
        full.messages
            .iter()
            .map(|m| m.message_id.as_str())
            .collect::<Vec<_>>(),
        vec!["m1", "m2"]
    );

    let page = block_on(alice.load_thread_page(thread_id, None, 10)).unwrap();
    assert!(page.history.space_readable);
    assert_eq!(
        page.history
            .messages
            .iter()
            .map(|m| m.message_id.as_str())
            .collect::<Vec<_>>(),
        vec!["m2", "m1"]
    );

    let one = block_on(alice.load_message(thread_id, "m2")).unwrap();
    assert!(one.space_readable);
    assert_eq!(one.messages.len(), 1);
    assert_eq!(one.messages[0].message_id, "m2");
    assert_eq!(one.messages[0].source, MessageSource::Owner);
}

type EpochCounter = Arc<Mutex<HashMap<u64, usize>>>;

/// Counting wrapper around any `MailboxStore` to assert `get_epoch(seq)` counts.
struct CountingMailbox {
    inner: Box<dyn labyrinth::store::MailboxStore>,
    get_epoch_calls: EpochCounter,
}

impl CountingMailbox {
    fn new(inner: Box<dyn labyrinth::store::MailboxStore>) -> (Self, EpochCounter) {
        let get_epoch_calls = Arc::new(Mutex::new(HashMap::new()));
        (
            Self {
                inner,
                get_epoch_calls: get_epoch_calls.clone(),
            },
            get_epoch_calls,
        )
    }
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl labyrinth::store::MailboxStore for CountingMailbox {
    fn owner(&self) -> &str {
        self.inner.owner()
    }
    async fn create_device(&self, d: &labyrinth::records::Device) -> labyrinth::Result<()> {
        self.inner.create_device(d).await
    }
    async fn set_device_revoked(
        &self,
        k: &labyrinth::sign::XVerifyingKey,
        at: &str,
    ) -> labyrinth::Result<()> {
        self.inner.set_device_revoked(k, at).await
    }
    async fn get_device(
        &self,
        k: &labyrinth::sign::XVerifyingKey,
    ) -> labyrinth::Result<Option<labyrinth::records::Device>> {
        self.inner.get_device(k).await
    }
    async fn list_devices(&self) -> labyrinth::Result<Vec<labyrinth::records::Device>> {
        self.inner.list_devices().await
    }
    async fn create_epoch(
        &self,
        e: &labyrinth::records::Epoch,
        m: &[labyrinth::records::EpochMember],
    ) -> labyrinth::Result<String> {
        self.inner.create_epoch(e, m).await
    }
    async fn atomic_enroll(
        &self,
        bundle: &labyrinth::store::AtomicEnrollBundle,
    ) -> labyrinth::Result<String> {
        self.inner.atomic_enroll(bundle).await
    }
    async fn get_epoch(
        &self,
        seq: u64,
    ) -> labyrinth::Result<Option<labyrinth::store::Stored<labyrinth::records::Epoch>>> {
        *self.get_epoch_calls.lock().unwrap().entry(seq).or_insert(0) += 1;
        self.inner.get_epoch(seq).await
    }
    async fn list_epochs(
        &self,
    ) -> labyrinth::Result<Vec<labyrinth::store::Stored<labyrinth::records::Epoch>>> {
        self.inner.list_epochs().await
    }
    async fn create_epoch_member(
        &self,
        m: &labyrinth::records::EpochMember,
    ) -> labyrinth::Result<()> {
        self.inner.create_epoch_member(m).await
    }
    async fn list_epoch_members(
        &self,
        seq: u64,
    ) -> labyrinth::Result<Vec<labyrinth::records::EpochMember>> {
        self.inner.list_epoch_members(seq).await
    }
    async fn create_virtual_device(
        &self,
        v: &labyrinth::records::VirtualDevice,
    ) -> labyrinth::Result<()> {
        self.inner.create_virtual_device(v).await
    }
    async fn get_virtual_device(
        &self,
        id: &[u8; 16],
    ) -> labyrinth::Result<Option<labyrinth::records::VirtualDevice>> {
        self.inner.get_virtual_device(id).await
    }
    async fn list_virtual_devices(
        &self,
    ) -> labyrinth::Result<Vec<labyrinth::records::VirtualDevice>> {
        self.inner.list_virtual_devices().await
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
    ) -> labyrinth::Result<Vec<labyrinth::store::Stored<OwnerBatch>>> {
        self.inner.list_owner_batches(t, r).await
    }
    async fn publish_mailbox_keys(
        &self,
        r: &labyrinth::records::MailboxKeysRecord,
    ) -> labyrinth::Result<()> {
        self.inner.publish_mailbox_keys(r).await
    }
    async fn delete_squatted_epoch(&self, seq: u64) -> labyrinth::Result<()> {
        self.inner.delete_squatted_epoch(seq).await
    }
}

struct CountingStateSink {
    saves: Arc<AtomicUsize>,
}

impl labyrinth::client::StateSink for CountingStateSink {
    fn save_state(&self, _exported_state: &[u8]) -> labyrinth::Result<()> {
        self.saves.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}

type EventLog = Arc<Mutex<Vec<&'static str>>>;

struct RecordingThreadStore {
    inner: Box<dyn labyrinth::store::ThreadStore>,
    events: EventLog,
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl labyrinth::store::ThreadStore for RecordingThreadStore {
    fn author(&self) -> &str {
        self.inner.author()
    }

    fn thread_space_uri(&self, thread_id: &str) -> Option<String> {
        self.inner.thread_space_uri(thread_id)
    }

    async fn create_mek(&self, mek: &labyrinth::records::MekDistribution) -> labyrinth::Result<()> {
        self.inner.create_mek(mek).await
    }

    async fn find_meks(
        &self,
        thread_id: &str,
        mek_id: &[u8; 12],
    ) -> labyrinth::Result<Vec<labyrinth::store::Stored<labyrinth::records::MekDistribution>>> {
        self.events.lock().unwrap().push("fetch_mek");
        self.inner.find_meks(thread_id, mek_id).await
    }

    fn supports_author_mek_fast_path(&self) -> bool {
        self.inner.supports_author_mek_fast_path()
    }

    async fn find_mek_from_author(
        &self,
        thread_id: &str,
        author_did: &str,
        mek_id: &[u8; 12],
    ) -> labyrinth::Result<Option<labyrinth::store::Stored<labyrinth::records::MekDistribution>>>
    {
        self.events.lock().unwrap().push("fetch_mek");
        self.inner
            .find_mek_from_author(thread_id, author_did, mek_id)
            .await
    }

    async fn find_meks_excluding_author(
        &self,
        thread_id: &str,
        excluded_author: &str,
        mek_id: &[u8; 12],
    ) -> labyrinth::Result<Vec<labyrinth::store::Stored<labyrinth::records::MekDistribution>>> {
        self.events.lock().unwrap().push("fetch_mek");
        self.inner
            .find_meks_excluding_author(thread_id, excluded_author, mek_id)
            .await
    }

    async fn find_meks_with_hint(
        &self,
        thread_id: &str,
        mek_id: &[u8; 12],
        preferred_author: Option<&str>,
    ) -> labyrinth::Result<Vec<labyrinth::store::Stored<labyrinth::records::MekDistribution>>> {
        self.events.lock().unwrap().push("fetch_mek");
        self.inner
            .find_meks_with_hint(thread_id, mek_id, preferred_author)
            .await
    }

    async fn append_batch(&self, batch: &Batch) -> labyrinth::Result<String> {
        self.inner.append_batch(batch).await
    }

    async fn list_batches(
        &self,
        thread_id: &str,
        sender: Option<&str>,
        range: TimeRange,
    ) -> labyrinth::Result<Vec<labyrinth::store::Stored<Batch>>> {
        self.inner.list_batches(thread_id, sender, range).await
    }
}

struct FailOnceStateSink {
    fail_next: Arc<AtomicBool>,
    attempts: Arc<AtomicUsize>,
    saved: Arc<Mutex<Option<Vec<u8>>>>,
    events: Option<EventLog>,
}

impl labyrinth::client::StateSink for FailOnceStateSink {
    fn save_state(&self, exported_state: &[u8]) -> labyrinth::Result<()> {
        self.attempts.fetch_add(1, Ordering::SeqCst);
        if self.fail_next.swap(false, Ordering::SeqCst) {
            if let Some(ref events) = self.events {
                events.lock().unwrap().push("save_state_err");
            }
            return Err(labyrinth::Error::Backend(
                "transient state sink failure".into(),
            ));
        }
        if let Some(ref events) = self.events {
            events.lock().unwrap().push("save_state_ok");
        }
        *self.saved.lock().unwrap() = Some(exported_state.to_vec());
        Ok(())
    }
}

/// Directory wrapper that suspends `member_device_keys` for one targeted DID
/// while `stall` is true, allowing tests to deterministically drop a
/// `load_thread` future mid-`open_batches` after MEKs have been inserted.
struct PendingLeavesForDidDirectory {
    inner: Box<dyn MailboxDirectory>,
    stall_did: String,
    stall: Arc<AtomicBool>,
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl MailboxDirectory for PendingLeavesForDidDirectory {
    async fn latest(&self, did: &str) -> labyrinth::Result<Option<EpochPublic>> {
        self.inner.latest(did).await
    }
    async fn epoch(&self, did: &str, seq: u64) -> labyrinth::Result<Option<EpochPublic>> {
        self.inner.epoch(did, seq).await
    }
    async fn device_transport_keys(&self, did: &str) -> labyrinth::Result<Vec<ChatDeviceKey>> {
        self.inner.device_transport_keys(did).await
    }
    async fn member_device_keys(
        &self,
        thread_id: &str,
        did: &str,
    ) -> labyrinth::Result<Option<Vec<MemberDeviceKey>>> {
        if did == self.stall_did && self.stall.load(Ordering::SeqCst) {
            std::future::pending::<()>().await;
        }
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

/// Directory wrapper that fails `member_device_keys` for one targeted DID.
struct FailLeavesForDidDirectory {
    inner: Box<dyn MailboxDirectory>,
    fail_did: String,
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl MailboxDirectory for FailLeavesForDidDirectory {
    async fn latest(&self, did: &str) -> labyrinth::Result<Option<EpochPublic>> {
        self.inner.latest(did).await
    }
    async fn epoch(&self, did: &str, seq: u64) -> labyrinth::Result<Option<EpochPublic>> {
        self.inner.epoch(did, seq).await
    }
    async fn device_transport_keys(&self, did: &str) -> labyrinth::Result<Vec<ChatDeviceKey>> {
        self.inner.device_transport_keys(did).await
    }
    async fn member_device_keys(
        &self,
        thread_id: &str,
        did: &str,
    ) -> labyrinth::Result<Option<Vec<MemberDeviceKey>>> {
        if did == self.fail_did {
            return Err(labyrinth::Error::Backend("injected leaves failure".into()));
        }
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

fn send_m_distinct_meks_from_bob(
    net: &MemoryBackend,
    clock: &TestClock,
    bob_initial_state: &[u8],
    thread_id: &str,
    count: usize,
) {
    for i in 0..count {
        clock.advance(10);
        let ts = clock.now_ms();
        let mut bob_i = block_on(Labyrinth::from_state(
            bob_initial_state,
            B,
            Box::new(signer(2)),
            Backends {
                mailbox: Box::new(net.mailbox(B)),
                threads: Box::new(net.threads(B)),
                directory: Box::new(net.directory()),
                publishers: vec![],
                clock: Box::new(clock.clone()),
            },
        ))
        .unwrap();
        let roster = block_on(bob_i.resolve_roster(&[A, B])).unwrap();
        let msg_id = format!("bob-mek-{i}");
        let body = format!("payload-{i}");
        block_on(bob_i.archive_outgoing(thread_id, &roster, &msg_id, ts, body.as_bytes())).unwrap();
        block_on(bob_i.flush()).unwrap();
    }
}

#[test]
fn redactions_from_one_author_cache_device_transport_keys_once() {
    let net = MemoryBackend::new();
    let clock = TestClock::default();
    let thread_id = "thread-redactions-cached";

    let (counting_dir, _leaf_calls, key_calls) = CountingDirectory::new(Box::new(net.directory()));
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
    let _bob = init(&net, &clock, B, 2);

    // Build N=6 author-signed redactions from Bob with no archived member bindings.
    let n = 6usize;
    let items: Vec<SealedMessageDef> = (0..n)
        .map(|i| {
            let msg_id = format!("redacted-{i}");
            let redaction = Redaction::sign(B, thread_id, &msg_id, &signer(2));
            SealedMessageDef {
                message_id: msg_id,
                seq: None,
                timestamp: 1_000 + i as u64,
                mek_id: Bytes(vec![0; 12]),
                sender_transport_pubkey: Bytes(tpub(2).to_vec()),
                signed_enc_message: Bytes(Vec::new()),
                sequencer_receipt: None,
                redaction: Some(labyrinth::records::RedactionDef::from_redaction(&redaction)),
            }
        })
        .collect();
    let batch = Batch {
        type_: nsid::BATCH.into(),
        thread_id: thread_id.into(),
        items,
        created_at: "2026-01-01T00:00:00Z".into(),
    };
    block_on(net.threads(B).append_batch(&batch)).unwrap();

    key_calls.lock().unwrap().clear();
    let history = block_on(alice.load_thread(thread_id, TimeRange::ALL)).unwrap();
    assert!(history.quarantined.is_empty());
    assert!(history.undecryptable.is_empty());
    assert_eq!(history.redacted.len(), n);
    assert_eq!(
        key_calls.lock().unwrap().get(B).copied().unwrap_or(0),
        1,
        "N redacted messages from one author must call device_transport_keys exactly once"
    );
}

#[test]
fn multi_mek_load_caches_directory_and_epoch_lookups() {
    let net = MemoryBackend::new();
    let clock = TestClock::default();

    let (counting_dir, leaf_calls, key_calls) = CountingDirectory::new(Box::new(net.directory()));
    let (counting_mb, epoch_calls) = CountingMailbox::new(Box::new(net.mailbox(A)));
    net.register_chat_device(A, tpub(1));
    let mut alice = block_on(Labyrinth::initialize(
        A,
        Box::new(signer(1)),
        Backends {
            mailbox: Box::new(counting_mb),
            threads: Box::new(net.threads(A)),
            directory: Box::new(counting_dir),
            publishers: vec![],
            clock: Box::new(clock.clone()),
        },
    ))
    .unwrap();
    let bob = init(&net, &clock, B, 2);
    let bob_initial_state = bob.export_state().unwrap();

    // Case 1: M=5 distinct MEKs addressed to Alice's current `own_latest` epoch (seq 0).
    // First load warms `vault_key_table_checked_up_to` (at most 1 `get_epoch(0)` scan);
    // second thread with 5 more distinct MEKs at `own_latest` (seq 0) issues 0 `get_epoch(0)` RPCs.
    let thread_warm = "thread-multi-mek-warm";
    net.add_leaf(thread_warm, A, tpub(1));
    net.add_leaf(thread_warm, B, tpub(2));
    send_m_distinct_meks_from_bob(&net, &clock, &bob_initial_state, thread_warm, 1);
    let _ = block_on(alice.load_thread(thread_warm, TimeRange::ALL)).unwrap();

    let thread_latest = "thread-multi-mek-latest";
    net.add_leaf(thread_latest, A, tpub(1));
    net.add_leaf(thread_latest, B, tpub(2));
    send_m_distinct_meks_from_bob(&net, &clock, &bob_initial_state, thread_latest, 5);

    leaf_calls.lock().unwrap().clear();
    key_calls.lock().unwrap().clear();
    epoch_calls.lock().unwrap().clear();

    let h_latest = block_on(alice.load_thread(thread_latest, TimeRange::ALL)).unwrap();
    assert!(h_latest.undecryptable.is_empty());
    assert_eq!(h_latest.messages.len(), 5);
    assert_eq!(alice.cached_meks(thread_latest).len(), 5);
    assert_eq!(
        key_calls.lock().unwrap().get(B).copied().unwrap_or(0),
        1,
        "device_transport_keys(B) must be called once across M distinct MEKs"
    );
    assert!(
        leaf_calls.lock().unwrap().get(B).copied().unwrap_or(0) <= 1,
        "member_device_keys(B) must be called at most once across M distinct MEKs"
    );
    assert_eq!(
        epoch_calls.lock().unwrap().get(&0).copied().unwrap_or(0),
        0,
        "get_epoch(0) must not be called when self.own_latest already holds seq 0"
    );

    // Case 2: M=5 distinct MEKs addressed to Alice's historical epoch 0 after Alice rotates to epoch 1.
    let thread_hist = "thread-multi-mek-historical";
    net.add_leaf(thread_hist, A, tpub(1));
    net.add_leaf(thread_hist, B, tpub(2));
    send_m_distinct_meks_from_bob(&net, &clock, &bob_initial_state, thread_hist, 5);

    clock.advance(10);
    block_on(alice.rotate_epoch()).unwrap();
    assert_eq!(alice.latest_epoch(), 1);
    // Warm `vault_key_table_checked_up_to` for epoch 1 before measuring `open_mek_record`'s `get_epoch(0)`.
    let thread_warm_e1 = "thread-multi-mek-warm-e1";
    net.add_leaf(thread_warm_e1, A, tpub(1));
    net.add_leaf(thread_warm_e1, B, tpub(2));
    send_m_distinct_meks_from_bob(&net, &clock, &bob_initial_state, thread_warm_e1, 1);
    let _ = block_on(alice.load_thread(thread_warm_e1, TimeRange::ALL)).unwrap();

    leaf_calls.lock().unwrap().clear();
    key_calls.lock().unwrap().clear();
    epoch_calls.lock().unwrap().clear();

    let h_hist = block_on(alice.load_thread(thread_hist, TimeRange::ALL)).unwrap();
    assert!(h_hist.undecryptable.is_empty());
    assert_eq!(h_hist.messages.len(), 5);
    assert_eq!(alice.cached_meks(thread_hist).len(), 5);
    assert_eq!(
        key_calls.lock().unwrap().get(B).copied().unwrap_or(0),
        1,
        "device_transport_keys(B) must be called once across M distinct MEKs"
    );
    assert!(
        leaf_calls.lock().unwrap().get(B).copied().unwrap_or(0) <= 1,
        "member_device_keys(B) must be called at most once across M distinct MEKs"
    );
    assert_eq!(
        epoch_calls.lock().unwrap().get(&0).copied().unwrap_or(0),
        1,
        "get_epoch(0) must be called at most once across M distinct MEKs for historical epoch 0"
    );
}

#[test]
fn mek_checkpoint_persists_first_key_before_second_remote_fetch_and_zero_when_cached() {
    let net = MemoryBackend::new();
    let clock = TestClock::default();
    let thread_id = "thread-two-key-checkpoint-order";

    let events: EventLog = Arc::new(Mutex::new(Vec::new()));
    let fail_next = Arc::new(AtomicBool::new(false));
    let attempts = Arc::new(AtomicUsize::new(0));
    let saved: Arc<Mutex<Option<Vec<u8>>>> = Arc::new(Mutex::new(None));

    net.register_chat_device(A, tpub(1));
    let mut alice = block_on(Labyrinth::initialize(
        A,
        Box::new(signer(1)),
        Backends {
            mailbox: Box::new(net.mailbox(A)),
            threads: Box::new(RecordingThreadStore {
                inner: Box::new(net.threads(A)),
                events: events.clone(),
            }),
            directory: Box::new(net.directory()),
            publishers: vec![],
            clock: Box::new(clock.clone()),
        },
    ))
    .unwrap()
    .with_state_sink(Box::new(FailOnceStateSink {
        fail_next,
        attempts: attempts.clone(),
        saved: saved.clone(),
        events: Some(events.clone()),
    }));
    let bob = init(&net, &clock, B, 2);
    let bob_initial_state = bob.export_state().unwrap();

    net.add_leaf(thread_id, A, tpub(1));
    net.add_leaf(thread_id, B, tpub(2));
    send_m_distinct_meks_from_bob(&net, &clock, &bob_initial_state, thread_id, 2);

    // Load 1: opening 2 new MEKs must checkpoint key 1 BEFORE fetching key 2 (§9.3).
    events.lock().unwrap().clear();
    attempts.store(0, Ordering::SeqCst);
    *saved.lock().unwrap() = None;
    let first = block_on(alice.load_thread(thread_id, TimeRange::ALL)).unwrap();
    assert!(first.undecryptable.is_empty());
    assert_eq!(first.messages.len(), 2);
    assert_eq!(alice.cached_meks(thread_id).len(), 2);
    assert_eq!(
        *events.lock().unwrap(),
        vec!["fetch_mek", "save_state_ok", "fetch_mek", "save_state_ok"],
        "first retained MEK must be saved before the second remote MEK fetch"
    );
    assert_eq!(attempts.load(Ordering::SeqCst), 2);
    let persisted_bytes = saved
        .lock()
        .unwrap()
        .clone()
        .expect("saved state bytes must be present");
    let restored = block_on(Labyrinth::from_state(
        &persisted_bytes,
        A,
        Box::new(signer(1)),
        Backends {
            mailbox: Box::new(net.mailbox(A)),
            threads: Box::new(net.threads(A)),
            directory: Box::new(net.directory()),
            publishers: vec![],
            clock: Box::new(clock.clone()),
        },
    ))
    .unwrap();
    assert_eq!(restored.cached_meks(thread_id).len(), 2);

    // Load 2: both MEKs are already cached -> 0 remote MEK fetches and 0 save_state writes.
    events.lock().unwrap().clear();
    attempts.store(0, Ordering::SeqCst);
    let second = block_on(alice.load_thread(thread_id, TimeRange::ALL)).unwrap();
    assert!(second.undecryptable.is_empty());
    assert_eq!(second.messages.len(), 2);
    assert!(
        events.lock().unwrap().is_empty(),
        "reloading when all MEKs are already cached must perform zero fetches and zero saves"
    );
    assert_eq!(attempts.load(Ordering::SeqCst), 0);
}

#[test]
fn mek_checkpoint_persists_opened_meks_before_early_error_exit() {
    const CAROL: &str = "did:plc:carol";
    let net = MemoryBackend::new();
    net.enable_server_order();
    let clock = TestClock::default();
    let seq_sk = SigningKey::from_bytes((&[0x77u8; 32]).into()).unwrap();
    let thread_id = "thread-early-error-checkpoint";

    // Enable sequencer receipts so `compute_receipts_required` returns early
    // without touching Carol's leaves, deferring Carol's directory failure into `open_batches`.
    net.set_sequencer_receipt_key(
        thread_id,
        SequencerReceiptKey {
            did: SEQUENCER.to_owned(),
            public_key_sec1: seq_sk
                .verifying_key()
                .to_sec1_point(true)
                .as_bytes()
                .to_vec(),
        },
    );

    let saves = Arc::new(AtomicUsize::new(0));
    net.register_chat_device(A, tpub(1));
    let mut alice = block_on(Labyrinth::initialize(
        A,
        Box::new(signer(1)),
        Backends {
            mailbox: Box::new(net.mailbox(A)),
            threads: Box::new(net.threads(A)),
            directory: Box::new(FailLeavesForDidDirectory {
                inner: Box::new(net.directory()),
                fail_did: CAROL.to_owned(),
            }),
            publishers: vec![],
            clock: Box::new(clock.clone()),
        },
    ))
    .unwrap()
    .with_state_sink(Box::new(CountingStateSink {
        saves: saves.clone(),
    }));
    let bob = init(&net, &clock, B, 2);
    let bob_initial_state = bob.export_state().unwrap();
    let _carol = init(&net, &clock, CAROL, 3);

    net.add_leaf(thread_id, A, tpub(1));
    net.add_leaf(thread_id, B, tpub(2));
    net.add_leaf(thread_id, CAROL, tpub(3));

    // Latch receipt_trust with an initial committed message from Alice so the
    // error-path pass measures only the deferred MEK checkpoint.
    clock.advance(10);
    let ts0 = clock.now_ms();
    let seq0 = net.append_chat_entry(thread_id);
    let r0 = make_receipt(
        &seq_sk, thread_id, A, 1, "a0", seq0, ts0, &[8u8; 32], b"init",
    );
    let roster_a = block_on(alice.resolve_roster(&[A, B])).unwrap();
    block_on(
        alice.archive_outgoing_committed(thread_id, &roster_a, "a0", ts0, &[8u8; 32], b"init", &r0),
    )
    .unwrap();
    block_on(alice.flush()).unwrap();
    let _ = block_on(alice.load_thread(thread_id, TimeRange::ALL)).unwrap();

    // Bob writes 2 batches with 2 distinct new MEKs for Alice.
    for i in 0..2usize {
        clock.advance(10);
        let ts = clock.now_ms();
        let seq = net.append_chat_entry(thread_id);
        let msg_id = format!("b-{i}");
        let body = format!("from-bob-{i}");
        let mut nonce = [9u8; 32];
        nonce[0] = i as u8;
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
        let mut bob_i = block_on(Labyrinth::from_state(
            &bob_initial_state,
            B,
            Box::new(signer(2)),
            Backends {
                mailbox: Box::new(net.mailbox(B)),
                threads: Box::new(net.threads(B)),
                directory: Box::new(net.directory()),
                publishers: vec![],
                clock: Box::new(clock.clone()),
            },
        ))
        .unwrap();
        let roster_b = block_on(bob_i.resolve_roster(&[A, B])).unwrap();
        block_on(bob_i.archive_outgoing_committed(
            thread_id,
            &roster_b,
            &msg_id,
            ts,
            &nonce,
            body.as_bytes(),
            &receipt,
        ))
        .unwrap();
        block_on(bob_i.flush()).unwrap();
    }

    // Carol writes a later batch. Reading Carol's batch triggers a directory error
    // in `open_batches` after Bob's 2 new MEKs were already inserted into `self.meks`.
    clock.advance(10);
    let ts2 = clock.now_ms();
    let carol_batch = Batch {
        type_: nsid::BATCH.into(),
        thread_id: thread_id.into(),
        items: vec![SealedMessageDef {
            message_id: "c1".into(),
            seq: None,
            timestamp: ts2,
            mek_id: Bytes(vec![3; 12]),
            sender_transport_pubkey: Bytes(tpub(3).to_vec()),
            signed_enc_message: Bytes(vec![4; 64]),
            sequencer_receipt: None,
            redaction: None,
        }],
        created_at: "2026-01-01T00:00:00Z".into(),
    };
    block_on(net.threads(CAROL).append_batch(&carol_batch)).unwrap();

    let meks_before = alice.cached_meks(thread_id).len();
    saves.store(0, Ordering::SeqCst);
    let err = block_on(alice.load_thread(thread_id, TimeRange::ALL)).unwrap_err();
    assert!(matches!(err, labyrinth::Error::Backend(_)));
    assert_eq!(alice.cached_meks(thread_id).len(), meks_before + 2);
    assert_eq!(
        saves.load(Ordering::SeqCst),
        2,
        "each newly retained MEK must be checkpointed before the later failing batch fetch"
    );
}

#[test]
fn mek_checkpoint_rolls_back_on_fail_once_sink_and_retries_cleanly() {
    let net = MemoryBackend::new();
    let clock = TestClock::default();
    let thread_id = "thread-fail-once-sink";

    let events: EventLog = Arc::new(Mutex::new(Vec::new()));
    let fail_next = Arc::new(AtomicBool::new(false));
    let attempts = Arc::new(AtomicUsize::new(0));
    let saved: Arc<Mutex<Option<Vec<u8>>>> = Arc::new(Mutex::new(None));
    net.register_chat_device(A, tpub(1));
    let mut alice = block_on(Labyrinth::initialize(
        A,
        Box::new(signer(1)),
        Backends {
            mailbox: Box::new(net.mailbox(A)),
            threads: Box::new(RecordingThreadStore {
                inner: Box::new(net.threads(A)),
                events: events.clone(),
            }),
            directory: Box::new(net.directory()),
            publishers: vec![],
            clock: Box::new(clock.clone()),
        },
    ))
    .unwrap()
    .with_state_sink(Box::new(FailOnceStateSink {
        fail_next: fail_next.clone(),
        attempts: attempts.clone(),
        saved: saved.clone(),
        events: Some(events.clone()),
    }));
    let bob = init(&net, &clock, B, 2);
    let bob_initial_state = bob.export_state().unwrap();

    net.add_leaf(thread_id, A, tpub(1));
    net.add_leaf(thread_id, B, tpub(2));
    send_m_distinct_meks_from_bob(&net, &clock, &bob_initial_state, thread_id, 2);

    // Load 1: first MEK fails checkpoint and is rolled back from `self.meks` before
    // fetching key 2; second MEK succeeds and is durably persisted.
    fail_next.store(true, Ordering::SeqCst);
    attempts.store(0, Ordering::SeqCst);
    events.lock().unwrap().clear();
    *saved.lock().unwrap() = None;
    let first = block_on(alice.load_thread(thread_id, TimeRange::ALL)).unwrap();
    assert_eq!(first.undecryptable.len(), 1);
    assert!(matches!(
        first.undecryptable[0].error,
        labyrinth::Error::Backend(_)
    ));
    assert_eq!(first.messages.len(), 1);
    assert_eq!(
        alice.cached_meks(thread_id).len(),
        1,
        "failed checkpoint must roll back key 1 from self.meks"
    );
    assert_eq!(attempts.load(Ordering::SeqCst), 2);
    assert_eq!(
        *events.lock().unwrap(),
        vec!["fetch_mek", "save_state_err", "fetch_mek", "save_state_ok"],
        "first checkpoint attempt must occur before the second remote MEK fetch"
    );

    // Load 2 (retry): key 1 was rolled back so it is fetched, opened, and durably saved;
    // key 2 hits the in-memory cache with zero redundant writes.
    events.lock().unwrap().clear();
    let second = block_on(alice.load_thread(thread_id, TimeRange::ALL)).unwrap();
    assert!(second.undecryptable.is_empty());
    assert_eq!(second.messages.len(), 2);
    assert_eq!(alice.cached_meks(thread_id).len(), 2);
    assert_eq!(
        *events.lock().unwrap(),
        vec!["fetch_mek", "save_state_ok"],
        "retry must fetch and checkpoint only the rolled-back key"
    );
    assert_eq!(attempts.load(Ordering::SeqCst), 3);
    let persisted_bytes = saved
        .lock()
        .unwrap()
        .clone()
        .expect("retry must have written state bytes");
    let restored = block_on(Labyrinth::from_state(
        &persisted_bytes,
        A,
        Box::new(signer(1)),
        Backends {
            mailbox: Box::new(net.mailbox(A)),
            threads: Box::new(net.threads(A)),
            directory: Box::new(net.directory()),
            publishers: vec![],
            clock: Box::new(clock.clone()),
        },
    ))
    .unwrap();
    assert_eq!(
        restored.cached_meks(thread_id).len(),
        2,
        "persisted state from retry must contain both opened MEKs"
    );

    // Load 3: clean third load must perform zero redundant fetches or writes.
    events.lock().unwrap().clear();
    let third = block_on(alice.load_thread(thread_id, TimeRange::ALL)).unwrap();
    assert!(third.undecryptable.is_empty());
    assert_eq!(third.messages.len(), 2);
    assert!(events.lock().unwrap().is_empty());
    assert_eq!(
        attempts.load(Ordering::SeqCst),
        3,
        "clean third load must perform zero redundant state writes"
    );
}

#[test]
fn mek_checkpoint_persists_before_cancelled_load_and_clean_retry_skips_write() {
    const CAROL: &str = "did:plc:carol";
    let net = MemoryBackend::new();
    net.enable_server_order();
    let clock = TestClock::default();
    let seq_sk = SigningKey::from_bytes((&[0x88u8; 32]).into()).unwrap();
    let thread_id = "thread-cancelled-load-checkpoint";

    net.set_sequencer_receipt_key(
        thread_id,
        SequencerReceiptKey {
            did: SEQUENCER.to_owned(),
            public_key_sec1: seq_sk
                .verifying_key()
                .to_sec1_point(true)
                .as_bytes()
                .to_vec(),
        },
    );

    let stall = Arc::new(AtomicBool::new(false));
    let fail_next = Arc::new(AtomicBool::new(false));
    let attempts = Arc::new(AtomicUsize::new(0));
    let saved: Arc<Mutex<Option<Vec<u8>>>> = Arc::new(Mutex::new(None));
    net.register_chat_device(A, tpub(1));
    let mut alice = block_on(Labyrinth::initialize(
        A,
        Box::new(signer(1)),
        Backends {
            mailbox: Box::new(net.mailbox(A)),
            threads: Box::new(net.threads(A)),
            directory: Box::new(PendingLeavesForDidDirectory {
                inner: Box::new(net.directory()),
                stall_did: CAROL.to_owned(),
                stall: stall.clone(),
            }),
            publishers: vec![],
            clock: Box::new(clock.clone()),
        },
    ))
    .unwrap()
    .with_state_sink(Box::new(FailOnceStateSink {
        fail_next,
        attempts: attempts.clone(),
        saved: saved.clone(),
        events: None,
    }));
    let bob = init(&net, &clock, B, 2);
    let bob_initial_state = bob.export_state().unwrap();
    let _carol = init(&net, &clock, CAROL, 3);

    net.add_leaf(thread_id, A, tpub(1));
    net.add_leaf(thread_id, B, tpub(2));
    net.add_leaf(thread_id, CAROL, tpub(3));

    // Latch receipt_trust with an initial committed message from Alice so the
    // cancelled-load pass measures only the deferred MEK checkpoint.
    clock.advance(10);
    let ts0 = clock.now_ms();
    let seq0 = net.append_chat_entry(thread_id);
    let r0 = make_receipt(
        &seq_sk, thread_id, A, 1, "a0", seq0, ts0, &[8u8; 32], b"init",
    );
    let roster_a = block_on(alice.resolve_roster(&[A, B])).unwrap();
    block_on(
        alice.archive_outgoing_committed(thread_id, &roster_a, "a0", ts0, &[8u8; 32], b"init", &r0),
    )
    .unwrap();
    block_on(alice.flush()).unwrap();
    let _ = block_on(alice.load_thread(thread_id, TimeRange::ALL)).unwrap();

    // Bob writes 2 batches with 2 distinct new MEKs for Alice.
    for i in 0..2usize {
        clock.advance(10);
        let ts = clock.now_ms();
        let seq = net.append_chat_entry(thread_id);
        let msg_id = format!("b-cancel-{i}");
        let body = format!("from-bob-cancel-{i}");
        let mut nonce = [6u8; 32];
        nonce[0] = i as u8;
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
        let mut bob_i = block_on(Labyrinth::from_state(
            &bob_initial_state,
            B,
            Box::new(signer(2)),
            Backends {
                mailbox: Box::new(net.mailbox(B)),
                threads: Box::new(net.threads(B)),
                directory: Box::new(net.directory()),
                publishers: vec![],
                clock: Box::new(clock.clone()),
            },
        ))
        .unwrap();
        let roster_b = block_on(bob_i.resolve_roster(&[A, B])).unwrap();
        block_on(bob_i.archive_outgoing_committed(
            thread_id,
            &roster_b,
            &msg_id,
            ts,
            &nonce,
            body.as_bytes(),
            &receipt,
        ))
        .unwrap();
        block_on(bob_i.flush()).unwrap();
    }

    // Carol writes a later batch with only an author-signed redaction (no MEK).
    // Stalling Carol's `member_device_keys` suspends `open_batches` AFTER Bob's
    // 2 MEKs have been inserted into `self.meks` and BEFORE the final checkpoint.
    clock.advance(10);
    let ts2 = clock.now_ms();
    let redaction = Redaction::sign(CAROL, thread_id, "c-redacted-1", &signer(3));
    let carol_batch = Batch {
        type_: nsid::BATCH.into(),
        thread_id: thread_id.into(),
        items: vec![SealedMessageDef {
            message_id: "c-redacted-1".into(),
            seq: None,
            timestamp: ts2,
            mek_id: Bytes(vec![0; 12]),
            sender_transport_pubkey: Bytes(tpub(3).to_vec()),
            signed_enc_message: Bytes(Vec::new()),
            sequencer_receipt: None,
            redaction: Some(labyrinth::records::RedactionDef::from_redaction(&redaction)),
        }],
        created_at: "2026-01-01T00:00:00Z".into(),
    };
    block_on(net.threads(CAROL).append_batch(&carol_batch)).unwrap();

    let meks_before = alice.cached_meks(thread_id).len();
    attempts.store(0, Ordering::SeqCst);
    *saved.lock().unwrap() = None;
    stall.store(true, Ordering::SeqCst);

    // Load 1: poll until stalled on Carol's batch, then drop the future.
    {
        let mut fut = std::pin::pin!(alice.load_thread(thread_id, TimeRange::ALL));
        let mut cx = Context::from_waker(noop_waker_ref());
        assert!(
            fut.as_mut().poll(&mut cx).is_pending(),
            "first load_thread must suspend on Carol's batch after inserting Bob's MEKs"
        );
    }
    assert_eq!(
        alice.cached_meks(thread_id).len(),
        meks_before + 2,
        "Bob's 2 MEKs must already be inserted into self.meks before cancellation"
    );
    assert_eq!(
        attempts.load(Ordering::SeqCst),
        2,
        "each retained MEK must already be durably checkpointed before Carol's stalled fetch"
    );
    let persisted_bytes = saved
        .lock()
        .unwrap()
        .clone()
        .expect("Bob's 2 MEKs must already be persisted before cancellation");
    let restored = block_on(Labyrinth::from_state(
        &persisted_bytes,
        A,
        Box::new(signer(1)),
        Backends {
            mailbox: Box::new(net.mailbox(A)),
            threads: Box::new(net.threads(A)),
            directory: Box::new(net.directory()),
            publishers: vec![],
            clock: Box::new(clock.clone()),
        },
    ))
    .unwrap();
    assert_eq!(
        restored.cached_meks(thread_id).len(),
        meks_before + 2,
        "persisted state before cancellation must already contain Bob's 2 opened MEKs"
    );

    // Load 2 (retry): all MEKs are already cached and durable (Carol's batch has no MEKs),
    // so retry succeeds with zero redundant writes.
    stall.store(false, Ordering::SeqCst);
    let second = block_on(alice.load_thread(thread_id, TimeRange::ALL)).unwrap();
    assert!(second.undecryptable.is_empty());
    assert_eq!(second.messages.len(), 3);
    assert_eq!(second.redacted.len(), 1);
    assert_eq!(
        attempts.load(Ordering::SeqCst),
        2,
        "retry after cancelled load must perform zero redundant writes"
    );

    // Load 3: clean third load must perform zero redundant writes.
    let third = block_on(alice.load_thread(thread_id, TimeRange::ALL)).unwrap();
    assert!(third.undecryptable.is_empty());
    assert_eq!(third.messages.len(), 3);
    assert_eq!(third.redacted.len(), 1);
    assert_eq!(
        attempts.load(Ordering::SeqCst),
        2,
        "clean third load must perform zero redundant state writes"
    );
}
