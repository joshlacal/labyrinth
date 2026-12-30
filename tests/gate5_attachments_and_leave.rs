//! Gate 5: Ciphertext-only Space attachments (`.staged` -> `.space`), in-place
//! author batch redaction preserving sibling `I13` receipts, and re-archive before leave.

use futures::executor::block_on;
use labyrinth::Error;
use labyrinth::attachment::AttachmentCiphertextMeta;
use labyrinth::client::{Backends, CompositeDirectory, Labyrinth, MessageSource, SystemClock};
use labyrinth::message::OriginalSenderArchiveAttestation;
use labyrinth::protocol::receipt::{
    SequencerReceiptPayload, compute_archive_commitment, expected_receipt_key_id,
    sign_sequencer_receipt,
};
use labyrinth::sign::{Ed25519Transport, TransportSigner as _};
use labyrinth::store::space::host::MemorySpaceHost;
use labyrinth::store::space::{SpaceMailboxStore, SpaceRef, SpaceThreadStore};
use labyrinth::store::{
    MailboxStore as _, MemberDeviceKey, MemoryBackend, SequencerReceiptKey, ThreadStore as _,
    TimeRange,
};
use p256::ecdsa::SigningKey;

const CONVO_ID: &str = "22222222-3333-4444-5555-666666666666";
const SEQUENCER_DID: &str = "did:web:mls.catbird.blue";
const ALICE_DID: &str = "did:plc:alicegate5";
const BOB_DID: &str = "did:plc:bobgate5";
const ALICE_DEV_ID: &str = "12121212-3434-5656-7878-909090909090";

fn transport(seed: u8) -> Ed25519Transport {
    Ed25519Transport(ed25519_dalek::SigningKey::from_bytes(&[seed; 32]))
}

fn sequencer_keys() -> (SigningKey, SequencerReceiptKey) {
    let sk = SigningKey::from_bytes((&[0x55u8; 32]).into()).expect("valid p256 sk");
    let pk_sec1 = sk.verifying_key().to_sec1_point(true).as_bytes().to_vec();
    (
        sk,
        SequencerReceiptKey {
            did: SEQUENCER_DID.to_owned(),
            public_key_sec1: pk_sec1,
        },
    )
}

fn make_client(
    did: &str,
    seed: u8,
    net: &MemoryBackend,
    host: &MemorySpaceHost,
    convo_space: &SpaceRef,
) -> Labyrinth {
    let t = transport(seed);
    net.set_chat_devices(did, vec![t.transport_public_key()]);
    net.set_member_device_keys(
        CONVO_ID,
        did,
        vec![MemberDeviceKey {
            key: t.transport_public_key(),
            joined_chat_seq: 1,
            removed_chat_seq: None,
            device_id: None,
        }],
    );
    let mb_space = SpaceRef::parse(&format!(
        "at:space/{did}/blue.catbird.partridge.mailbox/self"
    ))
    .unwrap();
    let mailbox = SpaceMailboxStore::new(host.client(did), mb_space, did.to_owned())
        .with_key_publisher(Box::new(net.pds_publisher(did)));
    let mut threads = SpaceThreadStore::new(host.client(did), did.to_owned());
    threads.register_thread_space(CONVO_ID, convo_space.clone());
    let directory =
        CompositeDirectory::new(Box::new(net.directory()), Box::new(net.ds_directory()));
    let backends = Backends {
        mailbox: Box::new(mailbox),
        threads: Box::new(threads),
        directory: Box::new(directory),
        publishers: vec![Box::new(net.ds_publisher(did))],
        clock: Box::new(SystemClock),
    };
    block_on(Labyrinth::initialize(did, Box::new(t), backends)).expect("init")
}

#[test]
fn gate5_attachments_redact_siblings_intact_and_rearchive_before_leave() {
    let net = MemoryBackend::new();
    let host = MemorySpaceHost::new();
    let (seq_sk, seq_rk) = sequencer_keys();
    net.set_sequencer_receipt_key(CONVO_ID, seq_rk);

    let convo_space = SpaceRef::parse(&format!(
        "at:space/{SEQUENCER_DID}/blue.catbird.partridge.conversation/{CONVO_ID}"
    ))
    .unwrap();
    // Grant Alice and Bob Space read membership on the reference host.
    host.grant_space_member(&convo_space, ALICE_DID);
    host.grant_space_member(&convo_space, BOB_DID);

    let mut alice = make_client(ALICE_DID, 1, &net, &host, &convo_space);
    let mut bob = make_client(BOB_DID, 2, &net, &host, &convo_space);

    // 1. Attachment upload -> `.staged` -> `attachmentManifest` commit promotes to `.space`.
    let mut alice_threads = SpaceThreadStore::new(host.client(ALICE_DID), ALICE_DID.to_owned());
    alice_threads.register_thread_space(CONVO_ID, convo_space.clone());
    let mut bob_threads = SpaceThreadStore::new(host.client(BOB_DID), BOB_DID.to_owned());
    bob_threads.register_thread_space(CONVO_ID, convo_space.clone());

    let encrypted_blob = b"aes-256-gcm-opaque-attachment-ciphertext-bytes";
    let meta = AttachmentCiphertextMeta::from_ciphertext(
        encrypted_blob,
        Some("application/octet-stream".into()),
    )
    .unwrap();
    let manifest_rkey = block_on(alice_threads.upload_and_commit_attachment(
        CONVO_ID,
        encrypted_blob,
        &meta,
        "2026-10-31T12:00:00.000Z",
    ))
    .expect("upload + commit attachmentManifest");

    // Public `com.atproto.sync.getBlob` MUST fail (blob promoted to `.space`, not public!).
    let manifest =
        block_on(bob_threads.get_attachment_manifest(CONVO_ID, ALICE_DID, &manifest_rkey))
            .unwrap()
            .expect("manifest readable in Space");
    assert!(
        host.public_sync_get_blob(ALICE_DID, manifest.blob.cid_link())
            .is_err(),
        "promoted .space blob must return 404 on public sync.getBlob"
    );

    // Space member Bob fetches & verifies SHA-256 via `com.atproto.space.getBlob`.
    let fetched =
        block_on(bob_threads.get_attachment_verified(CONVO_ID, ALICE_DID, &manifest_rkey))
            .expect("space.getBlob + sha256 verified");
    assert_eq!(fetched, encrypted_blob);

    // 2. Multi-item batch with 3 `I13`-receipted messages (seq 10, 11, 12); unsend middle item!
    let roster = block_on(alice.resolve_roster(&[ALICE_DID, BOB_DID])).unwrap();
    for (seq, msg_id, body) in [
        (10u64, "m-10", b"first message".as_slice()),
        (11u64, "m-11", b"middle message to unsend".as_slice()),
        (12u64, "m-12", b"third message".as_slice()),
    ] {
        let nonce = [seq as u8; 32];
        let commitment = compute_archive_commitment(&nonce, body);
        let rp = SequencerReceiptPayload {
            sequencer_did: SEQUENCER_DID.to_owned(),
            conversation_id: CONVO_ID.to_owned(),
            group_id: vec![0x44u8; 32],
            epoch: 1,
            sender_device_did_url: format!("{ALICE_DID}#{ALICE_DEV_ID}"),
            entry_id: format!("00000000-0000-0000-0000-{seq:012}"),
            archive_commitment: commitment,
            seq,
            issued_at_ms: 1_791_181_720_000 + seq as i64,
        };
        let receipt =
            sign_sequencer_receipt(&seq_sk, &expected_receipt_key_id(SEQUENCER_DID), &rp).unwrap();
        block_on(alice.archive_outgoing_committed(
            CONVO_ID,
            &roster,
            msg_id,
            1_791_181_720_000 + seq,
            &nonce,
            body,
            &labyrinth::message::ArchivedReceipt::new(
                receipt.clone(),
                OriginalSenderArchiveAttestation::sign(
                    ALICE_DID.to_owned(),
                    ALICE_DEV_ID.to_owned(),
                    CONVO_ID,
                    msg_id,
                    &commitment,
                    &transport(1),
                ),
            ),
        ))
        .unwrap();
    }
    let flushed = block_on(alice.flush()).unwrap();
    assert_eq!(flushed.len(), 1);
    assert_eq!(flushed[0].count, 3);

    // Alice unsends middle item `m-11`: creates one immutable message-scoped redaction,
    // preserving `m-10` and `m-12` plus every original receipt.
    let redacted_count = block_on(alice.unsend(CONVO_ID, "m-11")).expect("unsend m-11");
    assert_eq!(redacted_count, 1);

    let bob_view =
        block_on(bob.load_thread(CONVO_ID, TimeRange::ALL)).expect("bob load after unsend");
    assert_eq!(bob_view.messages.len(), 2);
    assert_eq!(bob_view.messages[0].message_id, "m-10");
    assert_eq!(bob_view.messages[0].frame, b"first message");
    assert_eq!(bob_view.messages[1].message_id, "m-12");
    assert_eq!(bob_view.messages[1].frame, b"third message");
    assert_eq!(bob_view.redacted.len(), 1);
    assert_eq!(bob_view.redacted[0].message_id, "m-11");
    assert_eq!(bob_view.redacted[0].sender, ALICE_DID);
    assert!(bob_view.undecryptable.is_empty());

    // 3. Alice leaves conversation: readable messages and attachments reach
    // Alice's personal mailbox. Nothing in the conversation Space is deleted:
    // her batch, MEK and attachment manifest may be the only copies remaining
    // members can restore from (G11).
    let leave_report =
        block_on(alice.rearchive_before_leave(CONVO_ID)).expect("rearchive_before_leave");
    assert_eq!(leave_report.messages_archived, 2);
    assert_eq!(leave_report.attachments_archived, 1);
    for collection in [
        labyrinth::records::nsid::BATCH,
        labyrinth::records::nsid::MEK,
        labyrinth::records::nsid::ATTACHMENT_MANIFEST,
        labyrinth::records::nsid::AUTHOR_REDACTION,
    ] {
        assert_eq!(
            host.record_count(&convo_space, ALICE_DID, Some(collection)),
            1,
            "leave must retain the leaver's {collection} records"
        );
    }
    assert_eq!(
        block_on(bob_threads.get_attachment_verified(CONVO_ID, ALICE_DID, &manifest_rkey))
            .expect("remaining member still reads the leaver's attachment"),
        encrypted_blob
    );

    // Revoke Alice's read membership on the conversation Space and confirm she still reads
    // both messages AND the re-archived attachment from her personal mailbox Space!
    host.revoke_space_member(&convo_space, ALICE_DID);
    let alice_after_leave =
        block_on(alice.load_thread(CONVO_ID, TimeRange::ALL)).expect("alice load after leave");
    assert!(!alice_after_leave.space_readable);
    assert_eq!(alice_after_leave.messages.len(), 2);
    assert!(
        alice_after_leave
            .messages
            .iter()
            .all(|m| m.source == MessageSource::Owner)
    );

    let alice_mb_space = SpaceRef::parse(&format!(
        "at:space/{ALICE_DID}/blue.catbird.partridge.mailbox/self"
    ))
    .unwrap();
    let alice_mb =
        SpaceMailboxStore::new(host.client(ALICE_DID), alice_mb_space, ALICE_DID.to_owned());
    let rearchived_att = block_on(alice_mb.get_owner_attachment_verified(&manifest_rkey))
        .expect("rearchived attachment in personal mailbox Space");
    assert_eq!(rearchived_att, encrypted_blob);

    // Tampering with the blob bytes in the host is caught by SHA-256 verification.
    host.tamper_blob(
        ALICE_DID,
        &leave_report.rearchived_blob_cids[0],
        b"corrupted",
    );
    assert_eq!(
        block_on(alice_mb.get_owner_attachment_verified(&manifest_rkey)).unwrap_err(),
        Error::Decrypt
    );
}

#[test]
fn concurrent_unsends_are_independent_and_cleanup_retains_durable_redactions() {
    use std::sync::{Arc, Barrier};

    use labyrinth::deletion::Redaction;

    let net = MemoryBackend::new();
    let host = MemorySpaceHost::new();
    let convo_space = SpaceRef::parse(&format!(
        "at:space/{SEQUENCER_DID}/blue.catbird.partridge.conversation/{CONVO_ID}"
    ))
    .unwrap();
    host.grant_space_member(&convo_space, ALICE_DID);
    host.grant_space_member(&convo_space, BOB_DID);
    let mut alice = make_client(ALICE_DID, 1, &net, &host, &convo_space);
    let mut bob = make_client(BOB_DID, 2, &net, &host, &convo_space);
    let roster = block_on(alice.resolve_roster(&[ALICE_DID, BOB_DID])).unwrap();
    for (id, timestamp) in [("race-a", 10), ("race-b", 20), ("kept", 30)] {
        block_on(alice.archive_outgoing(CONVO_ID, &roster, id, timestamp, id.as_bytes())).unwrap();
    }
    block_on(alice.flush()).unwrap();

    let barrier = Arc::new(Barrier::new(2));
    let redact = |message_id: &'static str, host: MemorySpaceHost, barrier: Arc<Barrier>| {
        let space = convo_space.clone();
        std::thread::spawn(move || {
            let mut store = SpaceThreadStore::new(host.client(ALICE_DID), ALICE_DID.to_owned());
            store.register_thread_space(CONVO_ID, space);
            let redaction = Redaction::sign(ALICE_DID, CONVO_ID, message_id, &transport(1));
            barrier.wait();
            block_on(store.redact_item(CONVO_ID, message_id, &redaction)).unwrap();
        })
    };
    let first = redact("race-a", host.clone(), barrier.clone());
    let second = redact("race-b", host.clone(), barrier);
    first.join().unwrap();
    second.join().unwrap();

    let after_race = block_on(bob.load_thread(CONVO_ID, TimeRange::ALL)).unwrap();
    assert_eq!(
        after_race
            .messages
            .iter()
            .map(|message| message.message_id.as_str())
            .collect::<Vec<_>>(),
        ["kept"]
    );
    assert_eq!(
        after_race
            .redacted
            .iter()
            .map(|message| message.message_id.as_str())
            .collect::<std::collections::BTreeSet<_>>(),
        ["race-a", "race-b"].into_iter().collect()
    );

    // Account cleanup removes ciphertext batches, but never the separate
    // immutable author-redaction records.
    let mut cleanup = SpaceThreadStore::new(host.client(ALICE_DID), ALICE_DID.to_owned());
    cleanup.register_thread_space(CONVO_ID, convo_space);
    block_on(cleanup.clear_records(CONVO_ID)).unwrap();
    let after_cleanup = block_on(bob.load_thread(CONVO_ID, TimeRange::ALL)).unwrap();
    assert!(after_cleanup.messages.is_empty());
    assert_eq!(
        after_cleanup
            .redacted
            .iter()
            .map(|message| message.message_id.as_str())
            .collect::<std::collections::BTreeSet<_>>(),
        ["race-a", "race-b"].into_iter().collect()
    );
}

/// G10: a member owner-archived Alice's messages (an earlier kick rescue)
/// before Alice unsent one. Once that member leaves and can read only its own
/// mailbox, the unsent message must stay hidden.
#[test]
fn leave_tombstones_owner_copies_of_messages_unsent_in_the_space() {
    let net = MemoryBackend::new();
    let host = MemorySpaceHost::new();
    let (seq_sk, seq_rk) = sequencer_keys();
    net.set_sequencer_receipt_key(CONVO_ID, seq_rk);
    let convo_space = SpaceRef::parse(&format!(
        "at:space/{SEQUENCER_DID}/blue.catbird.partridge.conversation/{CONVO_ID}"
    ))
    .unwrap();
    host.grant_space_member(&convo_space, ALICE_DID);
    host.grant_space_member(&convo_space, BOB_DID);
    let mut alice = make_client(ALICE_DID, 1, &net, &host, &convo_space);
    let mut bob = make_client(BOB_DID, 2, &net, &host, &convo_space);

    let roster = block_on(alice.resolve_roster(&[ALICE_DID, BOB_DID])).unwrap();
    let mut sent = Vec::new();
    for (seq, message_id) in [(20u64, "kept"), (21u64, "unsent")] {
        let nonce = [seq as u8; 32];
        let commitment = compute_archive_commitment(&nonce, message_id.as_bytes());
        let payload = SequencerReceiptPayload {
            sequencer_did: SEQUENCER_DID.to_owned(),
            conversation_id: CONVO_ID.to_owned(),
            group_id: vec![0x44u8; 32],
            epoch: 1,
            sender_device_did_url: format!("{ALICE_DID}#{ALICE_DEV_ID}"),
            entry_id: format!("00000000-0000-0000-0000-{seq:012}"),
            archive_commitment: commitment,
            seq,
            issued_at_ms: 1_791_181_720_000 + seq as i64,
        };
        let receipt = labyrinth::message::ArchivedReceipt::new(
            sign_sequencer_receipt(&seq_sk, &expected_receipt_key_id(SEQUENCER_DID), &payload)
                .unwrap(),
            OriginalSenderArchiveAttestation::sign(
                ALICE_DID.to_owned(),
                ALICE_DEV_ID.to_owned(),
                CONVO_ID,
                message_id,
                &commitment,
                &transport(1),
            ),
        );
        let timestamp = 1_791_181_720_000 + seq;
        block_on(alice.archive_outgoing_committed(
            CONVO_ID,
            &roster,
            message_id,
            timestamp,
            &nonce,
            message_id.as_bytes(),
            &receipt,
        ))
        .unwrap();
        sent.push((message_id, timestamp, nonce, receipt));
    }
    block_on(alice.flush()).unwrap();
    for (message_id, timestamp, nonce, receipt) in &sent {
        block_on(bob.archive_owner_committed(
            CONVO_ID,
            message_id,
            *timestamp,
            nonce,
            message_id.as_bytes(),
            receipt,
        ))
        .unwrap();
    }
    block_on(bob.flush_owner(CONVO_ID)).unwrap();
    assert_eq!(block_on(alice.unsend(CONVO_ID, "unsent")).unwrap(), 1);

    block_on(bob.rearchive_before_leave(CONVO_ID)).expect("bob leaves");
    host.revoke_space_member(&convo_space, BOB_DID);
    let ids = |h: labyrinth::client::ThreadHistory| {
        assert!(h.undecryptable.is_empty(), "{:?}", h.undecryptable);
        h.messages
            .into_iter()
            .map(|m| m.message_id)
            .collect::<Vec<_>>()
    };
    let after_leave = block_on(bob.load_thread(CONVO_ID, TimeRange::ALL)).unwrap();
    assert!(!after_leave.space_readable);
    assert_eq!(ids(after_leave), ["kept"]);
    assert_eq!(
        ids(block_on(bob.load_owner_thread(CONVO_ID)).unwrap()),
        ["kept"]
    );
}

#[derive(Clone)]
struct CountingFlakySpaceRpc {
    inner: labyrinth::store::space::host::SpaceClient,
    upload_calls: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    get_blob_calls: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    fail_on_upload_call: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

impl CountingFlakySpaceRpc {
    fn new(inner: labyrinth::store::space::host::SpaceClient) -> Self {
        Self {
            inner,
            upload_calls: std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            get_blob_calls: std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            fail_on_upload_call: std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        }
    }

    fn upload_count(&self) -> usize {
        self.upload_calls.load(std::sync::atomic::Ordering::SeqCst)
    }

    fn get_blob_count(&self) -> usize {
        self.get_blob_calls
            .load(std::sync::atomic::Ordering::SeqCst)
    }

    fn fail_upload_number(&self, n: usize) {
        self.fail_on_upload_call
            .store(n, std::sync::atomic::Ordering::SeqCst);
    }
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl labyrinth::store::space::SpaceRpc for CountingFlakySpaceRpc {
    async fn query(
        &self,
        nsid: &str,
        params: &[(&str, String)],
    ) -> core::result::Result<Vec<u8>, labyrinth::store::space::SpaceError> {
        self.inner.query(nsid, params).await
    }

    async fn query_with_headers(
        &self,
        nsid: &str,
        params: &[(&str, String)],
        headers: &[(String, String)],
    ) -> core::result::Result<(Vec<(String, String)>, Vec<u8>), labyrinth::store::space::SpaceError>
    {
        self.inner.query_with_headers(nsid, params, headers).await
    }

    async fn procedure(
        &self,
        nsid: &str,
        payload: &[u8],
    ) -> core::result::Result<Vec<u8>, labyrinth::store::space::SpaceError> {
        self.inner.procedure(nsid, payload).await
    }

    async fn upload_blob(
        &self,
        bytes: &[u8],
        mime_type: &str,
    ) -> core::result::Result<String, labyrinth::store::space::SpaceError> {
        let call = self
            .upload_calls
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
            + 1;
        if self
            .fail_on_upload_call
            .load(std::sync::atomic::Ordering::SeqCst)
            == call
        {
            return Err(labyrinth::store::space::SpaceError::named(
                503,
                "ServiceUnavailable",
                "simulated mid-loop upload drop",
            ));
        }
        self.inner.upload_blob(bytes, mime_type).await
    }

    async fn get_blob(
        &self,
        space: &str,
        did: &str,
        cid: &str,
    ) -> core::result::Result<Vec<u8>, labyrinth::store::space::SpaceError> {
        self.get_blob_calls
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.inner.get_blob(space, did, cid).await
    }

    async fn host_kem_did_key(
        &self,
        space: &str,
    ) -> core::result::Result<Option<String>, labyrinth::store::space::SpaceError> {
        self.inner.host_kem_did_key(space).await
    }

    fn authenticates_responses(&self) -> bool {
        self.inner.authenticates_responses()
    }

    fn guarantees_descending_rkey_order(&self) -> bool {
        self.inner.guarantees_descending_rkey_order()
    }
}

#[test]
fn leave_archives_own_and_peer_attachments_and_recovers_from_interrupted_upload() {
    let net = MemoryBackend::new();
    let host = MemorySpaceHost::new();
    let convo_space = SpaceRef::parse(&format!(
        "at:space/{SEQUENCER_DID}/blue.catbird.partridge.conversation/{CONVO_ID}"
    ))
    .unwrap();
    host.grant_space_member(&convo_space, ALICE_DID);
    host.grant_space_member(&convo_space, BOB_DID);

    let t_alice = transport(1);
    net.set_chat_devices(ALICE_DID, vec![t_alice.transport_public_key()]);
    net.set_member_device_keys(
        CONVO_ID,
        ALICE_DID,
        vec![MemberDeviceKey {
            key: t_alice.transport_public_key(),
            joined_chat_seq: 1,
            removed_chat_seq: None,
            device_id: None,
        }],
    );
    let alice_mb_space = SpaceRef::parse(&format!(
        "at:space/{ALICE_DID}/blue.catbird.partridge.mailbox/self"
    ))
    .unwrap();
    let mb_rpc = CountingFlakySpaceRpc::new(host.client(ALICE_DID));
    let thread_rpc = CountingFlakySpaceRpc::new(host.client(ALICE_DID));
    let alice_mb_store = SpaceMailboxStore::new(
        std::sync::Arc::new(mb_rpc.clone())
            as std::sync::Arc<dyn labyrinth::store::space::SpaceRpc>,
        alice_mb_space.clone(),
        ALICE_DID.to_owned(),
    )
    .with_key_publisher(Box::new(net.pds_publisher(ALICE_DID)));
    let mut alice_threads_store = SpaceThreadStore::new(
        std::sync::Arc::new(thread_rpc.clone())
            as std::sync::Arc<dyn labyrinth::store::space::SpaceRpc>,
        ALICE_DID.to_owned(),
    );
    alice_threads_store.register_thread_space(CONVO_ID, convo_space.clone());
    let alice_dir =
        CompositeDirectory::new(Box::new(net.directory()), Box::new(net.ds_directory()));
    let mut alice = block_on(Labyrinth::initialize(
        ALICE_DID,
        Box::new(t_alice),
        Backends {
            mailbox: Box::new(alice_mb_store),
            threads: Box::new(alice_threads_store),
            directory: Box::new(alice_dir),
            publishers: vec![Box::new(net.ds_publisher(ALICE_DID))],
            clock: Box::new(SystemClock),
        },
    ))
    .expect("init alice");
    let mut bob = make_client(BOB_DID, 2, &net, &host, &convo_space);

    let roster = block_on(alice.resolve_roster(&[ALICE_DID, BOB_DID])).unwrap();
    block_on(alice.archive_outgoing(CONVO_ID, &roster, "m-a", 10, b"alice msg")).unwrap();
    block_on(alice.flush()).unwrap();
    let bob_roster = block_on(bob.resolve_roster(&[ALICE_DID, BOB_DID])).unwrap();
    block_on(bob.archive_outgoing(CONVO_ID, &bob_roster, "m-b", 20, b"bob msg")).unwrap();
    block_on(bob.flush()).unwrap();

    // Both Alice and Bob upload encrypted attachments to the conversation Space.
    let mut alice_threads = SpaceThreadStore::new(host.client(ALICE_DID), ALICE_DID.to_owned());
    alice_threads.register_thread_space(CONVO_ID, convo_space.clone());
    let mut bob_threads = SpaceThreadStore::new(host.client(BOB_DID), BOB_DID.to_owned());
    bob_threads.register_thread_space(CONVO_ID, convo_space.clone());

    let alice_blob = b"alice-self-authored-encrypted-photo-ciphertext";
    let alice_meta =
        AttachmentCiphertextMeta::from_ciphertext(alice_blob, Some("image/jpeg".into())).unwrap();
    let alice_rkey = block_on(alice_threads.upload_and_commit_attachment(
        CONVO_ID,
        alice_blob,
        &alice_meta,
        "2026-10-31T12:00:00.000Z",
    ))
    .unwrap();

    let bob_blob = b"bob-peer-authored-encrypted-video-ciphertext-bytes";
    let bob_meta =
        AttachmentCiphertextMeta::from_ciphertext(bob_blob, Some("video/mp4".into())).unwrap();
    let bob_rkey = block_on(bob_threads.upload_and_commit_attachment(
        CONVO_ID,
        bob_blob,
        &bob_meta,
        "2026-10-31T12:01:00.000Z",
    ))
    .unwrap();

    // Multi-writer listing discovers both manifests.
    let listed = block_on(alice_threads.list_attachment_manifests(CONVO_ID)).unwrap();
    assert_eq!(listed.len(), 2);
    assert!(
        listed
            .iter()
            .any(|(author, rkey, _)| author == ALICE_DID && rkey == &alice_rkey)
    );
    assert!(
        listed
            .iter()
            .any(|(author, rkey, _)| author == BOB_DID && rkey == &bob_rkey)
    );

    // Simulate a network drop on the 2nd attachment upload partway through leave archiving.
    mb_rpc.fail_upload_number(2);
    let err = block_on(alice.rearchive_before_leave(CONVO_ID)).unwrap_err();
    assert!(
        matches!(err, Error::Backend(_)),
        "expected transient backend error on simulated upload drop, got {err:?}"
    );
    assert_eq!(mb_rpc.upload_count(), 2);
    assert_eq!(
        host.record_count(
            &alice_mb_space,
            ALICE_DID,
            Some(labyrinth::records::nsid::ATTACHMENT_MANIFEST)
        ),
        1,
        "first attachment manifest should already be committed before the 2nd upload fails"
    );

    // Clear the transient drop and retry leave archiving: must skip the 1st blob and upload only the 2nd.
    mb_rpc.fail_upload_number(0);
    let get_blobs_before_retry = thread_rpc.get_blob_count();
    let retry_report =
        block_on(alice.rearchive_before_leave(CONVO_ID)).expect("retry rearchive_before_leave");
    assert_eq!(retry_report.messages_archived, 0);
    assert_eq!(retry_report.attachments_archived, 1);
    assert_eq!(retry_report.rearchived_blob_cids.len(), 1);
    assert_eq!(
        mb_rpc.upload_count(),
        3,
        "retry must upload only the missing attachment without re-uploading the committed one"
    );
    assert_eq!(
        thread_rpc.get_blob_count() - get_blobs_before_retry,
        1,
        "retry must skip downloading the already archived attachment"
    );

    // A full second call to rearchive_before_leave is a complete no-op with zero blob uploads/downloads.
    let uploads_before_noop = mb_rpc.upload_count();
    let downloads_before_noop = thread_rpc.get_blob_count();
    let noop_report =
        block_on(alice.rearchive_before_leave(CONVO_ID)).expect("idempotent second leave call");
    assert_eq!(noop_report.messages_archived, 0);
    assert_eq!(noop_report.attachments_archived, 0);
    assert!(noop_report.rearchived_blob_cids.is_empty());
    assert_eq!(mb_rpc.upload_count(), uploads_before_noop);
    assert_eq!(thread_rpc.get_blob_count(), downloads_before_noop);

    // Leave must never delete records from the conversation Space.
    assert_eq!(
        host.record_count(
            &convo_space,
            ALICE_DID,
            Some(labyrinth::records::nsid::ATTACHMENT_MANIFEST)
        ),
        1
    );
    assert_eq!(
        host.record_count(
            &convo_space,
            BOB_DID,
            Some(labyrinth::records::nsid::ATTACHMENT_MANIFEST)
        ),
        1
    );

    // Revoke Alice's conversation Space read access and verify both own and peer attachments
    // remain readable and SHA-256-verified from Alice's personal mailbox Space.
    host.revoke_space_member(&convo_space, ALICE_DID);
    assert_eq!(
        block_on(alice_threads.get_attachment_verified(CONVO_ID, BOB_DID, &bob_rkey)).unwrap_err(),
        Error::Forbidden
    );
    let alice_mb =
        SpaceMailboxStore::new(host.client(ALICE_DID), alice_mb_space, ALICE_DID.to_owned());
    assert_eq!(
        block_on(alice_mb.get_owner_attachment_verified(&alice_rkey))
            .expect("own attachment in personal mailbox"),
        alice_blob
    );
    assert_eq!(
        block_on(alice_mb.get_owner_attachment_verified(&bob_rkey))
            .expect("peer attachment in personal mailbox"),
        bob_blob
    );
}

#[test]
fn owner_attachment_conflicts_fail_closed_on_space_and_memory_mailboxes() {
    // --- 1. SpaceMailboxStore + SpaceThreadStore ---
    let net = MemoryBackend::new();
    let host = MemorySpaceHost::new();
    let convo_space = SpaceRef::parse(&format!(
        "at:space/{SEQUENCER_DID}/blue.catbird.partridge.conversation/{CONVO_ID}"
    ))
    .unwrap();
    host.grant_space_member(&convo_space, ALICE_DID);
    host.grant_space_member(&convo_space, BOB_DID);

    let mut alice = make_client(ALICE_DID, 1, &net, &host, &convo_space);
    let _bob = make_client(BOB_DID, 2, &net, &host, &convo_space);

    let mut bob_threads = SpaceThreadStore::new(host.client(BOB_DID), BOB_DID.to_owned());
    bob_threads.register_thread_space(CONVO_ID, convo_space.clone());
    let bob_blob = b"peer-ciphertext-exact-16";
    let bob_meta = AttachmentCiphertextMeta::from_ciphertext(bob_blob, None).unwrap();
    let bob_rkey = block_on(bob_threads.upload_and_commit_attachment(
        CONVO_ID,
        bob_blob,
        &bob_meta,
        "2026-10-31T12:00:00.000Z",
    ))
    .unwrap();

    let alice_mb_space = SpaceRef::parse(&format!(
        "at:space/{ALICE_DID}/blue.catbird.partridge.mailbox/self"
    ))
    .unwrap();
    let alice_mb =
        SpaceMailboxStore::new(host.client(ALICE_DID), alice_mb_space, ALICE_DID.to_owned());

    // Pre-seed Alice's personal mailbox with a conflicting manifest (same size, different sha256) at `bob_rkey`.
    let conflicting_same_size = b"DIFF-ciphertext-exact-16";
    assert_eq!(conflicting_same_size.len(), bob_blob.len());
    let conflicting_meta =
        AttachmentCiphertextMeta::from_ciphertext(conflicting_same_size, None).unwrap();
    block_on(alice_mb.upload_and_commit_owner_attachment(
        &bob_rkey,
        conflicting_same_size,
        &conflicting_meta,
        "2026-10-31T12:00:00.000Z",
    ))
    .expect("seed conflicting owner attachment");

    // Direct duplicate write on SpaceMailboxStore returns Error::Conflict.
    assert_eq!(
        block_on(alice_mb.upload_and_commit_owner_attachment(
            &bob_rkey,
            conflicting_same_size,
            &conflicting_meta,
            "2026-10-31T12:00:00.000Z",
        ))
        .unwrap_err(),
        Error::Conflict
    );

    // rearchive_before_leave must fail closed with Error::Conflict on sha256 mismatch.
    assert_eq!(
        block_on(alice.rearchive_before_leave(CONVO_ID)).unwrap_err(),
        Error::Conflict
    );

    // --- 2. MemoryMailbox + MemoryThreads ---
    let mem = MemoryBackend::new();
    let make_mem_client = |did: &str, seed: u8| {
        let t = transport(seed);
        mem.set_chat_devices(did, vec![t.transport_public_key()]);
        let backends = Backends {
            mailbox: Box::new(mem.mailbox(did)),
            threads: Box::new(mem.threads(did)),
            directory: Box::new(mem.directory()),
            publishers: vec![Box::new(mem.ds_publisher(did))],
            clock: Box::new(SystemClock),
        };
        block_on(Labyrinth::initialize(did, Box::new(t), backends)).expect("init mem client")
    };
    let mut mem_alice = make_mem_client(ALICE_DID, 3);
    let _mem_bob = make_mem_client(BOB_DID, 4);

    let mem_alice_threads = mem.threads(ALICE_DID);
    let mem_bob_threads = mem.threads(BOB_DID);
    let mem_alice_mb = mem.mailbox(ALICE_DID);

    let own_blob = b"memory-alice-own-blob";
    let own_meta = AttachmentCiphertextMeta::from_ciphertext(own_blob, None).unwrap();
    let own_rkey = block_on(mem_alice_threads.upload_and_commit_attachment(
        CONVO_ID,
        own_blob,
        &own_meta,
        "2026-10-31T12:00:00.000Z",
    ))
    .unwrap();

    let peer_blob = b"memory-bob-peer-blob-payload";
    let peer_meta = AttachmentCiphertextMeta::from_ciphertext(peer_blob, None).unwrap();
    let peer_rkey = block_on(mem_bob_threads.upload_and_commit_attachment(
        CONVO_ID,
        peer_blob,
        &peer_meta,
        "2026-10-31T12:01:00.000Z",
    ))
    .unwrap();

    // First leave archives both own and peer attachments; second leave is idempotent.
    let first = block_on(mem_alice.rearchive_before_leave(CONVO_ID)).unwrap();
    assert_eq!(first.attachments_archived, 2);
    assert_eq!(
        block_on(mem_alice_mb.get_owner_attachment_verified(&own_rkey)).unwrap(),
        own_blob
    );
    assert_eq!(
        block_on(mem_alice_mb.get_owner_attachment_verified(&peer_rkey)).unwrap(),
        peer_blob
    );
    let second = block_on(mem_alice.rearchive_before_leave(CONVO_ID)).unwrap();
    assert_eq!(second.attachments_archived, 0);
    assert!(second.rearchived_blob_cids.is_empty());

    // Direct duplicate upload on MemoryMailbox must return Error::Conflict instead of overwriting.
    assert_eq!(
        block_on(mem_alice_mb.upload_and_commit_owner_attachment(
            &own_rkey,
            own_blob,
            &own_meta,
            "2026-10-31T12:00:00.000Z",
        ))
        .unwrap_err(),
        Error::Conflict
    );

    // Pre-existing mismatched ciphertextSize at a new peer attachment rkey fails closed with Error::Conflict.
    let peer2_blob = b"memory-bob-second-peer-attachment";
    let peer2_meta = AttachmentCiphertextMeta::from_ciphertext(peer2_blob, None).unwrap();
    let peer2_rkey = block_on(mem_bob_threads.upload_and_commit_attachment(
        CONVO_ID,
        peer2_blob,
        &peer2_meta,
        "2026-10-31T12:02:00.000Z",
    ))
    .unwrap();
    let wrong_size_blob = b"short";
    let wrong_size_meta = AttachmentCiphertextMeta::from_ciphertext(wrong_size_blob, None).unwrap();
    block_on(mem_alice_mb.upload_and_commit_owner_attachment(
        &peer2_rkey,
        wrong_size_blob,
        &wrong_size_meta,
        "2026-10-31T12:02:00.000Z",
    ))
    .unwrap();
    assert_eq!(
        block_on(mem_alice.rearchive_before_leave(CONVO_ID)).unwrap_err(),
        Error::Conflict
    );
}

/// Models downstream forwarding adapters (such as `catbird-mls`'s `SpaceMailbox`)
/// that forward `upload_and_commit_owner_attachment` and
/// `get_owner_attachment_verified` without overriding
/// `get_owner_attachment_manifest`.
struct LegacyForwardingMailbox {
    inner: SpaceMailboxStore,
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl labyrinth::store::MailboxStore for LegacyForwardingMailbox {
    fn owner(&self) -> &str {
        self.inner.owner()
    }
    async fn create_device(&self, device: &labyrinth::records::Device) -> labyrinth::Result<()> {
        self.inner.create_device(device).await
    }
    async fn set_device_revoked(
        &self,
        device_key: &labyrinth::sign::XVerifyingKey,
        revoked_at: &str,
    ) -> labyrinth::Result<()> {
        self.inner.set_device_revoked(device_key, revoked_at).await
    }
    async fn get_device(
        &self,
        device_key: &labyrinth::sign::XVerifyingKey,
    ) -> labyrinth::Result<Option<labyrinth::records::Device>> {
        self.inner.get_device(device_key).await
    }
    async fn list_devices(&self) -> labyrinth::Result<Vec<labyrinth::records::Device>> {
        self.inner.list_devices().await
    }
    async fn create_epoch(
        &self,
        epoch: &labyrinth::records::Epoch,
        members: &[labyrinth::records::EpochMember],
    ) -> labyrinth::Result<String> {
        self.inner.create_epoch(epoch, members).await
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
        self.inner.get_epoch(seq).await
    }
    async fn list_epochs(
        &self,
    ) -> labyrinth::Result<Vec<labyrinth::store::Stored<labyrinth::records::Epoch>>> {
        self.inner.list_epochs().await
    }
    async fn create_epoch_member(
        &self,
        member: &labyrinth::records::EpochMember,
    ) -> labyrinth::Result<()> {
        self.inner.create_epoch_member(member).await
    }
    async fn list_epoch_members(
        &self,
        seq: u64,
    ) -> labyrinth::Result<Vec<labyrinth::records::EpochMember>> {
        self.inner.list_epoch_members(seq).await
    }
    async fn create_virtual_device(
        &self,
        vdevice: &labyrinth::records::VirtualDevice,
    ) -> labyrinth::Result<()> {
        self.inner.create_virtual_device(vdevice).await
    }
    async fn get_virtual_device(
        &self,
        vdevice_id: &[u8; 16],
    ) -> labyrinth::Result<Option<labyrinth::records::VirtualDevice>> {
        self.inner.get_virtual_device(vdevice_id).await
    }
    async fn list_virtual_devices(
        &self,
    ) -> labyrinth::Result<Vec<labyrinth::records::VirtualDevice>> {
        self.inner.list_virtual_devices().await
    }
    async fn append_owner_batch(
        &self,
        batch: &labyrinth::records::OwnerBatch,
    ) -> labyrinth::Result<String> {
        self.inner.append_owner_batch(batch).await
    }
    async fn list_owner_batches(
        &self,
        thread_id: &str,
        range: TimeRange,
    ) -> labyrinth::Result<Vec<labyrinth::store::Stored<labyrinth::records::OwnerBatch>>> {
        self.inner.list_owner_batches(thread_id, range).await
    }
    async fn upload_and_commit_owner_attachment(
        &self,
        rkey: &str,
        ciphertext: &[u8],
        meta: &AttachmentCiphertextMeta,
        created_at: &str,
    ) -> labyrinth::Result<String> {
        self.inner
            .upload_and_commit_owner_attachment(rkey, ciphertext, meta, created_at)
            .await
    }
    async fn get_owner_attachment_verified(&self, rkey: &str) -> labyrinth::Result<Vec<u8>> {
        self.inner.get_owner_attachment_verified(rkey).await
    }
    async fn publish_mailbox_keys(
        &self,
        record: &labyrinth::records::MailboxKeysRecord,
    ) -> labyrinth::Result<()> {
        self.inner.publish_mailbox_keys(record).await
    }
    // Intentionally omits `get_owner_attachment_manifest` so it inherits
    // the default `Err(Error::NotSupported("getOwnerAttachmentManifest"))`.
}

/// Models downstream forwarding adapters (such as `catbird-mls`'s
/// `ResolvingSpaceThreadStore`) that forward `list_own_attachment_manifests`
/// without overriding `list_attachment_manifests`.
struct LegacyForwardingThreadStore {
    inner: SpaceThreadStore,
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl labyrinth::store::ThreadStore for LegacyForwardingThreadStore {
    fn author(&self) -> &str {
        self.inner.author()
    }
    async fn create_mek(&self, mek: &labyrinth::records::MekDistribution) -> labyrinth::Result<()> {
        self.inner.create_mek(mek).await
    }
    async fn find_meks(
        &self,
        thread_id: &str,
        mek_id: &[u8; 12],
    ) -> labyrinth::Result<Vec<labyrinth::store::Stored<labyrinth::records::MekDistribution>>> {
        self.inner.find_meks(thread_id, mek_id).await
    }
    async fn append_batch(&self, batch: &labyrinth::records::Batch) -> labyrinth::Result<String> {
        self.inner.append_batch(batch).await
    }
    async fn list_batches(
        &self,
        thread_id: &str,
        sender: Option<&str>,
        range: TimeRange,
    ) -> labyrinth::Result<Vec<labyrinth::store::Stored<labyrinth::records::Batch>>> {
        self.inner.list_batches(thread_id, sender, range).await
    }
    async fn get_attachment_manifest(
        &self,
        thread_id: &str,
        author_did: &str,
        rkey: &str,
    ) -> labyrinth::Result<Option<labyrinth::records::AttachmentManifest>> {
        self.inner
            .get_attachment_manifest(thread_id, author_did, rkey)
            .await
    }
    async fn get_attachment_verified(
        &self,
        thread_id: &str,
        author_did: &str,
        rkey: &str,
    ) -> labyrinth::Result<Vec<u8>> {
        self.inner
            .get_attachment_verified(thread_id, author_did, rkey)
            .await
    }
    async fn list_own_attachment_manifests(
        &self,
        thread_id: &str,
    ) -> labyrinth::Result<Vec<(String, labyrinth::records::AttachmentManifest)>> {
        self.inner.list_own_attachment_manifests(thread_id).await
    }
    // Intentionally omits `list_attachment_manifests` so it inherits the
    // backward-compatible default delegating to `list_own_attachment_manifests`.
}

#[test]
fn legacy_forwarding_adapters_preserve_leave_compatibility_idempotency_and_conflicts() {
    // --- 1. Legacy forwarding MailboxStore + Legacy forwarding ThreadStore ---
    let net = MemoryBackend::new();
    let host = MemorySpaceHost::new();
    let convo_space = SpaceRef::parse(&format!(
        "at:space/{SEQUENCER_DID}/blue.catbird.partridge.conversation/{CONVO_ID}"
    ))
    .unwrap();
    host.grant_space_member(&convo_space, ALICE_DID);
    host.grant_space_member(&convo_space, BOB_DID);

    let t_alice = transport(5);
    net.set_chat_devices(ALICE_DID, vec![t_alice.transport_public_key()]);
    net.set_member_device_keys(
        CONVO_ID,
        ALICE_DID,
        vec![MemberDeviceKey {
            key: t_alice.transport_public_key(),
            joined_chat_seq: 1,
            removed_chat_seq: None,
            device_id: None,
        }],
    );
    let alice_mb_space = SpaceRef::parse(&format!(
        "at:space/{ALICE_DID}/blue.catbird.partridge.mailbox/self"
    ))
    .unwrap();
    let mb_rpc = CountingFlakySpaceRpc::new(host.client(ALICE_DID));
    let thread_rpc = CountingFlakySpaceRpc::new(host.client(ALICE_DID));
    let alice_mb_store = SpaceMailboxStore::new(
        std::sync::Arc::new(mb_rpc.clone())
            as std::sync::Arc<dyn labyrinth::store::space::SpaceRpc>,
        alice_mb_space.clone(),
        ALICE_DID.to_owned(),
    )
    .with_key_publisher(Box::new(net.pds_publisher(ALICE_DID)));
    let mut alice_threads_store = SpaceThreadStore::new(
        std::sync::Arc::new(thread_rpc.clone())
            as std::sync::Arc<dyn labyrinth::store::space::SpaceRpc>,
        ALICE_DID.to_owned(),
    );
    alice_threads_store.register_thread_space(CONVO_ID, convo_space.clone());
    let alice_dir =
        CompositeDirectory::new(Box::new(net.directory()), Box::new(net.ds_directory()));
    let mut alice = block_on(Labyrinth::initialize(
        ALICE_DID,
        Box::new(t_alice),
        Backends {
            mailbox: Box::new(LegacyForwardingMailbox {
                inner: alice_mb_store,
            }),
            threads: Box::new(LegacyForwardingThreadStore {
                inner: alice_threads_store,
            }),
            directory: Box::new(alice_dir),
            publishers: vec![Box::new(net.ds_publisher(ALICE_DID))],
            clock: Box::new(SystemClock),
        },
    ))
    .expect("init alice with legacy forwarding adapters");
    let _bob = make_client(BOB_DID, 6, &net, &host, &convo_space);

    let mut alice_threads = SpaceThreadStore::new(host.client(ALICE_DID), ALICE_DID.to_owned());
    alice_threads.register_thread_space(CONVO_ID, convo_space.clone());
    let mut bob_threads = SpaceThreadStore::new(host.client(BOB_DID), BOB_DID.to_owned());
    bob_threads.register_thread_space(CONVO_ID, convo_space.clone());

    let own_blob_1 = b"legacy-adapter-own-blob-1";
    let own_meta_1 = AttachmentCiphertextMeta::from_ciphertext(own_blob_1, None).unwrap();
    let own_rkey_1 = block_on(alice_threads.upload_and_commit_attachment(
        CONVO_ID,
        own_blob_1,
        &own_meta_1,
        "2026-10-31T12:00:00.000Z",
    ))
    .unwrap();

    let own_blob_2 = b"legacy-adapter-own-blob-2-second";
    let own_meta_2 = AttachmentCiphertextMeta::from_ciphertext(own_blob_2, None).unwrap();
    let own_rkey_2 = block_on(alice_threads.upload_and_commit_attachment(
        CONVO_ID,
        own_blob_2,
        &own_meta_2,
        "2026-10-31T12:01:00.000Z",
    ))
    .unwrap();

    let bob_blob = b"legacy-adapter-peer-blob";
    let bob_meta = AttachmentCiphertextMeta::from_ciphertext(bob_blob, None).unwrap();
    let bob_rkey = block_on(bob_threads.upload_and_commit_attachment(
        CONVO_ID,
        bob_blob,
        &bob_meta,
        "2026-10-31T12:02:00.000Z",
    ))
    .unwrap();

    // Interrupted mid-loop upload under legacy forwarding adapters must NOT fail with NotSupported.
    mb_rpc.fail_upload_number(2);
    let err = block_on(alice.rearchive_before_leave(CONVO_ID)).unwrap_err();
    assert!(
        matches!(err, Error::Backend(_)),
        "expected transient backend error, not NotSupported; got {err:?}"
    );
    assert_eq!(mb_rpc.upload_count(), 2);

    // Retry skips the already-committed 1st blob via get_owner_attachment_verified fallback.
    mb_rpc.fail_upload_number(0);
    let downloads_before_retry = thread_rpc.get_blob_count();
    let retry = block_on(alice.rearchive_before_leave(CONVO_ID))
        .expect("retry under legacy forwarding adapters");
    assert_eq!(retry.attachments_archived, 1);
    assert_eq!(retry.rearchived_blob_cids.len(), 1);
    assert_eq!(mb_rpc.upload_count(), 3);
    assert_eq!(thread_rpc.get_blob_count() - downloads_before_retry, 1);

    // Second full call is idempotent with zero additional mailbox uploads or thread downloads.
    let uploads_before_noop = mb_rpc.upload_count();
    let downloads_before_noop = thread_rpc.get_blob_count();
    let noop = block_on(alice.rearchive_before_leave(CONVO_ID))
        .expect("idempotent second call under legacy forwarding adapters");
    assert_eq!(noop.attachments_archived, 0);
    assert!(noop.rearchived_blob_cids.is_empty());
    assert_eq!(mb_rpc.upload_count(), uploads_before_noop);
    assert_eq!(thread_rpc.get_blob_count(), downloads_before_noop);

    let alice_mb = SpaceMailboxStore::new(
        host.client(ALICE_DID),
        alice_mb_space.clone(),
        ALICE_DID.to_owned(),
    );
    assert_eq!(
        block_on(alice_mb.get_owner_attachment_verified(&own_rkey_1)).unwrap(),
        own_blob_1
    );
    assert_eq!(
        block_on(alice_mb.get_owner_attachment_verified(&own_rkey_2)).unwrap(),
        own_blob_2
    );
    // Legacy forwarding ThreadStore only delegates to list_own_attachment_manifests,
    // so Bob's attachment was not listed by the legacy ThreadStore wrapper.
    assert_eq!(
        block_on(alice_mb.get_owner_attachment_manifest(&bob_rkey)).unwrap(),
        None
    );

    // Conflicting pre-existing owner attachment fails closed with Error::Conflict via fallback.
    let own_blob_3 = b"legacy-adapter-conflict-blob";
    let own_meta_3 = AttachmentCiphertextMeta::from_ciphertext(own_blob_3, None).unwrap();
    let own_rkey_3 = block_on(alice_threads.upload_and_commit_attachment(
        CONVO_ID,
        own_blob_3,
        &own_meta_3,
        "2026-10-31T12:03:00.000Z",
    ))
    .unwrap();
    let conflicting = b"legacy-adapter-DIFF-payload!";
    assert_eq!(conflicting.len(), own_blob_3.len());
    let conflicting_meta = AttachmentCiphertextMeta::from_ciphertext(conflicting, None).unwrap();
    block_on(alice_mb.upload_and_commit_owner_attachment(
        &own_rkey_3,
        conflicting,
        &conflicting_meta,
        "2026-10-31T12:03:00.000Z",
    ))
    .unwrap();
    assert_eq!(
        block_on(alice.rearchive_before_leave(CONVO_ID)).unwrap_err(),
        Error::Conflict
    );

    // --- 2. Legacy forwarding MailboxStore + native multi-writer SpaceThreadStore ---
    let net2 = MemoryBackend::new();
    let host2 = MemorySpaceHost::new();
    host2.grant_space_member(&convo_space, ALICE_DID);
    host2.grant_space_member(&convo_space, BOB_DID);
    let t_alice2 = transport(7);
    net2.set_chat_devices(ALICE_DID, vec![t_alice2.transport_public_key()]);
    let alice_mb2_store = SpaceMailboxStore::new(
        host2.client(ALICE_DID),
        alice_mb_space.clone(),
        ALICE_DID.to_owned(),
    )
    .with_key_publisher(Box::new(net2.pds_publisher(ALICE_DID)));
    let mut alice_threads2_store =
        SpaceThreadStore::new(host2.client(ALICE_DID), ALICE_DID.to_owned());
    alice_threads2_store.register_thread_space(CONVO_ID, convo_space.clone());
    let mut alice2 = block_on(Labyrinth::initialize(
        ALICE_DID,
        Box::new(t_alice2),
        Backends {
            mailbox: Box::new(LegacyForwardingMailbox {
                inner: alice_mb2_store,
            }),
            threads: Box::new(alice_threads2_store),
            directory: Box::new(CompositeDirectory::new(
                Box::new(net2.directory()),
                Box::new(net2.ds_directory()),
            )),
            publishers: vec![Box::new(net2.ds_publisher(ALICE_DID))],
            clock: Box::new(SystemClock),
        },
    ))
    .expect("init alice2 with legacy mailbox + native thread store");

    let mut alice2_threads = SpaceThreadStore::new(host2.client(ALICE_DID), ALICE_DID.to_owned());
    alice2_threads.register_thread_space(CONVO_ID, convo_space.clone());
    let mut bob2_threads = SpaceThreadStore::new(host2.client(BOB_DID), BOB_DID.to_owned());
    bob2_threads.register_thread_space(CONVO_ID, convo_space.clone());

    let own2_rkey = block_on(alice2_threads.upload_and_commit_attachment(
        CONVO_ID,
        own_blob_1,
        &own_meta_1,
        "2026-10-31T12:00:00.000Z",
    ))
    .unwrap();
    let bob2_rkey = block_on(bob2_threads.upload_and_commit_attachment(
        CONVO_ID,
        bob_blob,
        &bob_meta,
        "2026-10-31T12:01:00.000Z",
    ))
    .unwrap();

    let report2 = block_on(alice2.rearchive_before_leave(CONVO_ID))
        .expect("legacy mailbox + native multi-writer thread store");
    assert_eq!(report2.attachments_archived, 2);
    let alice2_mb = SpaceMailboxStore::new(
        host2.client(ALICE_DID),
        alice_mb_space,
        ALICE_DID.to_owned(),
    );
    assert_eq!(
        block_on(alice2_mb.get_owner_attachment_verified(&own2_rkey)).unwrap(),
        own_blob_1
    );
    assert_eq!(
        block_on(alice2_mb.get_owner_attachment_verified(&bob2_rkey)).unwrap(),
        bob_blob
    );
    let noop2 = block_on(alice2.rearchive_before_leave(CONVO_ID)).unwrap();
    assert_eq!(noop2.attachments_archived, 0);
}
