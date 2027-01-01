//! `P2-6`: Encrypted control-seq markers in Partridge `ConversationSpace` and
//! `OwnerMailbox` batches, plus gap-free `I13` receipt continuity verification.

use futures::executor::block_on;
use labyrinth::Error;
use labyrinth::client::{Backends, CompositeDirectory, Labyrinth, Rejection, SystemClock};
use labyrinth::mek::Mek;
use labyrinth::message::{
    ArchivedReceipt, ControlSeqMarker, OriginalSenderArchiveAttestation, OwnerContent,
    SenderContent, open_owner, open_owner_content, open_sender_content, seal_owner_control_marker,
    seal_sender, seal_sender_control_marker,
};
use labyrinth::protocol::receipt::{
    SequencerReceiptPayload, compute_archive_commitment, expected_receipt_key_id,
    sign_sequencer_receipt,
};
use labyrinth::sign::{Ed25519Transport, TransportSigner as _};
use labyrinth::store::space::SpaceRef;
use labyrinth::store::space::host::MemorySpaceHost;
use labyrinth::store::space::{SpaceMailboxStore, SpaceThreadStore};
use labyrinth::store::{MemberDeviceKey, MemoryBackend, SequencerReceiptKey, TimeRange};
use p256::ecdsa::SigningKey;

const CONVO_ID: &str = "22222222-3333-4444-5555-666666666666";
const OTHER_CONVO_ID: &str = "99999999-3333-4444-5555-666666666666";
const SEQUENCER_DID: &str = "did:web:mls.catbird.blue";
const ALICE_DID: &str = "did:plc:alicectrl";
const BOB_DID: &str = "did:plc:bobctrl";
const ALICE_DEV_ID: &str = "11111111-2222-4333-8444-555555555551";
const BOB_DEV_ID: &str = "11111111-2222-4333-8444-555555555552";

fn transport(seed: u8) -> Ed25519Transport {
    Ed25519Transport(ed25519_dalek::SigningKey::from_bytes(&[seed; 32]))
}

fn sequencer_keys(seed: u8) -> (SigningKey, SequencerReceiptKey) {
    let sk = SigningKey::from_bytes((&[seed; 32]).into()).expect("valid p256 sk");
    let pk_sec1 = sk.verifying_key().to_sec1_point(true).as_bytes().to_vec();
    (
        sk,
        SequencerReceiptKey {
            did: SEQUENCER_DID.to_owned(),
            public_key_sec1: pk_sec1,
        },
    )
}

fn space_backends(
    did: &str,
    net: &MemoryBackend,
    host: &MemorySpaceHost,
    convo_space: &SpaceRef,
) -> Backends {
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
    Backends {
        mailbox: Box::new(mailbox),
        threads: Box::new(threads),
        directory: Box::new(directory),
        publishers: vec![Box::new(net.ds_publisher(did))],
        clock: Box::new(SystemClock),
    }
}

fn make_client(
    did: &str,
    device_id: &str,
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
            device_id: Some(device_id.to_owned()),
        }],
    );
    block_on(Labyrinth::initialize(
        did,
        Box::new(t),
        space_backends(did, net, host, convo_space),
    ))
    .expect("initialize")
}

#[allow(clippy::too_many_arguments)]
fn signed_app_receipt(
    seq_sk: &SigningKey,
    sender_did: &str,
    sender_dev_id: &str,
    sender_seed: u8,
    message_id: &str,
    seq: u64,
    epoch: u64,
    issued_at_ms: i64,
    frame_nonce: &[u8; 32],
    payload_bytes: &[u8],
) -> ArchivedReceipt {
    let commitment = compute_archive_commitment(frame_nonce, payload_bytes);
    let payload = SequencerReceiptPayload {
        sequencer_did: SEQUENCER_DID.to_owned(),
        conversation_id: CONVO_ID.to_owned(),
        group_id: vec![0x77u8; 32],
        epoch,
        sender_device_did_url: format!("{sender_did}#{sender_dev_id}"),
        entry_id: format!("entry-app-{seq}"),
        archive_commitment: commitment,
        seq,
        issued_at_ms,
    };
    let signed = sign_sequencer_receipt(seq_sk, &expected_receipt_key_id(SEQUENCER_DID), &payload)
        .expect("sign app receipt");
    let attestation = OriginalSenderArchiveAttestation::sign(
        sender_did.to_owned(),
        sender_dev_id.to_owned(),
        CONVO_ID,
        message_id,
        &commitment,
        &transport(sender_seed),
    );
    ArchivedReceipt {
        signed,
        generation: 1,
        original_sender_attestation: attestation,
    }
}

fn signed_control_marker(
    seq_sk: &SigningKey,
    conversation_id: &str,
    entry_kind: &str,
    seq: u64,
    generation: u64,
    epoch: u64,
    issued_at_ms: i64,
) -> ControlSeqMarker {
    let payload = SequencerReceiptPayload {
        sequencer_did: SEQUENCER_DID.to_owned(),
        conversation_id: conversation_id.to_owned(),
        group_id: vec![0x77u8; 32],
        epoch,
        sender_device_did_url: format!("{ALICE_DID}#{ALICE_DEV_ID}"),
        entry_id: format!("entry-ctrl-{seq}"),
        archive_commitment: [seq as u8; 32],
        seq,
        issued_at_ms,
    };
    let signed = sign_sequencer_receipt(seq_sk, &expected_receipt_key_id(SEQUENCER_DID), &payload)
        .expect("sign control receipt");
    ControlSeqMarker {
        seq,
        entry_kind: entry_kind.to_owned(),
        generation,
        epoch,
        sequencer_receipt: signed,
    }
}

#[test]
fn control_marker_unit_roundtrip_and_owner_separation() {
    let (seq_sk, _) = sequencer_keys(0x41);
    let marker = signed_control_marker(
        &seq_sk,
        CONVO_ID,
        "blue.catbird.chat.defs#commitEntry",
        2,
        1,
        1,
        1_791_200_002_000,
    );
    let t = transport(1);
    let mek = Mek::generate(&[[0x11u8; 32]]).unwrap();

    let sealed = seal_sender_control_marker(&mek, CONVO_ID, &marker, &t).unwrap();
    assert_eq!(sealed.seq, Some(2));
    assert!(sealed.sequencer_receipt.is_none());
    assert_eq!(
        open_sender_content(&sealed, CONVO_ID, &mek).unwrap(),
        SenderContent::ControlMarker(Box::new(marker.clone()))
    );

    let root = [0x55u8; 32];
    let owner_msg = seal_owner_control_marker(&root, 0, CONVO_ID, &marker).unwrap();
    assert_eq!(owner_msg.seq, Some(2));
    assert!(owner_msg.sequencer_receipt.is_none());
    assert_eq!(
        open_owner_content(&root, &owner_msg).unwrap(),
        OwnerContent::ControlMarker(Box::new(marker))
    );
    assert!(open_owner(&root, &owner_msg).is_err());

    // Legacy uncommitted sender frames still open as SenderContent::Frame.
    let legacy = seal_sender(&mek, CONVO_ID, "legacy-1", 100, b"{\"text\":\"hi\"}", &t).unwrap();
    assert_eq!(
        open_sender_content(&legacy, CONVO_ID, &mek).unwrap(),
        SenderContent::Frame(b"{\"text\":\"hi\"}".to_vec())
    );
}

#[test]
fn verified_commit_marker_closes_epoch_boundary_gap_without_leaking_into_messages() {
    let net = MemoryBackend::new();
    let host = MemorySpaceHost::new();
    let (seq_sk, seq_rk) = sequencer_keys(0x42);
    net.set_sequencer_receipt_key(CONVO_ID, seq_rk);

    let convo_space = SpaceRef::parse(&format!(
        "at:space/{SEQUENCER_DID}/blue.catbird.partridge.conversation/{CONVO_ID}"
    ))
    .unwrap();
    let mut alice = make_client(ALICE_DID, ALICE_DEV_ID, 1, &net, &host, &convo_space);
    let mut bob = make_client(BOB_DID, BOB_DEV_ID, 2, &net, &host, &convo_space);

    let roster = block_on(alice.resolve_roster(&[ALICE_DID, BOB_DID])).unwrap();

    // seq=1: application message
    let n1 = [0x11u8; 32];
    let p1 = br#"{"text":"before commit"}"#;
    let r1 = signed_app_receipt(
        &seq_sk,
        ALICE_DID,
        ALICE_DEV_ID,
        1,
        "msg-1",
        1,
        0,
        1_791_200_001_000,
        &n1,
        p1,
    );
    block_on(alice.archive_outgoing_committed(
        CONVO_ID,
        &roster,
        "msg-1",
        1_791_200_001_000,
        &n1,
        p1,
        &r1,
    ))
    .unwrap();

    // seq=2: verified Commit control marker (archived by BOTH Alice and Bob to test dedupe)
    let commit_marker = signed_control_marker(
        &seq_sk,
        CONVO_ID,
        "blue.catbird.chat.defs#commitEntry",
        2,
        1,
        1,
        1_791_200_002_000,
    );
    block_on(alice.archive_control_marker(CONVO_ID, &roster, &commit_marker)).unwrap();

    // seq=3: application message in new epoch
    let n3 = [0x33u8; 32];
    let p3 = br#"{"text":"after commit"}"#;
    let r3 = signed_app_receipt(
        &seq_sk,
        ALICE_DID,
        ALICE_DEV_ID,
        1,
        "msg-3",
        3,
        1,
        1_791_200_003_000,
        &n3,
        p3,
    );
    block_on(alice.archive_outgoing_committed(
        CONVO_ID,
        &roster,
        "msg-3",
        1_791_200_003_000,
        &n3,
        p3,
        &r3,
    ))
    .unwrap();
    block_on(alice.flush_thread(CONVO_ID)).unwrap();

    // Bob also archives the same Commit marker at seq=2.
    let bob_roster = block_on(bob.resolve_roster(&[ALICE_DID, BOB_DID])).unwrap();
    block_on(bob.archive_control_marker(CONVO_ID, &bob_roster, &commit_marker)).unwrap();
    block_on(bob.flush_thread(CONVO_ID)).unwrap();

    // Full load_thread: ZERO missing_receipt_seqs, ONLY 2 chat messages, 1 deduped control marker.
    let history = block_on(bob.load_thread(CONVO_ID, TimeRange::ALL)).unwrap();
    assert!(history.undecryptable.is_empty());
    assert!(
        history.missing_receipt_seqs.is_empty(),
        "Commit control marker at seq=2 must satisfy continuity 1..=3: {:?}",
        history.missing_receipt_seqs
    );
    assert_eq!(history.messages.len(), 2);
    assert_eq!(history.messages[0].message_id, "msg-1");
    assert_eq!(history.messages[1].message_id, "msg-3");
    assert_eq!(history.control_markers.len(), 1);
    assert_eq!(history.control_markers[0].marker.seq, 2);
    assert_eq!(
        history.control_markers[0].marker.entry_kind,
        "blue.catbird.chat.defs#commitEntry"
    );

    // Paginated load_thread_page: limit=2 returns BOTH chat messages (marker does not eat limit)
    // and ZERO missing_receipt_seqs!
    let page = block_on(bob.load_thread_page(CONVO_ID, None, 2)).unwrap();
    assert!(page.history.undecryptable.is_empty());
    assert!(page.history.missing_receipt_seqs.is_empty());
    assert_eq!(page.history.messages.len(), 2);
    assert_eq!(page.history.control_markers.len(), 1);
    assert!(page.next.is_none());

    // Owner-only checkpoint + load_owner_thread also preserves the control marker with ZERO gaps!
    let checkpointed = block_on(bob.checkpoint_thread_to_owner_mailbox(CONVO_ID)).unwrap();
    assert_eq!(checkpointed, 2);
    let owner_hist = block_on(bob.load_owner_thread(CONVO_ID)).unwrap();
    assert!(owner_hist.undecryptable.is_empty());
    assert!(owner_hist.missing_receipt_seqs.is_empty());
    assert_eq!(owner_hist.messages.len(), 2);
    assert_eq!(owner_hist.control_markers.len(), 1);
    assert_eq!(owner_hist.control_markers[0].marker.seq, 2);
}

#[test]
fn censored_message_adjacent_to_commit_surfaces_exact_missing_seq() {
    let net = MemoryBackend::new();
    let host = MemorySpaceHost::new();
    let (seq_sk, seq_rk) = sequencer_keys(0x43);
    net.set_sequencer_receipt_key(CONVO_ID, seq_rk);

    let convo_space = SpaceRef::parse(&format!(
        "at:space/{SEQUENCER_DID}/blue.catbird.partridge.conversation/{CONVO_ID}"
    ))
    .unwrap();
    let mut alice = make_client(ALICE_DID, ALICE_DEV_ID, 1, &net, &host, &convo_space);
    let mut bob = make_client(BOB_DID, BOB_DEV_ID, 2, &net, &host, &convo_space);
    let roster = block_on(alice.resolve_roster(&[ALICE_DID, BOB_DID])).unwrap();

    // seq=1: msg-1
    let n1 = [0x11u8; 32];
    let p1 = br#"{"text":"m1"}"#;
    let r1 = signed_app_receipt(
        &seq_sk,
        ALICE_DID,
        ALICE_DEV_ID,
        1,
        "msg-1",
        1,
        0,
        1_791_200_001_000,
        &n1,
        p1,
    );
    block_on(alice.archive_outgoing_committed(
        CONVO_ID,
        &roster,
        "msg-1",
        1_791_200_001_000,
        &n1,
        p1,
        &r1,
    ))
    .unwrap();

    // seq=2: verified Commit marker
    let commit2 = signed_control_marker(
        &seq_sk,
        CONVO_ID,
        "blue.catbird.chat.defs#commitEntry",
        2,
        1,
        1,
        1_791_200_002_000,
    );
    block_on(alice.archive_control_marker(CONVO_ID, &roster, &commit2)).unwrap();

    // seq=3: censored / omitted message (never present in Space!)

    // seq=4: msg-4
    let n4 = [0x44u8; 32];
    let p4 = br#"{"text":"m4"}"#;
    let r4 = signed_app_receipt(
        &seq_sk,
        ALICE_DID,
        ALICE_DEV_ID,
        1,
        "msg-4",
        4,
        1,
        1_791_200_004_000,
        &n4,
        p4,
    );
    block_on(alice.archive_outgoing_committed(
        CONVO_ID,
        &roster,
        "msg-4",
        1_791_200_004_000,
        &n4,
        p4,
        &r4,
    ))
    .unwrap();
    block_on(alice.flush_thread(CONVO_ID)).unwrap();

    let history = block_on(bob.load_thread(CONVO_ID, TimeRange::ALL)).unwrap();
    assert!(history.undecryptable.is_empty());
    assert_eq!(history.messages.len(), 2);
    assert_eq!(history.control_markers.len(), 1);
    assert_eq!(history.missing_receipt_seqs, vec![3]);

    let page = block_on(bob.load_thread_page(CONVO_ID, None, 10)).unwrap();
    assert_eq!(page.history.missing_receipt_seqs, vec![3]);
    assert_eq!(page.history.messages.len(), 2);
    assert_eq!(page.history.control_markers.len(), 1);
}

#[test]
fn forged_and_invalid_control_markers_are_rejected_and_never_close_gaps() {
    let net = MemoryBackend::new();
    let host = MemorySpaceHost::new();
    let (seq_sk, seq_rk) = sequencer_keys(0x44);
    let (wrong_sk, _) = sequencer_keys(0x99);
    net.set_sequencer_receipt_key(CONVO_ID, seq_rk);

    let convo_space = SpaceRef::parse(&format!(
        "at:space/{SEQUENCER_DID}/blue.catbird.partridge.conversation/{CONVO_ID}"
    ))
    .unwrap();
    let mut alice = make_client(ALICE_DID, ALICE_DEV_ID, 1, &net, &host, &convo_space);
    let mut bob = make_client(BOB_DID, BOB_DEV_ID, 2, &net, &host, &convo_space);
    let roster = block_on(alice.resolve_roster(&[ALICE_DID, BOB_DID])).unwrap();

    // seq=1: msg-1
    let n1 = [0x11u8; 32];
    let p1 = br#"{"text":"m1"}"#;
    let r1 = signed_app_receipt(
        &seq_sk,
        ALICE_DID,
        ALICE_DEV_ID,
        1,
        "msg-1",
        1,
        0,
        1_791_200_001_000,
        &n1,
        p1,
    );
    block_on(alice.archive_outgoing_committed(
        CONVO_ID,
        &roster,
        "msg-1",
        1_791_200_001_000,
        &n1,
        p1,
        &r1,
    ))
    .unwrap();

    // seq=2: legitimate Commit marker
    let commit2 = signed_control_marker(
        &seq_sk,
        CONVO_ID,
        "blue.catbird.chat.defs#commitEntry",
        2,
        1,
        1,
        1_791_200_002_000,
    );
    block_on(alice.archive_control_marker(CONVO_ID, &roster, &commit2)).unwrap();

    // seq=3a: forged signature (signed by wrong_sk)
    let bad_sig_marker = signed_control_marker(
        &wrong_sk,
        CONVO_ID,
        "blue.catbird.chat.defs#commitEntry",
        3,
        1,
        1,
        1_791_200_003_000,
    );
    assert!(matches!(
        block_on(alice.archive_control_marker(CONVO_ID, &roster, &bad_sig_marker)),
        Err(Error::ReceiptCommitmentMismatch)
    ));
    block_on(alice.archive_control_marker_unchecked_for_test(CONVO_ID, &roster, &bad_sig_marker))
        .unwrap();

    // seq=3b: valid sequencer signature, but claims applicationEntry kind!
    let app_kind_marker = signed_control_marker(
        &seq_sk,
        CONVO_ID,
        "blue.catbird.chat.defs#applicationEntry",
        3,
        1,
        1,
        1_791_200_003_100,
    );
    assert!(matches!(
        block_on(alice.archive_control_marker(CONVO_ID, &roster, &app_kind_marker)),
        Err(Error::Malformed(_))
    ));
    block_on(alice.archive_control_marker_unchecked_for_test(CONVO_ID, &roster, &app_kind_marker))
        .unwrap();

    // seq=3c: valid sequencer signature, but for a DIFFERENT conversation!
    let foreign_convo_marker = signed_control_marker(
        &seq_sk,
        OTHER_CONVO_ID,
        "blue.catbird.chat.defs#commitEntry",
        3,
        1,
        1,
        1_791_200_003_200,
    );
    assert!(matches!(
        block_on(alice.archive_control_marker(CONVO_ID, &roster, &foreign_convo_marker)),
        Err(Error::ReceiptCommitmentMismatch)
    ));
    block_on(alice.archive_control_marker_unchecked_for_test(
        CONVO_ID,
        &roster,
        &foreign_convo_marker,
    ))
    .unwrap();

    // seq=3d: mismatched epoch inside marker vs signed receipt!
    let mut bad_epoch_marker = signed_control_marker(
        &seq_sk,
        CONVO_ID,
        "blue.catbird.chat.defs#policyEntry",
        3,
        1,
        1,
        1_791_200_003_300,
    );
    bad_epoch_marker.epoch = 99;
    assert!(matches!(
        block_on(alice.archive_control_marker(CONVO_ID, &roster, &bad_epoch_marker)),
        Err(Error::ReceiptCommitmentMismatch)
    ));
    // Note: decode_bytes reconstructs payload.epoch from wire.epoch, so mismatching the
    // outer epoch invalidates the ES256 signature on read too!
    block_on(alice.archive_control_marker_unchecked_for_test(CONVO_ID, &roster, &bad_epoch_marker))
        .unwrap();

    // seq=1 collision: valid control marker reusing seq=1 where msg-1 was accepted
    let colliding_seq1 = signed_control_marker(
        &seq_sk,
        CONVO_ID,
        "blue.catbird.chat.defs#policyEntry",
        1,
        1,
        0,
        1_791_200_001_500,
    );
    block_on(alice.archive_control_marker(CONVO_ID, &roster, &colliding_seq1)).unwrap();

    // seq=4: msg-4
    let n4 = [0x44u8; 32];
    let p4 = br#"{"text":"m4"}"#;
    let r4 = signed_app_receipt(
        &seq_sk,
        ALICE_DID,
        ALICE_DEV_ID,
        1,
        "msg-4",
        4,
        1,
        1_791_200_004_000,
        &n4,
        p4,
    );
    block_on(alice.archive_outgoing_committed(
        CONVO_ID,
        &roster,
        "msg-4",
        1_791_200_004_000,
        &n4,
        p4,
        &r4,
    ))
    .unwrap();
    block_on(alice.flush_thread(CONVO_ID)).unwrap();

    let history = block_on(bob.load_thread(CONVO_ID, TimeRange::ALL)).unwrap();
    assert_eq!(history.messages.len(), 2);
    assert_eq!(history.control_markers.len(), 1);
    assert_eq!(history.control_markers[0].marker.seq, 2);
    assert_eq!(
        history.undecryptable.len(),
        4,
        "all 4 forged/invalid control markers at seq=3 must land in undecryptable"
    );
    assert!(
        history
            .rejected
            .iter()
            .any(|r| r.reason == Rejection::ReceiptReused),
        "control marker colliding with accepted msg seq=1 must be rejected as ReceiptReused"
    );
    assert_eq!(
        history.missing_receipt_seqs,
        vec![3],
        "forged/invalid markers must NEVER paper over censored seq=3"
    );

    // Owner-mode adversarial checks too:
    block_on(bob.archive_owner_committed(CONVO_ID, "msg-1", 1_791_200_001_000, &n1, p1, &r1))
        .unwrap();
    block_on(bob.archive_owner_control_marker(CONVO_ID, &commit2)).unwrap();
    block_on(bob.archive_owner_control_marker_unchecked_for_test(CONVO_ID, &bad_sig_marker))
        .unwrap();
    block_on(bob.archive_owner_control_marker_unchecked_for_test(CONVO_ID, &app_kind_marker))
        .unwrap();
    block_on(bob.archive_owner_committed(CONVO_ID, "msg-4", 1_791_200_004_000, &n4, p4, &r4))
        .unwrap();
    block_on(bob.flush_owner(CONVO_ID)).unwrap();

    let owner_hist = block_on(bob.load_owner_thread(CONVO_ID)).unwrap();
    assert_eq!(owner_hist.messages.len(), 2);
    assert_eq!(owner_hist.control_markers.len(), 1);
    assert_eq!(owner_hist.undecryptable.len(), 2);
    assert_eq!(owner_hist.missing_receipt_seqs, vec![3]);
}

#[test]
fn legacy_batches_without_control_markers_still_decode_cleanly() {
    let net = MemoryBackend::new();
    let host = MemorySpaceHost::new();
    let convo_space = SpaceRef::parse(&format!(
        "at:space/{SEQUENCER_DID}/blue.catbird.partridge.conversation/{CONVO_ID}"
    ))
    .unwrap();
    let mut alice = make_client(ALICE_DID, ALICE_DEV_ID, 1, &net, &host, &convo_space);
    let mut bob = make_client(BOB_DID, BOB_DEV_ID, 2, &net, &host, &convo_space);
    let roster = block_on(alice.resolve_roster(&[ALICE_DID, BOB_DID])).unwrap();

    block_on(alice.archive_outgoing(CONVO_ID, &roster, "legacy-1", 1_000, br#"{"text":"old-1"}"#))
        .unwrap();
    block_on(alice.archive_outgoing(CONVO_ID, &roster, "legacy-2", 2_000, br#"{"text":"old-2"}"#))
        .unwrap();
    block_on(alice.flush_thread(CONVO_ID)).unwrap();

    let history = block_on(bob.load_thread(CONVO_ID, TimeRange::ALL)).unwrap();
    assert!(history.undecryptable.is_empty());
    assert!(history.control_markers.is_empty());
    assert!(history.missing_receipt_seqs.is_empty());
    assert_eq!(history.messages.len(), 2);
    assert_eq!(history.messages[0].frame, br#"{"text":"old-1"}"#);
    assert_eq!(history.messages[1].frame, br#"{"text":"old-2"}"#);

    let page = block_on(bob.load_thread_page(CONVO_ID, None, 10)).unwrap();
    assert!(page.history.undecryptable.is_empty());
    assert!(page.history.missing_receipt_seqs.is_empty());
    assert_eq!(page.history.messages.len(), 2);
}

#[test]
fn an_owner_marker_cannot_cross_a_sibling_rotation_before_flush() {
    let net = MemoryBackend::new();
    let host = MemorySpaceHost::new();
    let space = SpaceRef::parse(&format!(
        "at:space/{SEQUENCER_DID}/blue.catbird.partridge.conversation/{CONVO_ID}"
    ))
    .unwrap();
    let (sk, key) = sequencer_keys(0x41);
    net.set_sequencer_receipt_key(CONVO_ID, key);
    let mut phone = make_client(ALICE_DID, ALICE_DEV_ID, 1, &net, &host, &space);
    let mut offer = phone.otc_offer().unwrap();
    let (init, hello) = Labyrinth::otc_start(ALICE_DID, offer.code().as_str()).unwrap();
    let reply = block_on(phone.otc_respond(&mut offer, &hello)).unwrap();
    let second = transport(2);
    net.register_chat_device(ALICE_DID, second.transport_public_key());
    let (mut sibling, _) = block_on(Labyrinth::enroll_via_otc(
        ALICE_DID,
        init,
        &reply.message,
        &reply.sealed_payload,
        Box::new(second),
        space_backends(ALICE_DID, &net, &host, &space),
    ))
    .unwrap();
    block_on(phone.sync_epochs()).unwrap();

    let marker = signed_control_marker(
        &sk,
        CONVO_ID,
        "blue.catbird.chat.defs#commitEntry",
        1,
        1,
        1,
        1_791_200_001_000,
    );
    block_on(phone.archive_owner_control_marker(CONVO_ID, &marker)).unwrap();
    assert_eq!(phone.pending(CONVO_ID), 1);
    block_on(sibling.rotate_epoch()).unwrap();

    assert_eq!(
        block_on(phone.flush_owner(CONVO_ID)).unwrap_err(),
        Error::WrongEpoch
    );
    assert_eq!(phone.latest_epoch(), sibling.latest_epoch());
    assert_eq!(phone.pending(CONVO_ID), 1);
    let history = block_on(phone.load_owner_thread(CONVO_ID)).unwrap();
    assert!(history.messages.is_empty() && history.control_markers.is_empty());
}
