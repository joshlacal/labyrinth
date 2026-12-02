//! Deterministic release benchmark suite for Labyrinth 1.1 ATProto Spaces hot paths.
//!
//! Run with:
//! `cargo test --release --test perf_labyrinth_spaces -- --nocapture`

use std::hint::black_box;
use std::time::Instant;

use futures::executor::block_on;
use labyrinth::client::{Backends, CompositeDirectory, Labyrinth, SystemClock};
use labyrinth::device::DeviceSecrets;
use labyrinth::mailbox::{EpochPublic, MailboxKeys, members_hash_for_devices};
use labyrinth::mek::{self, Mek, MekProvenance};
use labyrinth::message::{
    ArchivedReceipt, OriginalSenderArchiveAttestation, open_owner, open_sender_committed,
    seal_owner_committed, seal_sender_committed,
};
use labyrinth::protocol::epoch_chain::{
    EpochPublicHeader, compute_members_hash, verify_epoch_public_chain,
};
use labyrinth::protocol::receipt::{
    SequencerReceiptPayload, compute_archive_commitment, expected_receipt_key_id,
    sign_sequencer_receipt, verify_archived_item_commitment, verify_sequencer_receipt,
};
use labyrinth::records::Batch;
use labyrinth::sign::{Ed25519Transport, TransportSigner as _};
use labyrinth::store::space::host::MemorySpaceHost;
use labyrinth::store::space::thread::batch_cid;
use labyrinth::store::space::{SpaceMailboxStore, SpaceRef, SpaceThreadStore};
use labyrinth::store::{MemberDeviceKey, MemoryBackend, SequencerReceiptKey, TimeRange};
use p256::ecdsa::SigningKey;
use zeroize::Zeroizing;

const CONVO_ID: &str = "11111111-2222-4333-8444-555555555555";
const SEQUENCER_DID: &str = "did:web:mls.catbird.blue";
const ALICE_DID: &str = "did:plc:aliceperf000000000000000";
const BOB_DID: &str = "did:plc:bobperf00000000000000000";
const ALICE_DEV_ID: &str = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";

fn transport(seed: u8) -> Ed25519Transport {
    Ed25519Transport(ed25519_dalek::SigningKey::from_bytes(&[seed; 32]))
}

fn measure_us(warmup: usize, iters: usize, mut f: impl FnMut()) -> (f64, f64) {
    for _ in 0..warmup {
        f();
    }
    let mut samples = Vec::with_capacity(iters);
    for _ in 0..iters {
        let t0 = Instant::now();
        f();
        samples.push(t0.elapsed().as_nanos() as f64 / 1_000.0);
    }
    samples.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let p50 = samples[iters / 2];
    let p95 = samples[(iters * 95 / 100).min(iters - 1)];
    (p50, p95)
}

fn make_receipt_fixture(
    seq_sk: &SigningKey,
    key_id: &str,
    sender_transport: &Ed25519Transport,
    seq: u64,
    msg_id: &str,
    frame_nonce: &[u8; 32],
    payload_bytes: &[u8],
) -> ArchivedReceipt {
    let commitment = compute_archive_commitment(frame_nonce, payload_bytes);
    let payload = SequencerReceiptPayload {
        sequencer_did: SEQUENCER_DID.to_owned(),
        conversation_id: CONVO_ID.to_owned(),
        group_id: vec![0x55; 32],
        epoch: 3,
        sender_device_did_url: format!("{ALICE_DID}#{ALICE_DEV_ID}"),
        entry_id: msg_id.to_owned(),
        archive_commitment: commitment,
        seq,
        issued_at_ms: 1_764_504_000_000 + seq as i64,
    };
    let signed = sign_sequencer_receipt(seq_sk, key_id, &payload).expect("sign receipt");
    let attestation = OriginalSenderArchiveAttestation::sign(
        ALICE_DID.to_owned(),
        ALICE_DEV_ID.to_owned(),
        CONVO_ID,
        msg_id,
        &commitment,
        sender_transport,
    );
    ArchivedReceipt {
        signed,
        generation: 0,
        original_sender_attestation: attestation,
    }
}

fn space_backends(
    did: &str,
    net: &MemoryBackend,
    host: &MemorySpaceHost,
    convo_space: &SpaceRef,
) -> Backends {
    let mb_space = SpaceRef::parse(&format!(
        "at:space/{did}/blue.catbird.labyrinth.mailbox/self"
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

fn make_space_client(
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
    block_on(Labyrinth::initialize(
        did,
        Box::new(t),
        space_backends(did, net, host, convo_space),
    ))
    .expect("initialize")
}

#[test]
fn perf_labyrinth_spaces_suite() {
    let sender_transport = transport(1);
    let seq_sk = SigningKey::from_bytes((&[0x42u8; 32]).into()).expect("p256 sk");
    let seq_vk = *seq_sk.verifying_key();
    let seq_pk_sec1 = seq_vk.to_encoded_point(true).as_bytes().to_vec();
    let key_id = expected_receipt_key_id(SEQUENCER_DID);

    let payload_256 = vec![0xa5u8; 256];
    let heads_20: Vec<[u8; 32]> = (0..20u8)
        .map(|i| {
            let mut h = [0u8; 32];
            h[0] = i.wrapping_mul(17).wrapping_add(3);
            h[31] = 20 - i;
            h
        })
        .collect();
    let mut mek = Mek::from_secret(
        Zeroizing::new([0x33u8; 32]),
        mek::roster_hash(&heads_20),
        MekProvenance::Labyrinth {
            sender_did: ALICE_DID.to_owned(),
            sender_epoch_head: heads_20[0],
        },
    );

    let msg_ids: Vec<String> = (1..=50)
        .map(|i| format!("00000000-1111-4222-8333-{i:012x}"))
        .collect();
    let nonces: Vec<[u8; 32]> = (1..=50u8).map(|i| [i; 32]).collect();
    let receipts: Vec<ArchivedReceipt> = (0..50)
        .map(|i| {
            make_receipt_fixture(
                &seq_sk,
                &key_id,
                &sender_transport,
                (i + 1) as u64,
                &msg_ids[i],
                &nonces[i],
                &payload_256,
            )
        })
        .collect();

    // 1. Sender committed seal x50
    let mut sealed_50 = Vec::with_capacity(50);
    let (seal50_p50, seal50_p95) = measure_us(5, 30, || {
        sealed_50.clear();
        for i in 0..50 {
            let s = seal_sender_committed(
                black_box(&mek),
                black_box(CONVO_ID),
                black_box(&msg_ids[i]),
                1_764_504_000_000 + i as u64,
                black_box(&nonces[i]),
                black_box(&payload_256),
                black_box(&receipts[i]),
                &sender_transport,
            )
            .unwrap();
            sealed_50.push(s);
        }
        black_box(&sealed_50);
    });

    // 2. Sender committed open + receipt & commitment verify x50
    let (open50_p50, open50_p95) = measure_us(5, 30, || {
        for (i, s) in sealed_50.iter().enumerate() {
            let r = s.sequencer_receipt.as_ref().unwrap();
            verify_sequencer_receipt(black_box(&seq_vk), SEQUENCER_DID, &r.signed).unwrap();
            let (nonce, pt) = open_sender_committed(black_box(s), CONVO_ID, &mek).unwrap();
            verify_archived_item_commitment(&r.signed, &nonce, &pt).unwrap();
            r.original_sender_attestation
                .verify(CONVO_ID, &msg_ids[i], &r.signed.payload.archive_commitment)
                .unwrap();
            assert_eq!(pt, payload_256);
        }
    });

    // 3. Owner committed seal + open x50 (includes DAG-CBOR receipt AAD)
    let epoch_root = [0x77u8; 32];
    let (owner50_p50, owner50_p95) = measure_us(5, 30, || {
        for i in 0..50 {
            let om = seal_owner_committed(
                black_box(&epoch_root),
                4,
                CONVO_ID,
                &msg_ids[i],
                1_764_504_000_000 + i as u64,
                &nonces[i],
                &payload_256,
                &receipts[i],
            )
            .unwrap();
            let pt = open_owner(black_box(&epoch_root), black_box(&om)).unwrap();
            assert_eq!(pt, payload_256);
        }
    });

    // 4. Hawk HPKE (X25519 + ML-KEM-768) 10-recipient MEK distribute + 10x open
    let roster_10: Vec<(String, MailboxKeys, EpochPublic)> = (0..10u8)
        .map(|i| {
            let did = if i == 0 {
                ALICE_DID.to_owned()
            } else {
                format!("did:plc:member{i:02}perf000000000000")
            };
            let t = transport(i + 10);
            let dev = DeviceSecrets::generate().unwrap();
            let mh = members_hash_for_devices(std::slice::from_ref(dev.public())).unwrap();
            let keys = MailboxKeys::derive(&[i + 1; 32], 0);
            let ep = EpochPublic::sign(&did, 0, &keys, mh, None, None, &t).unwrap();
            (did, keys, ep)
        })
        .collect();
    let recipients_10: Vec<(String, EpochPublic)> = roster_10
        .iter()
        .map(|(d, _, ep)| (d.clone(), ep.clone()))
        .collect();
    let heads_10: Vec<[u8; 32]> = recipients_10.iter().map(|(_, ep)| ep.head).collect();

    let (hawk10_dist_p50, hawk10_dist_p95) = measure_us(3, 20, || {
        let mut m = Mek::from_secret(
            Zeroizing::new([0x99u8; 32]),
            mek::roster_hash(&heads_10),
            MekProvenance::Unsent,
        );
        let rec = mek::distribute_labyrinth(
            CONVO_ID,
            &mut m,
            ALICE_DID,
            &roster_10[0].2,
            &roster_10[0].1,
            black_box(&recipients_10),
        )
        .unwrap();
        black_box(rec);
    });

    let mut mek_10 = Mek::from_secret(
        Zeroizing::new([0x99u8; 32]),
        mek::roster_hash(&heads_10),
        MekProvenance::Unsent,
    );
    let mek_rec_10 = mek::distribute_labyrinth(
        CONVO_ID,
        &mut mek_10,
        ALICE_DID,
        &roster_10[0].2,
        &roster_10[0].1,
        &recipients_10,
    )
    .unwrap();

    let (hawk10_open_p50, hawk10_open_p95) = measure_us(3, 20, || {
        for (did, keys, ep) in &roster_10 {
            let opened =
                mek::open(black_box(&mek_rec_10), did, ep, keys, Some(&roster_10[0].2)).unwrap();
            assert_eq!(opened.secret(), mek_10.secret());
        }
    });

    // 5. MEK roster_hash + reusable_for (20 members x 50 checks)
    let _ = &mut mek;
    let (reuse_p50, reuse_p95) = measure_us(5, 40, || {
        for _ in 0..50 {
            assert!(mek.reusable_for(black_box(ALICE_DID), black_box(&heads_20)));
        }
    });

    // 6. Batch DAG-CBOR + CIDv1 + JSON roundtrip (50 committed messages)
    let batch_50 =
        Batch::from_messages(CONVO_ID, &sealed_50, "2026-11-30T12:00:00.000Z".into()).unwrap();
    let (cbor50_p50, cbor50_p95) = measure_us(5, 30, || {
        let cid = batch_cid(black_box(&batch_50)).unwrap();
        let bytes = serde_ipld_dagcbor::to_vec(black_box(&batch_50)).unwrap();
        let decoded: Batch = serde_ipld_dagcbor::from_slice(&bytes).unwrap();
        let entries = decoded.into_entries().unwrap();
        assert_eq!(entries.len(), 50);
        black_box(cid);
    });
    let (json50_p50, json50_p95) = measure_us(5, 30, || {
        let bytes = serde_json::to_vec(black_box(&batch_50)).unwrap();
        let decoded: Batch = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(decoded.items.len(), 50);
    });

    // 7. 10-epoch XEdDSA + Ed25519 + membersHash chain verification
    let devs_3: Vec<_> = (0..3)
        .map(|_| DeviceSecrets::generate().unwrap().public().clone())
        .collect();
    let bindings_3: Vec<_> = devs_3.iter().map(|d| d.member_binding()).collect();
    let mut chain_headers: Vec<EpochPublicHeader> = Vec::with_capacity(10);
    let mut prev_keys: Option<MailboxKeys> = None;
    let mut prev_head: Option<[u8; 32]> = None;
    for seq in 0..10u64 {
        let mh = compute_members_hash(&bindings_3).unwrap();
        let k = MailboxKeys::derive(&[seq as u8 + 0x20; 32], seq);
        let ep = EpochPublic::sign(
            ALICE_DID,
            seq,
            &k,
            mh,
            prev_head,
            prev_keys.as_ref().map(|pk| &pk.sig_secret),
            &sender_transport,
        )
        .unwrap();
        prev_head = Some(ep.head);
        prev_keys = Some(k);
        chain_headers.push(ep.to_protocol_header());
    }
    let (chain10_p50, chain10_p95) = measure_us(5, 30, || {
        let _ = compute_members_hash(black_box(&bindings_3)).unwrap();
        let verified = verify_epoch_public_chain(ALICE_DID, black_box(&chain_headers), 9).unwrap();
        assert_eq!(verified.latest.seq, 9);
    });

    // 8. End-to-end Spaces archive_outgoing_committed x50 + load_thread x50
    let net = MemoryBackend::new();
    net.set_sequencer_receipt_key(
        CONVO_ID,
        SequencerReceiptKey {
            did: SEQUENCER_DID.to_owned(),
            public_key_sec1: seq_pk_sec1,
        },
    );
    let host = MemorySpaceHost::new();
    let convo_space = SpaceRef::parse(&format!(
        "at:space/{SEQUENCER_DID}/blue.catbird.labyrinth.conversation/{CONVO_ID}"
    ))
    .unwrap();
    let mut alice = make_space_client(ALICE_DID, 1, &net, &host, &convo_space);
    let mut bob = make_space_client(BOB_DID, 2, &net, &host, &convo_space);
    let roster_e2e = block_on(alice.resolve_roster(&[ALICE_DID, BOB_DID])).expect("roster");

    let t_arch = Instant::now();
    for i in 0..50 {
        block_on(alice.archive_outgoing_committed(
            CONVO_ID,
            &roster_e2e,
            &msg_ids[i],
            1_764_504_000_000 + i as u64,
            &nonces[i],
            &payload_256,
            &receipts[i],
        ))
        .unwrap();
    }
    block_on(alice.flush()).unwrap();
    let e2e_archive_50_us = t_arch.elapsed().as_nanos() as f64 / 1_000.0;

    // Warm Bob's MEK cache once, then measure steady-state & fresh-client load_thread
    let first_hist = block_on(bob.load_thread(CONVO_ID, TimeRange::ALL)).unwrap();
    assert_eq!(first_hist.messages.len(), 50);

    let (e2e_load50_p50, e2e_load50_p95) = measure_us(3, 20, || {
        let h = block_on(bob.load_thread(CONVO_ID, TimeRange::ALL)).unwrap();
        assert_eq!(h.messages.len(), 50);
    });

    println!("\n=== LABYRINTH SPACES RELEASE BENCHMARKS ===");
    println!(
        "sender_committed_seal_50      : p50={seal50_p50:9.1} us ({:6.2} us/msg)  p95={seal50_p95:9.1} us",
        seal50_p50 / 50.0
    );
    println!(
        "sender_committed_open_50      : p50={open50_p50:9.1} us ({:6.2} us/msg)  p95={open50_p95:9.1} us",
        open50_p50 / 50.0
    );
    println!(
        "owner_committed_seal_open_50  : p50={owner50_p50:9.1} us ({:6.2} us/msg)  p95={owner50_p95:9.1} us",
        owner50_p50 / 50.0
    );
    println!(
        "hawk_hpke_10recip_distribute  : p50={hawk10_dist_p50:9.1} us ({:6.2} us/rcp)  p95={hawk10_dist_p95:9.1} us",
        hawk10_dist_p50 / 10.0
    );
    println!(
        "hawk_hpke_10recip_open        : p50={hawk10_open_p50:9.1} us ({:6.2} us/rcp)  p95={hawk10_open_p95:9.1} us",
        hawk10_open_p50 / 10.0
    );
    println!(
        "mek_roster_reuse_20m_x50      : p50={reuse_p50:9.1} us ({:6.2} us/chk)  p95={reuse_p95:9.1} us",
        reuse_p50 / 50.0
    );
    println!(
        "dagcbor_cid_roundtrip_batch50 : p50={cbor50_p50:9.1} us ({:6.2} us/msg)  p95={cbor50_p95:9.1} us",
        cbor50_p50 / 50.0
    );
    println!(
        "json_bytes_roundtrip_batch50  : p50={json50_p50:9.1} us ({:6.2} us/msg)  p95={json50_p95:9.1} us",
        json50_p50 / 50.0
    );
    println!(
        "epoch_chain_verify_10         : p50={chain10_p50:9.1} us ({:6.2} us/ep )  p95={chain10_p95:9.1} us",
        chain10_p50 / 10.0
    );
    println!(
        "e2e_spaces_archive_50_cold    : {e2e_archive_50_us:9.1} us ({:6.2} us/msg)",
        e2e_archive_50_us / 50.0
    );
    println!(
        "e2e_spaces_load_thread_50     : p50={e2e_load50_p50:9.1} us ({:6.2} us/msg)  p95={e2e_load50_p95:9.1} us",
        e2e_load50_p50 / 50.0
    );
}
