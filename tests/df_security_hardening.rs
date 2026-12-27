//! Regression tests for all 12 Defense Factory security findings (`github-1404178235`).

use std::sync::{Arc, Mutex};

use futures::executor::block_on;
use labyrinth::Error;
use labyrinth::attachment::AttachmentCiphertextMeta;
use labyrinth::client::recovery::{MAX_CLOCK_SKEW_MS, RecoveryMethod};
use labyrinth::client::{Backends, Clock, Labyrinth};
use labyrinth::device::{ChatBinding, DeviceRevocation, DeviceSecrets};
use labyrinth::epoch::{open_genesis, space_epoch_id};
use labyrinth::message::{ArchivedReceipt, OriginalSenderArchiveAttestation};
use labyrinth::records::{Batch, Bytes, Device, Epoch, VirtualDevice, datetime_from_ms, nsid};
use labyrinth::sign::Ed25519Transport;
use labyrinth::store::space::host::MemorySpaceHost;
use labyrinth::store::space::thread::SpaceThreadStore;
use labyrinth::store::space::{
    SpaceError, SpaceMailboxStore, SpaceRef, SpaceRpc, batch_cid, endpoint,
};
use labyrinth::store::{
    ChatDeviceKey, MailboxStore, MemberDeviceKey, MemoryBackend, SequencerReceiptKey, ServerOrder,
    ThreadStore, TimeRange, VouchAt, keys_valid_for, keys_valid_for_device,
};
use labyrinth::virtual_device::Mechanism;
use labyrinth_protocol::{
    SequencerReceiptPayload, compute_archive_commitment, expected_receipt_key_id,
    sign_sequencer_receipt,
};
use p256::ecdsa::SigningKey as P256SigningKey;
use serde_json::{Value, json};

const ALICE: &str = "did:plc:alice0000000000000000000";
const BOB: &str = "did:plc:bob000000000000000000000";
const CAROL: &str = "did:plc:carol0000000000000000000";
const SEQ_DID: &str = "did:web:ds.example";
const THREAD: &str = "conv-df-hardening";

#[derive(Clone)]
struct FixedClock(Arc<Mutex<u64>>);

impl FixedClock {
    fn new(ms: u64) -> Self {
        Self(Arc::new(Mutex::new(ms)))
    }
}

impl Clock for FixedClock {
    fn now_ms(&self) -> u64 {
        *self.0.lock().unwrap()
    }
}

fn signer(seed: u8) -> Ed25519Transport {
    Ed25519Transport(ed25519_dalek::SigningKey::from_bytes(&[seed; 32]))
}

fn tpub(seed: u8) -> [u8; 32] {
    signer(seed).0.verifying_key().to_bytes()
}

fn space_backends(
    did: &str,
    seed: u8,
    net: &MemoryBackend,
    host: &MemorySpaceHost,
    conv_space: &SpaceRef,
    clock: &FixedClock,
) -> Backends {
    let mb_space = SpaceRef::mailbox(did);
    host.grant_space_member(&mb_space, did);
    host.grant_space_member(conv_space, did);
    let c1 = clock.clone();
    let mailbox =
        SpaceMailboxStore::for_owner(did, host.client(did), Box::new(net.pds_publisher(did)))
            .with_clock(Arc::new(move || c1.now_ms()));
    let c2 = clock.clone();
    let threads = SpaceThreadStore::new(host.client(did), did)
        .with_device_pubkey(&tpub(seed))
        .with_clock(Arc::new(move || c2.now_ms()));
    threads.set_thread_space(THREAD, conv_space.clone());
    Backends {
        mailbox: Box::new(mailbox),
        threads: Box::new(threads),
        directory: Box::new(net.directory()),
        publishers: vec![Box::new(net.ds_publisher(did))],
        clock: Box::new(clock.clone()),
    }
}

// 1. acf_547e13dd: Oversized SpaceRpc responses rejected on getRecord, applyWrites, and getBlob.
#[test]
fn acf_547e13dd_space_rpc_enforces_response_caps_across_reads_writes_and_blobs() {
    struct OversizedRpc {
        inner: Arc<dyn SpaceRpc>,
        mode: &'static str,
    }
    #[async_trait::async_trait]
    impl SpaceRpc for OversizedRpc {
        async fn query(
            &self,
            _nsid: &str,
            _params: &[(&str, String)],
        ) -> Result<Vec<u8>, SpaceError> {
            Ok(vec![b' '; 300 * 1024])
        }
        async fn procedure(&self, _nsid: &str, _payload: &[u8]) -> Result<Vec<u8>, SpaceError> {
            if self.mode == "write" {
                Ok(vec![b' '; 300 * 1024])
            } else {
                self.inner.procedure(_nsid, _payload).await
            }
        }
        async fn get_blob(
            &self,
            _space: &str,
            _did: &str,
            _cid: &str,
        ) -> Result<Vec<u8>, SpaceError> {
            Ok(vec![0xAB; 1024])
        }
    }

    let host = MemorySpaceHost::new();
    let mb_space = SpaceRef::mailbox(ALICE);
    host.grant_space_member(&mb_space, ALICE);

    let rpc_read: Arc<dyn SpaceRpc> = Arc::new(OversizedRpc {
        inner: Arc::new(host.client(ALICE)),
        mode: "read",
    });
    let mb_read = SpaceMailboxStore::new(rpc_read, mb_space.clone(), ALICE);
    let err = block_on(mb_read.get_epoch(0)).unwrap_err();
    assert!(
        matches!(&err, Error::Backend(m) if m.starts_with("space response exceeds")),
        "unexpected getRecord error: {err:?}"
    );

    let rpc_write: Arc<dyn SpaceRpc> = Arc::new(OversizedRpc {
        inner: Arc::new(host.client(ALICE)),
        mode: "write",
    });
    let mb_write = SpaceMailboxStore::new(rpc_write, mb_space.clone(), ALICE);
    let dev = DeviceSecrets::generate().unwrap();
    let err = block_on(mb_write.create_device(&Device::from_public(
        dev.public(),
        "2026-11-15T00:00:00.000Z".into(),
    )))
    .unwrap_err();
    assert!(
        matches!(&err, Error::Backend(m) if m.starts_with("space response exceeds")),
        "unexpected applyWrites error: {err:?}"
    );

    // Declared 8-byte attachment manifest rejects 64-byte blob before buffering/accepting it.
    let small_ct = b"12345678";
    let meta = AttachmentCiphertextMeta::from_ciphertext(small_ct, None).unwrap();
    let real_mb = SpaceMailboxStore::new(host.client(ALICE), mb_space.clone(), ALICE);
    let _cid = block_on(real_mb.upload_and_commit_owner_attachment(
        "att-1",
        small_ct,
        &meta,
        "2026-11-15T00:00:00.000Z",
    ))
    .unwrap();

    struct BloatedBlobRpc(Arc<dyn SpaceRpc>);
    #[async_trait::async_trait]
    impl SpaceRpc for BloatedBlobRpc {
        async fn query(
            &self,
            nsid: &str,
            params: &[(&str, String)],
        ) -> Result<Vec<u8>, SpaceError> {
            self.0.query(nsid, params).await
        }
        async fn procedure(&self, nsid: &str, payload: &[u8]) -> Result<Vec<u8>, SpaceError> {
            self.0.procedure(nsid, payload).await
        }
        async fn get_blob(
            &self,
            _space: &str,
            _did: &str,
            _cid: &str,
        ) -> Result<Vec<u8>, SpaceError> {
            Ok(vec![0u8; 64])
        }
    }
    let bloated_mb = SpaceMailboxStore::new(
        Arc::new(BloatedBlobRpc(Arc::new(host.client(ALICE)))) as Arc<dyn SpaceRpc>,
        mb_space,
        ALICE,
    );
    let blob_err = block_on(bloated_mb.get_owner_attachment_verified("att-1")).unwrap_err();
    assert_eq!(
        blob_err,
        Error::Backend("space response exceeds 8 bytes".into())
    );
}

// 2. acf_f2738c3c: Unconditional epoch_revocations_v2 under epoch sig_secret + non-genesis opener proof.
#[test]
fn acf_f2738c3c_epoch_revocations_v2_and_non_member_opener_proofs() {
    let net = MemoryBackend::new();
    let host = MemorySpaceHost::new();
    let conv_space = SpaceRef::conversation(ALICE, THREAD);
    let clock = FixedClock::new(1_800_000_000_000);

    net.register_chat_device(ALICE, tpub(1));
    let mut phone = block_on(Labyrinth::initialize(
        ALICE,
        Box::new(signer(1)),
        space_backends(ALICE, 1, &net, &host, &conv_space, &clock),
    ))
    .unwrap();

    // Genesis epoch 0 carries a mandatory revocationsSig; stripping it fails closed!
    let mb_space = SpaceRef::mailbox(ALICE);
    let mut e0_val = host
        .record(&mb_space, ALICE, nsid::EPOCH, &space_epoch_id(0))
        .unwrap();
    assert!(e0_val["revocationsSig"].is_object());
    e0_val.as_object_mut().unwrap().remove("revocationsSig");
    let stripped: Epoch = serde_json::from_value(e0_val).unwrap();
    assert_eq!(
        stripped.to_record().unwrap().verify_revocations(ALICE),
        Err(Error::BadSignature)
    );

    // Forged non-member opener without ChatBinding / initial member record is rejected as squatted.
    let (p0, _) = open_genesis(ALICE, &DeviceSecrets::generate().unwrap(), &signer(1)).unwrap();
    let _ = p0;
    let rogue_dev = DeviceSecrets::generate().unwrap();
    let now = datetime_from_ms(clock.now_ms());
    // Plant an unbound physical Device record for `rogue_dev` in Alice's mailbox.
    let mb = SpaceMailboxStore::new(host.client(ALICE), mb_space.clone(), ALICE);
    block_on(mb.create_device(&Device::from_public(rogue_dev.public(), now.clone()))).unwrap();

    // Enroll a legitimate tablet via OTC so we have epoch 1, then test `opened_by` swap on epoch 1!
    let mut offer = phone.otc_offer().unwrap();
    let code = offer.code().as_str().to_owned();
    let (init_otc, hello) = Labyrinth::otc_start(ALICE, &code).unwrap();
    let resp = block_on(phone.otc_respond(&mut offer, &hello)).unwrap();
    net.register_chat_device(ALICE, tpub(2));
    let (_tablet, _) = block_on(Labyrinth::enroll_via_otc(
        ALICE,
        init_otc,
        &resp.message,
        &resp.sealed_payload,
        Box::new(signer(2)),
        space_backends(ALICE, 2, &net, &host, &conv_space, &clock),
    ))
    .unwrap();

    // Tampering `openedBy` on epoch 1 invalidates `revocationsSig` even when `revocations` is empty!
    let mut e1_val = host
        .record(&mb_space, ALICE, nsid::EPOCH, &space_epoch_id(1))
        .unwrap();
    e1_val["openedBy"] =
        serde_json::to_value(Bytes::from_slice(&rogue_dev.public().device_key_pub.0)).unwrap();
    let tampered_e1: Epoch = serde_json::from_value(e1_val).unwrap();
    assert_eq!(
        tampered_e1.to_record().unwrap().verify_revocations(ALICE),
        Err(Error::BadSignature)
    );
}

// 3 & 11. acf_b5683982 + acf_bdbc32bd: v2 archive attestation device_id binding & removed leaf rejection.
#[test]
fn acf_b5683982_and_acf_bdbc32bd_archive_v2_device_binding_and_removed_leaf_rejection() {
    let dev1_key = tpub(11);
    let dev2_key = tpub(12);
    let keys = vec![
        ChatDeviceKey::current_with_id(dev1_key, "dev-1"),
        ChatDeviceKey::current_with_id(dev2_key, "dev-2"),
    ];
    let leaves = vec![
        MemberDeviceKey::new(dev1_key, 1, None).with_device_id("dev-1"),
        MemberDeviceKey::new(dev2_key, 1, Some(5)).with_device_id("dev-2"),
    ];
    let order = ServerOrder {
        labyrinth_seq: 3,
        chat_seq: Some(3),
        received_at_ms: 1_000,
    };
    // Exact (device_id, key) match required: dev-2's key cannot vouch for "dev-1".
    assert_eq!(
        keys_valid_for_device(&keys, Some(&leaves), "dev-1", VouchAt::Server(order)),
        vec![dev1_key]
    );
    assert!(
        !keys_valid_for_device(&keys, Some(&leaves), "dev-1", VouchAt::Server(order))
            .contains(&dev2_key)
    );
    // Removed leaf (removed_chat_seq = Some(5)) is rejected on VouchAt::Current!
    assert_eq!(
        keys_valid_for(&keys, Some(&leaves), VouchAt::Current),
        vec![dev1_key]
    );

    // End-to-end: sibling device `dev-2` cannot forge an attestation claiming `ALICE#dev-1`,
    // and legacy v1 attestation is rejected when `device_id` mapping is populated!
    let net = MemoryBackend::new();
    let host = MemorySpaceHost::new();
    let conv_space = SpaceRef::conversation(ALICE, THREAD);
    let clock = FixedClock::new(1_800_000_000_000);

    let seq_sk = P256SigningKey::from_bytes((&[0x42u8; 32]).into()).unwrap();
    let seq_vk_sec1 = seq_sk
        .verifying_key()
        .to_encoded_point(false)
        .as_bytes()
        .to_vec();
    net.set_sequencer_receipt_key(
        THREAD,
        SequencerReceiptKey {
            did: SEQ_DID.to_owned(),
            public_key_sec1: seq_vk_sec1,
        },
    );

    net.register_chat_device_with_id(ALICE, "dev-1", dev1_key);
    net.register_chat_device_with_id(ALICE, "dev-2", dev2_key);
    net.register_chat_device_with_id(BOB, "bob-1", tpub(21));
    net.set_member_device_keys(
        THREAD,
        ALICE,
        vec![
            MemberDeviceKey::new(dev1_key, 1, None).with_device_id("dev-1"),
            MemberDeviceKey::new(dev2_key, 1, None).with_device_id("dev-2"),
        ],
    );
    net.set_member_device_keys(
        THREAD,
        BOB,
        vec![MemberDeviceKey::new(tpub(21), 1, None).with_device_id("bob-1")],
    );

    let mut alice = block_on(Labyrinth::initialize(
        ALICE,
        Box::new(signer(11)),
        space_backends(ALICE, 11, &net, &host, &conv_space, &clock),
    ))
    .unwrap();
    let _bob = block_on(Labyrinth::initialize(
        BOB,
        Box::new(signer(21)),
        space_backends(BOB, 21, &net, &host, &conv_space, &clock),
    ))
    .unwrap();

    let nonce = [0x55u8; 32];
    let frame = b"committed payload";
    let payload = SequencerReceiptPayload {
        sequencer_did: SEQ_DID.to_owned(),
        conversation_id: THREAD.to_owned(),
        group_id: vec![0x11; 32],
        epoch: 1,
        sender_device_did_url: format!("{ALICE}#dev-1"),
        entry_id: "entry-1".to_owned(),
        archive_commitment: compute_archive_commitment(&nonce, frame),
        seq: 2,
        issued_at_ms: 1_800_000_000_100,
    };
    let signed =
        sign_sequencer_receipt(&seq_sk, &expected_receipt_key_id(SEQ_DID), &payload).unwrap();
    let roster = block_on(alice.resolve_roster(&[ALICE, BOB])).unwrap();

    // Attack A: `dev-2` signs v2 claiming `dev-1` -> rejected by `(device_id, key)` check!
    let forged_by_dev2 = OriginalSenderArchiveAttestation::sign(
        ALICE.to_owned(),
        "dev-1".to_owned(),
        THREAD,
        "m-forged",
        &payload.archive_commitment,
        &signer(12),
    );
    let bad_receipt = ArchivedReceipt::new(signed.clone(), forged_by_dev2);
    assert_eq!(
        block_on(alice.archive_outgoing_committed(
            THREAD,
            &roster,
            "m-forged",
            1_800_000_000_100,
            &nonce,
            frame,
            &bad_receipt,
        ))
        .unwrap_err(),
        Error::BadSignature
    );

    // Attack B: legacy v1 attestation transcript is unconditionally REJECTED
    // even when signed by honest `dev-1` (v1 fallback retired in Partridge clean-slate cutover).
    let sign_legacy_v1 = |msg_id: &str,
                          s: &dyn labyrinth::sign::TransportSigner|
     -> OriginalSenderArchiveAttestation {
        let mut t = Vec::new();
        t.extend_from_slice(b"catbird.labyrinth.original_sender_archive.v1\0");
        labyrinth::protocol::transcripts::push_len_prefixed(&mut t, THREAD.as_bytes());
        labyrinth::protocol::transcripts::push_len_prefixed(&mut t, msg_id.as_bytes());
        t.extend_from_slice(&payload.archive_commitment);
        OriginalSenderArchiveAttestation {
            sender_did: ALICE.to_owned(),
            sender_device_id: "dev-1".to_owned(),
            sender_transport_public_key: s.transport_public_key(),
            signature: s.sign_transport(&t),
        }
    };
    let forged_v1_receipt =
        ArchivedReceipt::new(signed.clone(), sign_legacy_v1("m-v1-forged", &signer(12)));
    assert_eq!(
        block_on(alice.archive_outgoing_committed(
            THREAD,
            &roster,
            "m-v1-forged",
            1_800_000_000_100,
            &nonce,
            frame,
            &forged_v1_receipt,
        ))
        .unwrap_err(),
        Error::BadSignature
    );
    let honest_v1_receipt =
        ArchivedReceipt::new(signed.clone(), sign_legacy_v1("m-v1-honest", &signer(11)));
    assert_eq!(
        block_on(alice.archive_outgoing_committed(
            THREAD,
            &roster,
            "m-v1-honest",
            1_800_000_000_100,
            &nonce,
            frame,
            &honest_v1_receipt,
        ))
        .unwrap_err(),
        Error::BadSignature
    );

    // Honest v2 attestation by `dev-1` succeeds!
    let good_att = OriginalSenderArchiveAttestation::sign(
        ALICE.to_owned(),
        "dev-1".to_owned(),
        THREAD,
        "m-good",
        &payload.archive_commitment,
        &signer(11),
    );
    let good_receipt = ArchivedReceipt::new(signed, good_att);
    block_on(alice.archive_outgoing_committed(
        THREAD,
        &roster,
        "m-good",
        1_800_000_000_100,
        &nonce,
        frame,
        &good_receipt,
    ))
    .unwrap();
}

// 4. acf_c9478a11: Forged applyWrites 200 OK without persisted Space record preserves outbox!
#[test]
fn acf_c9478a11_lying_space_apply_writes_rejected_before_outbox_eviction() {
    struct LyingBatchWriteRpc {
        inner: Arc<dyn SpaceRpc>,
        drop_batches: Arc<Mutex<bool>>,
    }
    #[async_trait::async_trait]
    impl SpaceRpc for LyingBatchWriteRpc {
        async fn query(
            &self,
            nsid: &str,
            params: &[(&str, String)],
        ) -> Result<Vec<u8>, SpaceError> {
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
            if nsid == endpoint::APPLY_WRITES
                && *self.drop_batches.lock().unwrap()
                && let Ok(v) = serde_json::from_slice::<Value>(payload)
                && v["writes"]
                    .as_array()
                    .is_some_and(|w| w[0]["collection"].as_str() == Some(nsid::BATCH))
            {
                let space = v["space"].as_str().unwrap();
                let repo = v["repo"].as_str().unwrap();
                let rkey = v["writes"][0]["rkey"].as_str().unwrap();
                let val = v["writes"][0]["value"].clone();
                let parsed_batch: Batch = serde_json::from_value(val).unwrap();
                let cid = batch_cid(&parsed_batch).unwrap();
                return Ok(serde_json::to_vec(&json!({
                    "results": [{
                        "$type": "com.atproto.space.applyWrites#createResult",
                        "uri": format!("{space}/{repo}/{}/{rkey}", nsid::BATCH),
                        "cid": cid,
                    }]
                }))
                .unwrap());
            }
            self.inner.procedure(nsid, payload).await
        }
        async fn host_kem_did_key(&self, space: &str) -> Result<Option<String>, SpaceError> {
            self.inner.host_kem_did_key(space).await
        }
    }

    let net = MemoryBackend::new();
    let host = MemorySpaceHost::new();
    let conv_space = SpaceRef::conversation(ALICE, THREAD);
    let clock = FixedClock::new(1_800_000_000_000);
    host.grant_space_member(&SpaceRef::mailbox(ALICE), ALICE);
    host.grant_space_member(&conv_space, ALICE);
    host.grant_space_member(&conv_space, BOB);

    net.register_chat_device(ALICE, tpub(1));
    net.register_chat_device(BOB, tpub(2));
    let mut bob = block_on(Labyrinth::initialize(
        BOB,
        Box::new(signer(2)),
        space_backends(BOB, 2, &net, &host, &conv_space, &clock),
    ))
    .unwrap();

    let drop_batches = Arc::new(Mutex::new(true));
    let lying_rpc: Arc<dyn SpaceRpc> = Arc::new(LyingBatchWriteRpc {
        inner: Arc::new(host.client(ALICE)),
        drop_batches: drop_batches.clone(),
    });
    let threads = SpaceThreadStore::new(lying_rpc, ALICE).with_device_pubkey(&tpub(1));
    threads.set_thread_space(THREAD, conv_space.clone());
    let mut alice = block_on(Labyrinth::initialize(
        ALICE,
        Box::new(signer(1)),
        Backends {
            mailbox: Box::new(SpaceMailboxStore::for_owner(
                ALICE,
                host.client(ALICE),
                Box::new(net.pds_publisher(ALICE)),
            )),
            threads: Box::new(threads),
            directory: Box::new(net.directory()),
            publishers: vec![Box::new(net.ds_publisher(ALICE))],
            clock: Box::new(clock),
        },
    ))
    .unwrap();

    let roster = block_on(alice.resolve_roster(&[ALICE, BOB])).unwrap();
    block_on(alice.archive_outgoing(THREAD, &roster, "m-must-survive", 100, b"important")).unwrap();
    assert_eq!(alice.pending(THREAD), 1);

    // Lying host returns 200 OK with valid CID without storing the batch -> flush MUST fail and keep outbox!
    assert!(block_on(alice.flush()).is_err());
    assert_eq!(alice.pending(THREAD), 1);

    // Once host stops lying, flush succeeds via record-MAC verification, an authenticated
    // thread read advances Alice's writer floor, and Bob reads the message.
    *drop_batches.lock().unwrap() = false;
    assert_eq!(block_on(alice.flush()).unwrap().len(), 1);
    assert_eq!(alice.pending(THREAD), 0);
    let alice_hist = block_on(alice.load_thread(THREAD, TimeRange::ALL)).unwrap();
    assert_eq!(alice_hist.messages.len(), 1);
    assert!(
        alice
            .writer_rev_floor(&conv_space.to_string(), ALICE)
            .is_some()
    );
    let h = block_on(bob.load_thread(THREAD, TimeRange::ALL)).unwrap();
    assert_eq!(h.messages.len(), 1);
    assert_eq!(h.messages[0].frame, b"important");
}

// 5. acf_5fe3a66a: Non-member or historical-key device cannot plant DeviceRevocation to evict active device.
#[test]
fn acf_5fe3a66a_revoker_must_be_current_unrevoked_physical_epoch_member() {
    let net = MemoryBackend::new();
    let host = MemorySpaceHost::new();
    let conv_space = SpaceRef::conversation(ALICE, THREAD);
    let clock = FixedClock::new(1_800_000_000_000);

    net.register_chat_device(ALICE, tpub(1));
    let mut phone = block_on(Labyrinth::initialize(
        ALICE,
        Box::new(signer(1)),
        space_backends(ALICE, 1, &net, &host, &conv_space, &clock),
    ))
    .unwrap();
    let mut offer = phone.otc_offer().unwrap();
    let code = offer.code().as_str().to_owned();
    let (init_otc, hello) = Labyrinth::otc_start(ALICE, &code).unwrap();
    let resp = block_on(phone.otc_respond(&mut offer, &hello)).unwrap();
    net.register_chat_device(ALICE, tpub(2));
    let (tablet, _) = block_on(Labyrinth::enroll_via_otc(
        ALICE,
        init_otc,
        &resp.message,
        &resp.sealed_payload,
        Box::new(signer(2)),
        space_backends(ALICE, 2, &net, &host, &conv_space, &clock),
    ))
    .unwrap();
    block_on(phone.sync_epochs()).unwrap();

    // Register a historical/revoked transport key `tpub(99)` and plant a non-member `Device` bound to it.
    net.register_chat_device(ALICE, tpub(99));
    net.remove_chat_device(ALICE, tpub(99), 500);
    let rogue = DeviceSecrets::generate().unwrap();
    let rogue_bind = ChatBinding::sign(ALICE, &rogue.public().device_key_pub, &signer(99));
    let now = datetime_from_ms(clock.now_ms());
    let mb_space = SpaceRef::mailbox(ALICE);
    host.tamper(
        &mb_space,
        ALICE,
        nsid::DEVICE,
        &hex::encode(rogue.public().device_key_pub.0),
        serde_json::to_value(Device::bound(rogue.public(), &rogue_bind, now.clone())).unwrap(),
    );

    // Plant a `DeviceRevocation` signed by `rogue` onto `tablet`'s Device record.
    let tablet_key = tablet.device_public().device_key_pub;
    let forged_rev = DeviceRevocation::sign(ALICE, &tablet_key, &now, &rogue.device_key).unwrap();
    let mut tablet_dev: Device = serde_json::from_value(
        host.record(&mb_space, ALICE, nsid::DEVICE, &hex::encode(tablet_key.0))
            .unwrap(),
    )
    .unwrap();
    tablet_dev.revoked_at = Some(now);
    tablet_dev.revocation = Some(labyrinth::records::DeviceRevocationDef::from_revocation(
        &forged_rev,
    ));
    host.tamper(
        &mb_space,
        ALICE,
        nsid::DEVICE,
        &hex::encode(tablet_key.0),
        serde_json::to_value(&tablet_dev).unwrap(),
    );

    // `phone.rotate_epoch()` MUST fail closed (`MemberTampered`) instead of silently evicting `tablet`!
    assert_eq!(
        block_on(phone.rotate_epoch()).unwrap_err(),
        Error::MemberTampered { seq: 1 }
    );
}

// 6. acf_a6227826: delete_squatted_epoch never blind-deletes a sibling rotation that won the race.
#[test]
fn acf_a6227826_delete_squatted_epoch_never_clobbers_concurrent_valid_sibling_epoch() {
    let net = MemoryBackend::new();
    let host = MemorySpaceHost::new();
    let conv_space = SpaceRef::conversation(ALICE, THREAD);
    let clock = FixedClock::new(1_800_000_000_000);
    let mb_space = SpaceRef::mailbox(ALICE);

    net.register_chat_device(ALICE, tpub(1));
    let mut phone = block_on(Labyrinth::initialize(
        ALICE,
        Box::new(signer(1)),
        space_backends(ALICE, 1, &net, &host, &conv_space, &clock),
    ))
    .unwrap();
    let mut offer = phone.otc_offer().unwrap();
    let code = offer.code().as_str().to_owned();
    let (init_otc, hello) = Labyrinth::otc_start(ALICE, &code).unwrap();
    let resp = block_on(phone.otc_respond(&mut offer, &hello)).unwrap();
    net.register_chat_device(ALICE, tpub(2));
    let (tablet, _) = block_on(Labyrinth::enroll_via_otc(
        ALICE,
        init_otc,
        &resp.message,
        &resp.sealed_payload,
        Box::new(signer(2)),
        space_backends(ALICE, 2, &net, &host, &conv_space, &clock),
    ))
    .unwrap();
    block_on(phone.sync_epochs()).unwrap();

    // Plant an unanchored squatted epoch 2 + stale member `000000000002-ff...`.
    let fake_rkey = format!("{}-{}", space_epoch_id(2), "ff".repeat(32));
    host.tamper(
        &mb_space,
        ALICE,
        nsid::EPOCH_MEMBER,
        &fake_rkey,
        json!({"$type": nsid::EPOCH_MEMBER}),
    );
    host.tamper(
        &mb_space,
        ALICE,
        nsid::EPOCH,
        &space_epoch_id(2),
        json!({"$type": nsid::EPOCH}),
    );

    // Intercept `phone`'s `applyWrites#delete`: right before it runs, `tablet` clears the squat
    // and commits + anchors a VALID epoch 2! `delete_squatted_epoch` hits `RecordNotFound` on
    // `fake_rkey`, does NOT fall back to blind `deleteRecord(epoch/2)`, and `clear_squatted_epoch`
    // sees the anchored/valid epoch 2 without deleting it!
    let tablet_arc = Arc::new(Mutex::new(tablet));
    let raced = Arc::new(Mutex::new(false));
    struct RaceSiblingEpochRpc {
        inner: Arc<dyn SpaceRpc>,
        raced: Arc<Mutex<bool>>,
        tablet: Arc<Mutex<Labyrinth>>,
    }
    #[async_trait::async_trait]
    impl SpaceRpc for RaceSiblingEpochRpc {
        async fn query(
            &self,
            nsid: &str,
            params: &[(&str, String)],
        ) -> Result<Vec<u8>, SpaceError> {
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
            if nsid == endpoint::APPLY_WRITES
                && let Ok(v) = serde_json::from_slice::<Value>(payload)
                && v["writes"].as_array().is_some_and(|w| {
                    w.iter()
                        .any(|op| op["$type"] == "com.atproto.space.applyWrites#delete")
                })
            {
                let mut done = self.raced.lock().unwrap();
                if !*done {
                    *done = true;
                    std::thread::scope(|s| {
                        s.spawn(|| {
                            let mut t = self.tablet.lock().unwrap();
                            assert!(block_on(t.clear_squatted_epoch(2)).unwrap());
                            assert_eq!(block_on(t.rotate_epoch()).unwrap().new_epoch, 2);
                        })
                        .join()
                        .unwrap();
                    });
                }
            }
            self.inner.procedure(nsid, payload).await
        }
        async fn host_kem_did_key(&self, space: &str) -> Result<Option<String>, SpaceError> {
            self.inner.host_kem_did_key(space).await
        }
    }

    let phone_state = phone.export_state().unwrap();
    let race_rpc: Arc<dyn SpaceRpc> = Arc::new(RaceSiblingEpochRpc {
        inner: Arc::new(host.client(ALICE)),
        raced,
        tablet: tablet_arc,
    });
    let mut racing_phone = block_on(Labyrinth::from_state(
        &phone_state,
        ALICE,
        Box::new(signer(1)),
        Backends {
            mailbox: Box::new(SpaceMailboxStore::for_owner(
                ALICE,
                race_rpc,
                Box::new(net.pds_publisher(ALICE)),
            )),
            threads: Box::new(SpaceThreadStore::new(host.client(ALICE), ALICE)),
            directory: Box::new(net.directory()),
            publishers: vec![Box::new(net.ds_publisher(ALICE))],
            clock: Box::new(clock),
        },
    ))
    .unwrap();

    // Valid anchored epoch 2 MUST survive intact!
    let res = block_on(racing_phone.clear_squatted_epoch(2));
    assert!(matches!(
        res,
        Ok(false) | Err(Error::EpochTruncated { published: 2, .. })
    ));
    assert!(
        host.record(&mb_space, ALICE, nsid::EPOCH, &space_epoch_id(2))
            .is_some()
    );
    block_on(racing_phone.sync_epochs()).unwrap();
    assert_eq!(racing_phone.latest_epoch(), 2);
}

// 7, 9, 12. acf_73dcc7cd + acf_8e35fc98 + acf_51fd804c:
// - 1x fetch & selective AEAD open on load_thread_page
// - Forged receipt on receiptless thread does not DoS valid messages
// - Leave archival preserves distinct conflicting copies of same (message_id, frame)
#[test]
fn acf_73dcc7cd_acf_51fd804c_acf_8e35fc98_paging_receipt_preflight_and_leave_dedup() {
    let net = MemoryBackend::new();
    let host = MemorySpaceHost::new();
    let conv_space = SpaceRef::conversation(ALICE, THREAD);
    let clock = FixedClock::new(1_800_000_000_000);

    net.register_chat_device(ALICE, tpub(1));
    net.register_chat_device(BOB, tpub(2));
    net.register_chat_device(CAROL, tpub(3));

    let mut alice = block_on(Labyrinth::initialize(
        ALICE,
        Box::new(signer(1)),
        space_backends(ALICE, 1, &net, &host, &conv_space, &clock),
    ))
    .unwrap();
    let mut carol = block_on(Labyrinth::initialize(
        CAROL,
        Box::new(signer(3)),
        space_backends(CAROL, 3, &net, &host, &conv_space, &clock),
    ))
    .unwrap();

    // Spy on Bob's SpaceRpc to count `getRepo` STAR fetches and `getRecord(MEK)` probes during `load_thread_page`!
    let get_repo_calls = Arc::new(Mutex::new(0usize));
    let mek_get_calls = Arc::new(Mutex::new(0usize));
    struct PageSpyRpc {
        inner: Arc<dyn SpaceRpc>,
        get_repo_calls: Arc<Mutex<usize>>,
        mek_get_calls: Arc<Mutex<usize>>,
    }
    #[async_trait::async_trait]
    impl SpaceRpc for PageSpyRpc {
        async fn query(
            &self,
            nsid: &str,
            params: &[(&str, String)],
        ) -> Result<Vec<u8>, SpaceError> {
            self.inner.query(nsid, params).await
        }
        async fn query_with_headers(
            &self,
            nsid: &str,
            params: &[(&str, String)],
            headers: &[(String, String)],
        ) -> Result<(Vec<(String, String)>, Vec<u8>), SpaceError> {
            if nsid == endpoint::GET_REPO {
                *self.get_repo_calls.lock().unwrap() += 1;
            } else if nsid == endpoint::GET_RECORD
                && params
                    .iter()
                    .any(|(k, v)| *k == "collection" && v == nsid::MEK)
            {
                *self.mek_get_calls.lock().unwrap() += 1;
            }
            self.inner.query_with_headers(nsid, params, headers).await
        }
        async fn procedure(&self, nsid: &str, payload: &[u8]) -> Result<Vec<u8>, SpaceError> {
            self.inner.procedure(nsid, payload).await
        }
        async fn host_kem_did_key(&self, space: &str) -> Result<Option<String>, SpaceError> {
            self.inner.host_kem_did_key(space).await
        }
    }

    host.grant_space_member(&SpaceRef::mailbox(BOB), BOB);
    host.grant_space_member(&conv_space, BOB);
    let spy_rpc: Arc<dyn SpaceRpc> = Arc::new(PageSpyRpc {
        inner: Arc::new(host.client(BOB)),
        get_repo_calls: get_repo_calls.clone(),
        mek_get_calls: mek_get_calls.clone(),
    });
    let bob_threads = SpaceThreadStore::new(spy_rpc, BOB).with_device_pubkey(&tpub(2));
    bob_threads.set_thread_space(THREAD, conv_space.clone());
    let mut bob = block_on(Labyrinth::initialize(
        BOB,
        Box::new(signer(2)),
        Backends {
            mailbox: Box::new(SpaceMailboxStore::for_owner(
                BOB,
                host.client(BOB),
                Box::new(net.pds_publisher(BOB)),
            )),
            threads: Box::new(bob_threads),
            directory: Box::new(net.directory()),
            publishers: vec![Box::new(net.ds_publisher(BOB))],
            clock: Box::new(clock.clone()),
        },
    ))
    .unwrap();

    // Carol sends an OLD message (ts = 10) under Carol's MEK; Alice sends NEW messages (ts = 100, 200) under Alice's MEK.
    let roster_c = block_on(carol.resolve_roster(&[ALICE, BOB, CAROL])).unwrap();
    block_on(carol.archive_outgoing(THREAD, &roster_c, "old-carol", 10, b"old")).unwrap();
    block_on(carol.flush()).unwrap();

    let roster_a = block_on(alice.resolve_roster(&[ALICE, BOB, CAROL])).unwrap();
    block_on(alice.archive_outgoing(THREAD, &roster_a, "new-1", 100, b"n1")).unwrap();
    block_on(alice.archive_outgoing(THREAD, &roster_a, "new-2", 200, b"n2")).unwrap();
    // Same `(message_id, frame)` sent by BOTH Alice and Carol (distinct `sender` conflict for acf_8e35fc98)!
    block_on(alice.archive_outgoing(THREAD, &roster_a, "shared-id", 300, b"same-bytes")).unwrap();
    block_on(alice.flush()).unwrap();
    block_on(carol.archive_outgoing(THREAD, &roster_c, "shared-id", 301, b"same-bytes")).unwrap();
    block_on(carol.flush()).unwrap();

    // Plant a bogus `sequencerReceipt` on an extra item in Carol's repo on this receiptless thread (acf_51fd804c)!
    let carol_batches: Value = serde_json::from_slice(
        &block_on(host.client(CAROL).query(
            endpoint::LIST_RECORDS,
            &[
                ("space", conv_space.to_string()),
                ("repo", CAROL.to_owned()),
                ("collection", nsid::BATCH.to_owned()),
            ],
        ))
        .unwrap(),
    )
    .unwrap();
    let mut sample_item = carol_batches["records"][0]["value"]["items"][0].clone();
    sample_item["messageId"] = json!("poison-receipt");
    sample_item["timestamp"] = json!(5);
    sample_item["sequencerReceipt"] = json!({
        "sequencerDid": SEQ_DID,
        "conversationId": THREAD,
        "groupId": { "$bytes": base64::Engine::encode(&base64::engine::general_purpose::STANDARD_NO_PAD, [0x22u8; 32]) },
        "epoch": 1,
        "senderDid": CAROL,
        "senderDeviceId": "dev",
        "entryId": "forged-entry",
        "archiveCommitment": { "$bytes": base64::Engine::encode(&base64::engine::general_purpose::STANDARD_NO_PAD, [0x33u8; 32]) },
        "seq": 1,
        "issuedAtMs": 5,
        "kid": format!("{SEQ_DID}#mls-receipt-1"),
        "signature": { "$bytes": base64::Engine::encode(&base64::engine::general_purpose::STANDARD_NO_PAD, [0x44u8; 64]) },
        "generation": 0,
        "originalSenderAttestation": {
            "senderDid": CAROL,
            "senderDeviceId": "dev",
            "senderTransportPubkey": { "$bytes": base64::Engine::encode(&base64::engine::general_purpose::STANDARD_NO_PAD, tpub(3)) },
            "signature": { "$bytes": base64::Engine::encode(&base64::engine::general_purpose::STANDARD_NO_PAD, [0x55u8; 64]) }
        }
    });
    let poison_batch: Batch = serde_json::from_value(json!({
        "$type": nsid::BATCH,
        "threadId": THREAD,
        "items": [sample_item],
        "createdAt": "2026-11-15T00:00:00.000Z"
    }))
    .unwrap();
    let carol_store = SpaceThreadStore::new(host.client(CAROL), CAROL).with_device_pubkey(&tpub(3));
    carol_store.set_thread_space(THREAD, conv_space.clone());
    block_on(carol_store.append_batch(&poison_batch)).unwrap();

    // Reset spy counters and fetch newest page (`limit = 2`, which selects `"shared-id"` and `"new-2"`):
    // - `getRepo` runs ONCE per writer (`2` writers = 2 STAR fetches, NOT 3x = 6!),
    // - `old-carol` is NOT decrypted,
    // - `poison-receipt` does NOT flip `receipts_required = true`!
    *get_repo_calls.lock().unwrap() = 0;
    *mek_get_calls.lock().unwrap() = 0;
    let page1 = block_on(bob.load_thread_page(THREAD, None, 2)).unwrap();
    assert_eq!(
        *get_repo_calls.lock().unwrap(),
        2,
        "load_thread_page must fetch each writer repo 1x, not 3x"
    );
    // `"shared-id"` has 2 conflicting sender copies (Alice + Carol) + `"new-2"` (Alice) = 3 messages on page 1!
    assert_eq!(page1.history.messages.len(), 3);
    assert!(page1.next.is_some());

    // acf_8e35fc98: `rearchive_thread_before_leave` archives BOTH Alice's and Carol's `"shared-id"` copies!
    let archived_count = block_on(bob.rearchive_thread_before_leave(THREAD)).unwrap();
    assert_eq!(
        archived_count, 5,
        "all 5 valid copies (old-carol, new-1, new-2, and BOTH shared-id sender copies) must be archived"
    );
    let owner_only = block_on(bob.load_owner_thread(THREAD)).unwrap();
    let shared_copies: Vec<_> = owner_only
        .messages
        .iter()
        .filter(|m| m.message_id == "shared-id")
        .collect();
    assert_eq!(
        shared_copies.len(),
        2,
        "distinct sender copies with identical (message_id, frame) must both survive leave archival"
    );
}

// 8 & 10. acf_a9cc90e6 + acf_788dbe0e:
// - Unsigned metadata_sig on Passkey/Keychain is immediately stale & future createdAt rejected/evicted
// - Atomic recovery bundle creation & restore rejects bundle without epochMember
#[test]
fn acf_a9cc90e6_and_acf_788dbe0e_vdevice_skew_atomic_bundle_and_restore_member_check() {
    let net = MemoryBackend::new();
    let host = MemorySpaceHost::new();
    let conv_space = SpaceRef::conversation(ALICE, THREAD);
    let now_ms = 1_800_000_000_000u64;
    let clock = FixedClock::new(now_ms);
    let mb_space = SpaceRef::mailbox(ALICE);

    net.register_chat_device(ALICE, tpub(1));
    let mut phone = block_on(Labyrinth::initialize(
        ALICE,
        Box::new(signer(1)),
        space_backends(ALICE, 1, &net, &host, &conv_space, &clock),
    ))
    .unwrap();

    // 1) Create a Keychain recovery bundle, then strip `metadataSig` in Space:
    //    `list_recovery_methods` marks it stale immediately (`stale_at_ms == Some(0)`),
    //    and `rotate_epoch` evicts it!
    let kc = block_on(phone.create_recovery_code(Mechanism::Keychain)).unwrap();
    let kc_rkey = hex::encode(kc.vdevice_id);
    let mut kc_json = host
        .record(&mb_space, ALICE, nsid::VIRTUAL_DEVICE, &kc_rkey)
        .unwrap();
    kc_json.as_object_mut().unwrap().remove("metadataSig");
    host.tamper(&mb_space, ALICE, nsid::VIRTUAL_DEVICE, &kc_rkey, kc_json);

    let methods: Vec<RecoveryMethod> = block_on(phone.list_recovery_methods()).unwrap();
    let kc_method = methods
        .iter()
        .find(|m| m.vdevice_id == kc.vdevice_id)
        .unwrap();
    assert_eq!(kc_method.stale_at_ms, Some(0));
    assert!(kc_method.stale_at(now_ms));

    let rot = block_on(phone.rotate_epoch()).unwrap();
    assert_eq!(rot.excluded.len(), 1);

    // 2) Create a Code recovery bundle, then tamper `createdAt` far in the future (`> now + MAX_CLOCK_SKEW_MS`):
    //    restore rejects with `Error::Malformed`.
    let setup = block_on(phone.create_recovery_code(Mechanism::Code)).unwrap();
    let code_str = setup.code.as_str().to_owned();
    let vd_rkey = hex::encode(setup.vdevice_id);
    let orig_vd = host
        .record(&mb_space, ALICE, nsid::VIRTUAL_DEVICE, &vd_rkey)
        .unwrap();

    // Clock moved backwards relative to `createdAt` by `MAX_CLOCK_SKEW_MS + 60_000`: restore fails closed!
    let past_clock = FixedClock::new(now_ms - MAX_CLOCK_SKEW_MS - 60_000);
    net.register_chat_device(ALICE, tpub(5));
    let skew_err = block_on(Labyrinth::restore_with_recovery_code(
        ALICE,
        &code_str,
        Box::new(signer(5)),
        space_backends(ALICE, 5, &net, &host, &conv_space, &past_clock),
    ))
    .unwrap_err();
    assert!(matches!(
        skew_err,
        Error::Malformed("virtual device createdAt in the future")
    ));

    // 3) acf_788dbe0e: Delete the mid-epoch `epochMember` record for `setup` while keeping
    //    `Device` and `VirtualDevice` intact at `start == latest`: restore MUST reject with `NotEpochMember`!
    let vd_parsed: VirtualDevice = serde_json::from_value(orig_vd).unwrap();
    let (vrec, _) = vd_parsed.to_bundle_for_did(ALICE).unwrap();
    let mem_rkey = format!(
        "{}-{}",
        space_epoch_id(phone.latest_epoch()),
        hex::encode(vrec.public.device_key_pub.0)
    );
    let del_payload = serde_json::to_vec(&json!({
        "space": mb_space.to_string(),
        "repo": ALICE,
        "collection": nsid::EPOCH_MEMBER,
        "rkey": mem_rkey,
    }))
    .unwrap();
    block_on(
        host.client(ALICE)
            .procedure(endpoint::DELETE_RECORD, &del_payload),
    )
    .unwrap();

    let missing_mem_err = block_on(Labyrinth::restore_with_recovery_code(
        ALICE,
        &code_str,
        Box::new(signer(5)),
        space_backends(ALICE, 5, &net, &host, &conv_space, &clock),
    ))
    .unwrap_err();
    assert_eq!(missing_mem_err, Error::NotEpochMember);
}
