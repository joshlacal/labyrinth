//! Integration tests for `CB-44` (offline I13 receipt + multi-DS migration +
//! offline CB-27 device bindings + LBYS & ThreadBindings persistence),
//! `CB-45` (ShardReadStatus, missing_receipt_seqs, ownerBatch gap merge,
//! checkpoint_thread_to_owner_mailbox idempotency), and
//! `CB-47` (offline-tolerant own-chain verification in CompositeDirectory).

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use futures::executor::block_on;
use labyrinth::Error;
use labyrinth::client::{
    Backends, CompositeDirectory, Labyrinth, MessageSource, ShardReadStatus, SystemClock,
};
use labyrinth::message::{ArchivedReceipt, OriginalSenderArchiveAttestation};
use labyrinth::protocol::{
    MemberDeviceKeyBinding, SequencerReceiptKeyBinding,
    receipt::{
        SequencerReceiptPayload, compute_archive_commitment, expected_receipt_key_id,
        sign_sequencer_receipt,
    },
};
use labyrinth::sign::{Ed25519Transport, TransportSigner as _};
use labyrinth::store::space::host::MemorySpaceHost;
use labyrinth::store::space::{SpaceMailboxStore, SpaceRef, SpaceThreadStore};
use labyrinth::store::{
    AuthorQuarantine, ChatDeviceKey, MailboxDirectory, MemberDeviceKey, MemoryBackend,
    QuarantineReason, SequencerReceiptKey, Stored, ThreadStore, TimeRange,
};
use p256::ecdsa::SigningKey;

const CONVO_ID: &str = "decouple-conv-1";
const ALICE: &str = "did:plc:alicedecouple0000000000000";
const BOB: &str = "did:plc:bobdecouple000000000000000";
const ALICE_DEV: &str = "dev-alice-1";
const DS1: &str = "did:web:ds1.catbird.test";
const DS2: &str = "did:web:ds2.catbird.test";

fn transport(seed: u8) -> Ed25519Transport {
    Ed25519Transport(ed25519_dalek::SigningKey::from_bytes(&[seed; 32]))
}

struct ToggleDeadDirectory {
    inner: Box<dyn MailboxDirectory>,
    dead_ds: Arc<AtomicBool>,
    ds_receipt_lookups: Arc<AtomicUsize>,
    ds_device_lookups: Arc<AtomicUsize>,
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl MailboxDirectory for ToggleDeadDirectory {
    async fn latest(
        &self,
        did: &str,
    ) -> labyrinth::Result<Option<labyrinth::mailbox::EpochPublic>> {
        if self.dead_ds.load(Ordering::SeqCst) {
            return Err(Error::Backend("directory unreachable".into()));
        }
        self.inner.latest(did).await
    }

    async fn epoch(
        &self,
        did: &str,
        seq: u64,
    ) -> labyrinth::Result<Option<labyrinth::mailbox::EpochPublic>> {
        if self.dead_ds.load(Ordering::SeqCst) {
            return Err(Error::Backend("directory unreachable".into()));
        }
        self.inner.epoch(did, seq).await
    }

    async fn device_transport_keys(&self, did: &str) -> labyrinth::Result<Vec<ChatDeviceKey>> {
        self.ds_device_lookups.fetch_add(1, Ordering::SeqCst);
        if self.dead_ds.load(Ordering::SeqCst) {
            return Err(Error::Backend("ds dead".into()));
        }
        self.inner.device_transport_keys(did).await
    }

    async fn member_device_keys(
        &self,
        thread_id: &str,
        did: &str,
    ) -> labyrinth::Result<Option<Vec<MemberDeviceKey>>> {
        self.ds_device_lookups.fetch_add(1, Ordering::SeqCst);
        if self.dead_ds.load(Ordering::SeqCst) {
            return Err(Error::Backend("ds dead".into()));
        }
        self.inner.member_device_keys(thread_id, did).await
    }

    async fn sequencer_receipt_key(
        &self,
        thread_id: &str,
    ) -> labyrinth::Result<Option<SequencerReceiptKey>> {
        self.ds_receipt_lookups.fetch_add(1, Ordering::SeqCst);
        if self.dead_ds.load(Ordering::SeqCst) {
            return Err(Error::Backend("ds dead".into()));
        }
        self.inner.sequencer_receipt_key(thread_id).await
    }

    async fn sequencer_receipt_key_by_id(
        &self,
        thread_id: &str,
        expected_authority: &str,
        key_id: &str,
    ) -> labyrinth::Result<Option<SequencerReceiptKey>> {
        self.ds_receipt_lookups.fetch_add(1, Ordering::SeqCst);
        if self.dead_ds.load(Ordering::SeqCst) {
            return Err(Error::Backend("ds dead".into()));
        }
        self.inner
            .sequencer_receipt_key_by_id(thread_id, expected_authority, key_id)
            .await
    }
}

#[allow(clippy::too_many_arguments)]
fn make_receipt(
    sk: &SigningKey,
    sequencer_did: &str,
    sender_did: &str,
    sender_dev: &str,
    transport_seed: u8,
    epoch: u64,
    seq: u64,
    msg_id: &str,
    frame_nonce: &[u8; 32],
    frame: &[u8],
) -> ArchivedReceipt {
    let payload = SequencerReceiptPayload {
        sequencer_did: sequencer_did.to_owned(),
        conversation_id: CONVO_ID.to_owned(),
        group_id: vec![0x77; 32],
        epoch,
        sender_device_did_url: format!("{sender_did}#{sender_dev}"),
        entry_id: format!("entry-{seq}"),
        archive_commitment: compute_archive_commitment(frame_nonce, frame),
        seq,
        issued_at_ms: 1_791_200_000_000 + (seq as i64) * 1000,
    };
    let signed = sign_sequencer_receipt(sk, &expected_receipt_key_id(sequencer_did), &payload)
        .expect("sign receipt");
    let att = OriginalSenderArchiveAttestation::sign(
        sender_did.to_owned(),
        sender_dev.to_owned(),
        CONVO_ID,
        msg_id,
        &payload.archive_commitment,
        &transport(transport_seed),
    );
    ArchivedReceipt {
        signed,
        generation: 1,
        original_sender_attestation: att,
    }
}

#[test]
fn cb44_offline_receipt_migration_and_device_bindings_survive_dead_ds() {
    let net = MemoryBackend::new();
    let host = MemorySpaceHost::new();
    let convo_space = SpaceRef::conversation(ALICE, CONVO_ID);
    host.grant_space_member(&convo_space, ALICE);
    host.grant_space_member(&convo_space, BOB);

    let ds1_sk = SigningKey::from_bytes((&[0x11u8; 32]).into()).unwrap();
    let ds2_sk = SigningKey::from_bytes((&[0x22u8; 32]).into()).unwrap();
    let ds1_sec1 = ds1_sk
        .verifying_key()
        .to_encoded_point(true)
        .as_bytes()
        .to_vec();
    let ds2_sec1 = ds2_sk
        .verifying_key()
        .to_encoded_point(true)
        .as_bytes()
        .to_vec();

    net.set_chat_devices(ALICE, vec![transport(1).transport_public_key()]);
    net.set_chat_devices(BOB, vec![transport(2).transport_public_key()]);
    net.set_member_device_keys(
        CONVO_ID,
        ALICE,
        vec![
            MemberDeviceKey::new(transport(1).transport_public_key(), 1, None)
                .with_device_id(ALICE_DEV),
        ],
    );
    net.set_member_device_keys(
        CONVO_ID,
        BOB,
        vec![
            MemberDeviceKey::new(transport(2).transport_public_key(), 1, None)
                .with_device_id("dev-bob-1"),
        ],
    );

    let make_backends = |did: &str, dir: Box<dyn MailboxDirectory>| {
        let mb_space = SpaceRef::mailbox(did);
        let mailbox = SpaceMailboxStore::new(host.client(did), mb_space, did.to_owned())
            .with_key_publisher(Box::new(net.pds_publisher(did)));
        let mut threads = SpaceThreadStore::new(host.client(did), did.to_owned());
        threads.register_thread_space(CONVO_ID, convo_space.clone());
        Backends {
            mailbox: Box::new(mailbox),
            threads: Box::new(threads),
            directory: dir,
            publishers: vec![Box::new(net.ds_publisher(did))],
            clock: Box::new(SystemClock),
        }
    };

    let mut alice = block_on(Labyrinth::initialize(
        ALICE,
        Box::new(transport(1)),
        make_backends(
            ALICE,
            Box::new(CompositeDirectory::new(
                Box::new(net.directory()),
                Box::new(net.ds_directory()),
            )),
        ),
    ))
    .unwrap();

    let bob_dead_ds = Arc::new(AtomicBool::new(false));
    let bob_receipt_lookups = Arc::new(AtomicUsize::new(0));
    let bob_device_lookups = Arc::new(AtomicUsize::new(0));
    let mut bob = block_on(Labyrinth::initialize(
        BOB,
        Box::new(transport(2)),
        make_backends(
            BOB,
            Box::new(ToggleDeadDirectory {
                inner: Box::new(CompositeDirectory::new(
                    Box::new(net.directory()),
                    Box::new(net.ds_directory()),
                )),
                dead_ds: bob_dead_ds.clone(),
                ds_receipt_lookups: bob_receipt_lookups.clone(),
                ds_device_lookups: bob_device_lookups.clone(),
            }),
        ),
    ))
    .unwrap();

    // Register ds1 binding for epochs < 5, then migrate to ds2 at split_epoch = 5!
    let b1 = SequencerReceiptKeyBinding {
        sequencer_did: DS1.to_owned(),
        key_id: expected_receipt_key_id(DS1),
        alg: "ES256".to_owned(),
        public_key_sec1: ds1_sec1,
        min_epoch: 0,
        max_epoch: None,
        group_context_anchor: b"gc-0".to_vec(),
        observed_at_ms: 1000,
    };
    let b2 = SequencerReceiptKeyBinding {
        sequencer_did: DS2.to_owned(),
        key_id: expected_receipt_key_id(DS2),
        alg: "ES256".to_owned(),
        public_key_sec1: ds2_sec1,
        min_epoch: 5,
        max_epoch: None,
        group_context_anchor: b"gc-5".to_vec(),
        observed_at_ms: 2000,
    };
    alice
        .register_sequencer_receipt_key_binding(CONVO_ID, b1.clone())
        .unwrap();
    alice
        .record_sequencer_migration(CONVO_ID, b2.clone(), 5)
        .unwrap();
    alice
        .register_member_device_binding(
            CONVO_ID,
            MemberDeviceKeyBinding {
                account_did: ALICE.to_owned(),
                device_id: ALICE_DEV.to_owned(),
                signing_public_key: transport(1).transport_public_key(),
                joined_seq: 1,
                removed_seq: None,
            },
        )
        .unwrap();
    alice
        .register_member_device_binding(
            CONVO_ID,
            MemberDeviceKeyBinding {
                account_did: BOB.to_owned(),
                device_id: "dev-bob-1".to_owned(),
                signing_public_key: transport(2).transport_public_key(),
                joined_seq: 1,
                removed_seq: None,
            },
        )
        .unwrap();

    assert_eq!(alice.receipt_key_bindings(CONVO_ID).len(), 2);
    assert_eq!(alice.receipt_key_bindings(CONVO_ID)[0].max_epoch, Some(4));
    assert_eq!(alice.receipt_key_bindings(CONVO_ID)[1].min_epoch, 5);

    // Export bindings as encrypted mailbox metadata bytes and import into Bob (and round-trip LBYS).
    let exported_bytes = alice.export_thread_bindings(CONVO_ID).to_bytes().unwrap();
    let decoded = labyrinth::client::ThreadBindings::from_bytes(&exported_bytes).unwrap();
    bob.import_thread_bindings(decoded).unwrap();

    // Archive committed messages under ds1 (epoch 3) and ds2 (epoch 5) with ds1/ds2 NOT in directory!
    let roster = block_on(alice.resolve_roster(&[ALICE, BOB])).unwrap();
    let n1 = [0xa1u8; 32];
    let f1 = b"hello-under-ds1";
    let r1 = make_receipt(&ds1_sk, DS1, ALICE, ALICE_DEV, 1, 3, 1, "m1", &n1, f1);
    block_on(alice.archive_outgoing_committed(CONVO_ID, &roster, "m1", 100, &n1, f1, &r1)).unwrap();

    let n2 = [0xa2u8; 32];
    let f2 = b"hello-under-ds2";
    let r2 = make_receipt(&ds2_sk, DS2, ALICE, ALICE_DEV, 1, 5, 2, "m2", &n2, f2);
    block_on(alice.archive_outgoing_committed(CONVO_ID, &roster, "m2", 200, &n2, f2, &r2)).unwrap();
    block_on(alice.flush()).unwrap();

    // Persist Bob's LBYS state across restart and kill ALL DS lookups!
    let bob_lbys = bob.export_state().unwrap();
    bob_dead_ds.store(true, Ordering::SeqCst);
    net.clear_sequencer_receipt_keys(CONVO_ID);

    let mut bob_restarted = block_on(Labyrinth::from_state(
        &bob_lbys,
        BOB,
        Box::new(transport(2)),
        make_backends(
            BOB,
            Box::new(ToggleDeadDirectory {
                inner: Box::new(CompositeDirectory::new(
                    Box::new(net.directory()),
                    Box::new(net.ds_directory()),
                )),
                dead_ds: bob_dead_ds.clone(),
                ds_receipt_lookups: bob_receipt_lookups.clone(),
                ds_device_lookups: bob_device_lookups.clone(),
            }),
        ),
    ))
    .unwrap();

    // Load thread completely offline against dead DS: zero receipt or device lookups!
    bob_receipt_lookups.store(0, Ordering::SeqCst);
    bob_device_lookups.store(0, Ordering::SeqCst);
    let history = block_on(bob_restarted.load_thread(CONVO_ID, TimeRange::ALL)).unwrap();
    assert_eq!(history.messages.len(), 2);
    assert_eq!(history.messages[0].frame, f1);
    assert_eq!(history.messages[1].frame, f2);
    assert!(
        history.undecryptable.is_empty(),
        "{:?}",
        history.undecryptable
    );
    assert_eq!(bob_receipt_lookups.load(Ordering::SeqCst), 0);
    assert_eq!(bob_device_lookups.load(Ordering::SeqCst), 0);
}

#[test]
fn cb47_composite_directory_offline_tolerant_own_chain_and_strict_fork_rejection() {
    let net = MemoryBackend::new();
    net.set_chat_devices(ALICE, vec![transport(1).transport_public_key()]);
    let mut alice = block_on(Labyrinth::initialize(
        ALICE,
        Box::new(transport(1)),
        Backends {
            mailbox: Box::new(net.mailbox(ALICE)),
            threads: Box::new(net.threads(ALICE)),
            directory: Box::new(CompositeDirectory::new(
                Box::new(net.directory()),
                Box::new(net.ds_directory()),
            )),
            publishers: vec![Box::new(net.ds_publisher(ALICE))],
            clock: Box::new(SystemClock),
        },
    ))
    .unwrap();
    let root_ep = alice.latest_public().unwrap();
    block_on(alice.rotate_epoch()).unwrap();
    let tip_ep = alice.latest_public().unwrap();
    assert_eq!(tip_ep.seq, 1);

    let dead_witness = Arc::new(AtomicBool::new(true));
    let comp = CompositeDirectory::new(
        Box::new(net.directory()),
        Box::new(ToggleDeadDirectory {
            inner: Box::new(net.ds_directory()),
            dead_ds: dead_witness.clone(),
            ds_receipt_lookups: Arc::new(AtomicUsize::new(0)),
            ds_device_lookups: Arc::new(AtomicUsize::new(0)),
        }),
    )
    .with_offline_own_chain_fallback(ALICE, Some(root_ep.clone()));

    // Witness offline: load_own_epoch_chain_offline_tolerant & fallback latest succeed via PDS chain.
    let loaded = block_on(comp.load_own_epoch_chain_offline_tolerant(ALICE, Some(&root_ep)))
        .unwrap()
        .unwrap();
    assert_eq!(loaded.seq, 1);
    assert_eq!(loaded.head, tip_ep.head);
    assert_eq!(block_on(comp.latest(ALICE)).unwrap().unwrap().seq, 1);

    // Witness offline: latest_two_source STILL fails closed (`Backend`).
    assert!(block_on(comp.latest_two_source(ALICE)).is_err());

    // Strict CompositeDirectory::new without offline fallback STILL fails when witness is dead.
    let strict_comp = CompositeDirectory::new(
        Box::new(net.directory()),
        Box::new(ToggleDeadDirectory {
            inner: Box::new(net.ds_directory()),
            dead_ds: dead_witness.clone(),
            ds_receipt_lookups: Arc::new(AtomicUsize::new(0)),
            ds_device_lookups: Arc::new(AtomicUsize::new(0)),
        }),
    );
    assert!(block_on(strict_comp.latest(ALICE)).is_err());

    // Witness online + validly-signed forked PDS head at seq = 1 => STILL fails closed with DirectoryFork!
    dead_witness.store(false, Ordering::SeqCst);
    let rogue_dev = labyrinth::device::DeviceSecrets::generate().unwrap();
    let (_, rogue_at_1) =
        labyrinth::epoch::open_genesis_at(ALICE, 1, &rogue_dev, &transport(1)).unwrap();
    net.tamper_pds_latest(
        ALICE,
        labyrinth::records::MailboxKeysRecord::from_public(
            &rogue_at_1.record.public,
            None,
            labyrinth::records::datetime_from_ms(9_000_000),
        ),
    );
    let fork_err =
        block_on(comp.load_own_epoch_chain_offline_tolerant(ALICE, Some(&root_ep))).unwrap_err();
    assert!(
        matches!(fork_err, Error::DirectoryFork { .. }),
        "expected DirectoryFork, got {fork_err:?}"
    );

    // Witness offline + tampered PDS rollback below tip_ep => fails with EpochRollback!
    dead_witness.store(true, Ordering::SeqCst);
    let (_, rogue_at_0) =
        labyrinth::epoch::open_genesis_at(ALICE, 0, &rogue_dev, &transport(1)).unwrap();
    net.tamper_pds_latest(
        ALICE,
        labyrinth::records::MailboxKeysRecord::from_public(
            &rogue_at_0.record.public,
            None,
            labyrinth::records::datetime_from_ms(9_000_001),
        ),
    );
    assert!(matches!(
        block_on(comp.load_own_epoch_chain_offline_tolerant(ALICE, Some(&tip_ep))),
        Err(Error::EpochRollback { .. })
    ));
}

struct GapThreadStore {
    inner: Box<dyn ThreadStore>,
    drop_message_id: String,
    quarantine_author: Option<String>,
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl ThreadStore for GapThreadStore {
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
    ) -> labyrinth::Result<Vec<Stored<labyrinth::records::MekDistribution>>> {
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
    ) -> labyrinth::Result<Vec<Stored<labyrinth::records::Batch>>> {
        self.inner.list_batches(thread_id, sender, range).await
    }
    async fn list_batches_quarantined(
        &self,
        thread_id: &str,
        sender: Option<&str>,
        range: TimeRange,
    ) -> labyrinth::Result<(
        Vec<Stored<labyrinth::records::Batch>>,
        Vec<AuthorQuarantine>,
    )> {
        let (mut batches, mut quarantined) = self
            .inner
            .list_batches_quarantined(thread_id, sender, range)
            .await?;
        for b in &mut batches {
            b.value
                .items
                .retain(|item| item.message_id != self.drop_message_id);
        }
        batches.retain(|b| !b.value.items.is_empty());
        if let Some(q_author) = &self.quarantine_author {
            quarantined.push(AuthorQuarantine {
                author: q_author.clone(),
                reason: QuarantineReason::WithheldRepository,
                detail: "peer pds offline".to_owned(),
            });
        }
        Ok((batches, quarantined))
    }
}

#[test]
fn cb45_shard_status_gap_detection_owner_merge_and_idempotent_checkpoint() {
    let net = MemoryBackend::new();
    let ds_sk = SigningKey::from_bytes((&[0x33u8; 32]).into()).unwrap();
    net.set_sequencer_receipt_key(
        CONVO_ID,
        SequencerReceiptKey {
            did: DS1.to_owned(),
            public_key_sec1: ds_sk
                .verifying_key()
                .to_encoded_point(true)
                .as_bytes()
                .to_vec(),
        },
    );
    net.set_chat_devices(ALICE, vec![transport(1).transport_public_key()]);
    net.set_chat_devices(BOB, vec![transport(2).transport_public_key()]);
    net.set_member_device_keys(
        CONVO_ID,
        ALICE,
        vec![
            MemberDeviceKey::new(transport(1).transport_public_key(), 1, None)
                .with_device_id(ALICE_DEV),
        ],
    );
    net.set_member_device_keys(
        CONVO_ID,
        BOB,
        vec![
            MemberDeviceKey::new(transport(2).transport_public_key(), 1, None)
                .with_device_id("dev-bob-1"),
        ],
    );

    let mut alice = block_on(Labyrinth::initialize(
        ALICE,
        Box::new(transport(1)),
        Backends {
            mailbox: Box::new(net.mailbox(ALICE)),
            threads: Box::new(net.threads(ALICE)),
            directory: Box::new(net.directory()),
            publishers: vec![],
            clock: Box::new(SystemClock),
        },
    ))
    .unwrap();
    let mut bob = block_on(Labyrinth::initialize(
        BOB,
        Box::new(transport(2)),
        Backends {
            mailbox: Box::new(net.mailbox(BOB)),
            threads: Box::new(net.threads(BOB)),
            directory: Box::new(net.directory()),
            publishers: vec![],
            clock: Box::new(SystemClock),
        },
    ))
    .unwrap();

    let roster = block_on(alice.resolve_roster(&[ALICE, BOB])).unwrap();
    let bob_roster = block_on(bob.resolve_roster(&[ALICE, BOB])).unwrap();

    let (n1, f1) = ([1u8; 32], b"seq-1".as_slice());
    let (n2, f2) = ([2u8; 32], b"seq-2".as_slice());
    let (n3, f3) = ([3u8; 32], b"seq-3".as_slice());
    let r1 = make_receipt(&ds_sk, DS1, ALICE, ALICE_DEV, 1, 1, 1, "m1", &n1, f1);
    let r2 = make_receipt(&ds_sk, DS1, BOB, "dev-bob-1", 2, 1, 2, "m2", &n2, f2);
    let r3 = make_receipt(&ds_sk, DS1, ALICE, ALICE_DEV, 1, 1, 3, "m3", &n3, f3);

    block_on(alice.archive_outgoing_committed(CONVO_ID, &roster, "m1", 100, &n1, f1, &r1)).unwrap();
    block_on(alice.archive_outgoing_committed(CONVO_ID, &roster, "m3", 300, &n3, f3, &r3)).unwrap();
    block_on(alice.flush()).unwrap();

    block_on(bob.archive_outgoing_committed(CONVO_ID, &bob_roster, "m2", 200, &n2, f2, &r2))
        .unwrap();
    block_on(bob.flush()).unwrap();

    // Alice checkpoints verified messages [m1, m2, m3] into her ownerBatch mailbox Space; second call is idempotent (0)!
    assert_eq!(
        block_on(alice.checkpoint_thread_to_owner_mailbox(CONVO_ID)).unwrap(),
        3
    );
    assert_eq!(
        block_on(alice.checkpoint_thread_to_owner_mailbox(CONVO_ID)).unwrap(),
        0
    );

    // 1. Bob didn't checkpoint to Bob's ownerBatch, so with m2 dropped Bob sees missing_receipt_seqs = [2] & shard status!
    let mut bob_gap = block_on(Labyrinth::from_state(
        &bob.export_state().unwrap(),
        BOB,
        Box::new(transport(2)),
        Backends {
            mailbox: Box::new(net.mailbox(BOB)),
            threads: Box::new(GapThreadStore {
                inner: Box::new(net.threads(BOB)),
                drop_message_id: "m2".to_owned(),
                quarantine_author: Some(BOB.to_owned()),
            }),
            directory: Box::new(net.directory()),
            publishers: vec![],
            clock: Box::new(SystemClock),
        },
    ))
    .unwrap();
    let bob_hist = block_on(bob_gap.load_thread(CONVO_ID, TimeRange::ALL)).unwrap();
    assert_eq!(bob_hist.missing_receipt_seqs, vec![2]);
    assert_eq!(
        bob_hist
            .messages
            .iter()
            .map(|m| m.message_id.as_str())
            .collect::<Vec<_>>(),
        vec!["m1", "m3"]
    );
    assert!(bob_hist.shard_statuses.contains(&ShardReadStatus {
        writer_did: ALICE.to_owned(),
        ok: true,
        error: None,
    }));
    assert!(bob_hist.shard_statuses.contains(&ShardReadStatus {
        writer_did: BOB.to_owned(),
        ok: false,
        error: Some("peer pds offline".to_owned()),
    }));

    // 2. Alice HAS checkpointed m2 in her ownerBatch: when Space has gap [2], load_thread merges m2 cleanly!
    let mut alice_gap_merged = block_on(Labyrinth::from_state(
        &alice.export_state().unwrap(),
        ALICE,
        Box::new(transport(1)),
        Backends {
            mailbox: Box::new(net.mailbox(ALICE)),
            threads: Box::new(GapThreadStore {
                inner: Box::new(net.threads(ALICE)),
                drop_message_id: "m2".to_owned(),
                quarantine_author: Some(BOB.to_owned()),
            }),
            directory: Box::new(net.directory()),
            publishers: vec![],
            clock: Box::new(SystemClock),
        },
    ))
    .unwrap();
    let merged_hist = block_on(alice_gap_merged.load_thread(CONVO_ID, TimeRange::ALL)).unwrap();
    assert!(merged_hist.space_readable);
    assert!(merged_hist.missing_receipt_seqs.is_empty());
    assert_eq!(
        merged_hist
            .messages
            .iter()
            .map(|m| (m.message_id.as_str(), m.source))
            .collect::<Vec<_>>(),
        vec![
            ("m1", MessageSource::Sender),
            ("m2", MessageSource::Owner),
            ("m3", MessageSource::Sender),
        ]
    );
}
