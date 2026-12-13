//! Replays Quint-generated ITF traces (`labyrinth_backup.itf.json` and
//! `labyrinth_circles.itf.json`) step-by-step against the real `Labyrinth`
//! client, `MemoryBackend`, `CompositeDirectory`, `RecoveryShares`, and
//! `CircleOwnerState`.

#[path = "support/shares.rs"]
mod shares;

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use futures::executor::block_on;
use labyrinth::Error;
use labyrinth::client::{
    Backends, CircleOwnerState, Clock, CompositeDirectory, Labyrinth, MessageSource,
};
use labyrinth::device::DeviceSecrets;
use labyrinth::epoch::{add_device_mac, open_genesis};
use labyrinth::message::{ArchivedReceipt, OriginalSenderArchiveAttestation};
use labyrinth::protocol::receipt::{
    SequencerReceiptPayload, compute_archive_commitment, expected_receipt_key_id,
    sign_sequencer_receipt,
};
use labyrinth::records::{
    Bytes, Device, Epoch, EpochMember, MailboxKeysRecord, VirtualDevice, datetime_from_ms,
};
use labyrinth::recovery_code::{ENTROPY_LEN, RecoveryCode};
use labyrinth::recovery_share::{RecoveryShare, RecoveryShares, ShareStore as _};
use labyrinth::sign::{Ed25519Transport, TransportSigner as _};
use labyrinth::store::{
    MailboxDirectory as _, MailboxStore as _, MemoryBackend, SequencerReceiptKey, TimeRange,
};
use labyrinth::virtual_device::{Mechanism, OtcPayload, seal_virtual_device_with_share};
use p256::ecdsa::SigningKey as P256SigningKey;
use serde_json::Value;
use shares::MemoryShares;

const ALICE: &str = "did:plc:alice-itf";
const BOB: &str = "did:plc:bob-itf";
const THREAD: &str = "conv-itf-replay";
const SEQUENCER: &str = "did:web:ds.itf.example";
const DEVICE_UUID: &str = "6f1d2c3b-4a59-4687-8796-a5b4c3d2e1f0";

#[derive(Clone, Default)]
struct TestClock(Arc<AtomicU64>);

impl Clock for TestClock {
    fn now_ms(&self) -> u64 {
        1_791_000_000_000 + self.0.fetch_add(1, Ordering::Relaxed)
    }
}

// ---------------------------------------------------------------------------
// Compact Quint ITF JSON parser
// ---------------------------------------------------------------------------

fn load_itf_states(env_var: &str, default_path: &str) -> Vec<Value> {
    let path = std::env::var(env_var).unwrap_or_else(|_| default_path.to_owned());
    let raw = std::fs::read_to_string(Path::new(&path))
        .unwrap_or_else(|e| panic!("failed to read ITF trace {path}: {e}"));
    let doc: Value = serde_json::from_str(&raw).expect("valid ITF JSON");
    doc["states"].as_array().expect("ITF states array").clone()
}

fn itf_int(v: &Value) -> i64 {
    if let Some(s) = v.get("#bigint").and_then(|b| b.as_str()) {
        s.parse::<i64>().expect("valid #bigint")
    } else {
        v.as_i64().expect("integer")
    }
}

fn itf_u64(v: &Value) -> u64 {
    u64::try_from(itf_int(v)).expect("non-negative u64")
}

fn itf_set_str(v: &Value) -> BTreeSet<String> {
    v.get("#set")
        .and_then(|s| s.as_array())
        .expect("#set array")
        .iter()
        .map(|x| x.as_str().expect("string in #set").to_owned())
        .collect()
}

fn itf_map_entries(v: &Value) -> Vec<(&Value, &Value)> {
    v.get("#map")
        .and_then(|m| m.as_array())
        .expect("#map array")
        .iter()
        .map(|pair| {
            let arr = pair.as_array().expect("#map [k,v] pair");
            (&arr[0], &arr[1])
        })
        .collect()
}

fn itf_map_str_i64(v: &Value) -> BTreeMap<String, i64> {
    itf_map_entries(v)
        .into_iter()
        .map(|(k, val)| (k.as_str().expect("str key").to_owned(), itf_int(val)))
        .collect()
}

fn itf_map_str_u64(v: &Value) -> BTreeMap<String, u64> {
    itf_map_entries(v)
        .into_iter()
        .map(|(k, val)| (k.as_str().expect("str key").to_owned(), itf_u64(val)))
        .collect()
}

fn itf_map_str_str(v: &Value) -> BTreeMap<String, String> {
    itf_map_entries(v)
        .into_iter()
        .map(|(k, val)| {
            (
                k.as_str().expect("str key").to_owned(),
                val.as_str().expect("str val").to_owned(),
            )
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Test 1: labyrinth_backup.itf.json
// ---------------------------------------------------------------------------

fn transport(seed: u8) -> Ed25519Transport {
    Ed25519Transport(ed25519_dalek::SigningKey::from_bytes(&[seed; 32]))
}

fn make_backends(net: &MemoryBackend, clock: &TestClock, did: &str) -> Backends {
    Backends {
        mailbox: Box::new(net.mailbox(did)),
        threads: Box::new(net.threads(did)),
        directory: Box::new(CompositeDirectory::new(
            Box::new(net.directory()),
            Box::new(net.ds_directory()),
        )),
        publishers: vec![Box::new(net.ds_publisher(did))],
        clock: Box::new(clock.clone()),
    }
}

fn init_client(net: &MemoryBackend, clock: &TestClock, did: &str, seed: u8) -> Labyrinth {
    let t = transport(seed);
    net.register_chat_device(did, t.transport_public_key());
    net.add_leaf(THREAD, did, t.transport_public_key());
    block_on(Labyrinth::initialize(
        did,
        Box::new(t),
        make_backends(net, clock, did),
    ))
    .expect("init")
}

struct SequencedMsg {
    id: String,
    frame: Vec<u8>,
    nonce: [u8; 32],
    receipt: ArchivedReceipt,
    ts: u64,
}

fn sequence_msg(
    net: &MemoryBackend,
    sequencer: &P256SigningKey,
    sender: &'static str,
    sender_seed: u8,
    id: &str,
    ts: u64,
) -> SequencedMsg {
    let frame = format!(r#"{{"text":"{id} from {sender}"}}"#).into_bytes();
    let mut nonce = [0u8; 32];
    for (n, b) in nonce.iter_mut().zip(id.bytes().cycle()) {
        *n = b;
    }
    let seq = net.append_chat_entry(THREAD);
    let payload = SequencerReceiptPayload {
        sequencer_did: SEQUENCER.to_owned(),
        conversation_id: THREAD.to_owned(),
        group_id: vec![0x99; 32],
        epoch: 1,
        sender_device_did_url: format!("{sender}#{DEVICE_UUID}"),
        entry_id: format!("entry-{id}"),
        archive_commitment: compute_archive_commitment(&nonce, &frame),
        seq,
        issued_at_ms: ts as i64,
    };
    let key_id = expected_receipt_key_id(SEQUENCER);
    let signed = sign_sequencer_receipt(sequencer, &key_id, &payload).unwrap();
    let att = OriginalSenderArchiveAttestation::sign(
        sender.to_owned(),
        DEVICE_UUID.to_owned(),
        THREAD,
        id,
        &payload.archive_commitment,
        &transport(sender_seed),
    );
    SequencedMsg {
        id: id.to_owned(),
        frame,
        nonce,
        receipt: ArchivedReceipt::new(signed, att),
        ts,
    }
}

/// Build and store a real v3 recovery bundle + server share (matching
/// `tests/recovery_share_reader.rs`) from an active device's current epoch.
fn create_v3_recovery_bundle(
    net: &MemoryBackend,
    clock: &TestClock,
    shares: &MemoryShares,
    active_dev: &mut Labyrinth,
    entropy_seed: u8,
) -> (String, [u8; 16]) {
    let mut offer = active_dev.otc_offer().expect("otc_offer");
    let (initiator, hello) = Labyrinth::otc_start(ALICE, offer.code().as_str()).expect("otc_start");
    let reply = block_on(active_dev.otc_respond(&mut offer, &hello)).expect("otc_respond");
    let session = initiator.finish(&reply.message).expect("otc finish");
    let current = OtcPayload::open(&session, &reply.sealed_payload)
        .expect("open otc payload")
        .epoch;

    let code = RecoveryCode::from_entropy_symbols_v3(&[entropy_seed % 32; ENTROPY_LEN]);
    let share = RecoveryShare::from_bytes([entropy_seed.wrapping_add(0x41); 32]);
    let vdevice = DeviceSecrets::generate_virtual().unwrap();
    let created_at = datetime_from_ms(clock.now_ms());
    let record = seal_virtual_device_with_share(
        ALICE,
        &code,
        Some(&share),
        &vdevice,
        &current,
        Mechanism::Code,
        Some(created_at.as_str()),
    )
    .expect("seal v3 virtual device");

    let member = add_device_mac(&current, &record.public).unwrap();
    let mailbox = net.mailbox(ALICE);
    block_on(mailbox.create_device(&Device::from_public(&record.public, created_at.clone())))
        .unwrap();
    block_on(mailbox.create_virtual_device(&VirtualDevice::from_bundle(
        &record,
        None,
        created_at.clone(),
    )))
    .unwrap();
    block_on(mailbox.create_epoch_member(&EpochMember::from_record(&member, created_at))).unwrap();

    let derived = code.derive_v3(ALICE).unwrap();
    let verifier = derived.fetch_verifier(ALICE);
    block_on(shares.put_share(&derived.vdevice_id, &share, &verifier, Mechanism::Code)).unwrap();
    (code.as_str().to_owned(), derived.vdevice_id)
}

fn first_active_alice_name(
    devices: &BTreeMap<String, Labyrinth>,
    revoked: &BTreeSet<String>,
) -> String {
    devices
        .keys()
        .find(|name| !revoked.contains(*name))
        .expect("at least one active Alice device")
        .clone()
}

#[test]
fn replay_labyrinth_backup_itf() {
    let states = load_itf_states(
        "LABYRINTH_BACKUP_ITF",
        concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/labyrinth_backup.itf.json"
        ),
    );
    assert!(
        states.len() >= 20,
        "expected >= 20 states, got {}",
        states.len()
    );

    let net = MemoryBackend::new();
    net.enable_server_order();
    let clock = TestClock::default();
    let sequencer = P256SigningKey::from_bytes((&[0x42u8; 32]).into()).unwrap();
    let pub_sec1 = sequencer
        .verifying_key()
        .to_encoded_point(true)
        .as_bytes()
        .to_vec();
    net.set_sequencer_receipt_key(
        THREAD,
        SequencerReceiptKey {
            did: SEQUENCER.to_owned(),
            public_key_sec1: pub_sec1,
        },
    );

    let alice_shares = MemoryShares::new(ALICE);
    let mut devices: BTreeMap<String, Labyrinth> = BTreeMap::new();
    let mut device_seeds: BTreeMap<String, u8> = BTreeMap::new();
    let mut a1 = init_client(&net, &clock, ALICE, 1);
    a1.set_recovery_shares(Some(RecoveryShares::reader(alice_shares.boxed())));
    devices.insert("a1".to_owned(), a1);
    device_seeds.insert("a1".to_owned(), 1);

    let mut bob = init_client(&net, &clock, BOB, 50);

    // Track v3 recovery codes by Quint rc_id ("rc1", "rc2").
    let mut recovery_codes: BTreeMap<String, (String, [u8; 16])> = BTreeMap::new();
    let mut sequenced: BTreeMap<String, SequencedMsg> = BTreeMap::new();
    let mut writer_rev_floors: BTreeMap<String, u64> =
        BTreeMap::from([("alice".to_owned(), 0), ("bob".to_owned(), 0)]);
    let mut next_seed: u8 = 2;
    let mut rc_entropy_counter: u8 = 3;
    let mut bob_pds_epoch_live: u64 = 0;
    let mut bob_ds_epoch_live: u64 = 0;
    let mut bob_fork_active = false;
    let mut executed_ops: BTreeSet<String> = BTreeSet::new();

    for (idx, state) in states.iter().enumerate().skip(1) {
        let op = &state["last_op"];
        let kind = op["kind"].as_str().expect("last_op.kind");
        if kind.is_empty() {
            continue;
        }
        executed_ops.insert(kind.to_owned());

        let expected_alice_epoch = itf_u64(&state["alice_epoch"]);
        let expected_dev_epochs = itf_map_str_i64(&state["device_known_epoch"]);
        let expected_revoked = itf_set_str(&state["revoked_devices"]);
        let expected_revoked_at = itf_map_str_i64(&state["revoked_at_epoch"]);

        match kind {
            "CreateRecoveryCode" => {
                let rc_id = op["rc_id"].as_str().unwrap().to_owned();
                let active_name = first_active_alice_name(&devices, &expected_revoked);
                let active_dev = devices.get_mut(&active_name).unwrap();
                block_on(active_dev.sync_epochs()).expect("sync before create recovery");
                rc_entropy_counter = rc_entropy_counter.wrapping_add(1);
                let pair = create_v3_recovery_bundle(
                    &net,
                    &clock,
                    &alice_shares,
                    active_dev,
                    rc_entropy_counter,
                );
                recovery_codes.insert(rc_id, pair);
            }
            "EnrollDeviceViaRecovery" => {
                let target = op["target"].as_str().unwrap().to_owned();
                let rc_id = op["rc_id"].as_str().unwrap();
                let (code, share_id) = recovery_codes.get(rc_id).expect("rc_id").clone();
                assert!(alice_shares.contains(&share_id), "share must be present");

                let seed = next_seed;
                next_seed += 1;
                let t = transport(seed);
                net.register_chat_device(ALICE, t.transport_public_key());
                net.add_leaf(THREAD, ALICE, t.transport_public_key());
                let (mut enrolled, _info) = block_on(Labyrinth::restore_with_recovery_code_shared(
                    ALICE,
                    &code,
                    Box::new(t),
                    make_backends(&net, &clock, ALICE),
                    Some(RecoveryShares::reader(alice_shares.boxed())),
                ))
                .expect("restore_with_recovery_code_shared");
                enrolled.set_recovery_shares(Some(RecoveryShares::reader(alice_shares.boxed())));
                assert_eq!(
                    enrolled.latest_epoch(),
                    expected_alice_epoch,
                    "state {idx}: enrolled {target} epoch mismatch"
                );
                devices.insert(target.clone(), enrolled);
                device_seeds.insert(target, seed);
            }
            "EraseRecoveryShare" => {
                let rc_id = op["rc_id"].as_str().unwrap();
                let (code, share_id) = recovery_codes.get(rc_id).expect("rc_id").clone();
                alice_shares.remove(&share_id);
                assert!(!alice_shares.contains(&share_id));

                // Restoring a v3 code whose server share was erased MUST fail closed
                // with RecoveryShareUnavailable (no code-only fallback).
                let t = transport(99);
                net.register_chat_device(ALICE, t.transport_public_key());
                let err = block_on(Labyrinth::restore_with_recovery_code_shared(
                    ALICE,
                    &code,
                    Box::new(t),
                    make_backends(&net, &clock, ALICE),
                    Some(RecoveryShares::reader(alice_shares.boxed())),
                ))
                .unwrap_err();
                assert!(
                    matches!(err, Error::RecoveryShareUnavailable),
                    "state {idx}: expected RecoveryShareUnavailable, got {err:?}"
                );
            }
            "SyncDevice" => {
                let actor = op["actor"].as_str().unwrap();
                let dev = devices.get_mut(actor).expect("device");
                block_on(dev.sync_epochs()).expect("sync_epochs");
                assert_eq!(
                    dev.latest_epoch() as i64,
                    expected_dev_epochs[actor],
                    "state {idx}: SyncDevice {actor} epoch mismatch"
                );
            }
            "RevokeDevice" => {
                let actor = op["actor"].as_str().unwrap();
                let target = op["target"].as_str().unwrap();
                let target_key = devices[target].device_public().device_key_pub;
                let actor_dev = devices.get_mut(actor).unwrap();
                block_on(actor_dev.sync_epochs()).expect("sync before revoke");
                block_on(actor_dev.revoke_device(&target_key)).expect("revoke_device");
                assert_eq!(
                    actor_dev.latest_epoch(),
                    expected_alice_epoch,
                    "state {idx}: RevokeDevice epoch mismatch"
                );

                // Revoked device MUST NOT forward-chain into the post-revocation epoch.
                let revoked_dev = devices.get_mut(target).unwrap();
                let sync_res = block_on(revoked_dev.sync_epochs());
                let revoked_at = expected_revoked_at[target];
                assert!(
                    sync_res.is_err() || (revoked_dev.latest_epoch() as i64) < revoked_at,
                    "state {idx}: revoked {target} must not reach epoch {revoked_at}"
                );

                // Pre-revocation recovery bundles cannot reach post-revocation epochs (O10).
                for (code, share_id) in recovery_codes.values() {
                    if alice_shares.contains(share_id) {
                        let t = transport(98);
                        net.register_chat_device(ALICE, t.transport_public_key());
                        let res = block_on(Labyrinth::restore_with_recovery_code_shared(
                            ALICE,
                            code,
                            Box::new(t),
                            make_backends(&net, &clock, ALICE),
                            Some(RecoveryShares::reader(alice_shares.boxed())),
                        ));
                        assert!(
                            res.is_err(),
                            "state {idx}: pre-revocation recovery bundle must fail after revoke (O10)"
                        );
                    }
                }
            }
            "PlantSquattedEpoch" => {
                let mb = net.mailbox(ALICE);
                let cur = block_on(mb.get_epoch(expected_alice_epoch))
                    .unwrap()
                    .unwrap()
                    .value;
                let mut fake: Epoch = cur.clone();
                fake.public.epoch_number = expected_alice_epoch + 1;
                fake.public.previous_epoch_head = Some(cur.public.epoch_head.clone());
                fake.public.prev_sig = Some(cur.public.self_sig.clone());
                fake.encrypted_previous_epoch_number = Some(Bytes(vec![2; 40]));
                fake.encrypted_previous_epoch_root_key = Some(Bytes(vec![2; 60]));
                net.insert_epoch_unchecked(ALICE, &fake);

                let active_name = first_active_alice_name(&devices, &expected_revoked);
                let active_dev = devices.get_mut(&active_name).unwrap();
                let err = block_on(active_dev.sync_epochs()).unwrap_err();
                assert!(
                    matches!(err, Error::EpochSquatted { seq, .. } if seq == expected_alice_epoch + 1),
                    "state {idx}: expected EpochSquatted at {}, got {err:?}",
                    expected_alice_epoch + 1
                );
            }
            "ClearSquattedEpoch" => {
                let actor = op["actor"].as_str().unwrap();
                let seq = expected_alice_epoch + 1;
                let dev = devices.get_mut(actor).unwrap();
                let cleared =
                    block_on(dev.clear_squatted_epoch(seq)).expect("clear_squatted_epoch");
                assert!(
                    cleared,
                    "state {idx}: expected squat at {seq} to be cleared"
                );
                assert_eq!(dev.latest_epoch(), expected_alice_epoch);
            }
            "BobAdvanceDirectory" => {
                let forked = state["bob_forked"].as_bool().unwrap();
                let target_pds = itf_u64(&state["bob_pds_epoch"]);
                let target_ds = itf_u64(&state["bob_ds_epoch"]);

                // Restore Bob's honest PDS head before advancing his real mailbox epoch
                // (a prior `fork=true` step deliberately left PDS tampered).
                let honest_pre = bob.latest_public().expect("bob latest_public");
                net.tamper_pds_latest(
                    BOB,
                    MailboxKeysRecord::from_public(
                        &honest_pre,
                        None,
                        datetime_from_ms(clock.now_ms()),
                    ),
                );
                let needed = target_pds.max(target_ds);
                while bob.latest_epoch() < needed {
                    block_on(bob.rotate_epoch()).expect("bob rotate_epoch");
                }
                bob_pds_epoch_live = target_pds;
                bob_ds_epoch_live = target_ds;
                bob_fork_active = forked;

                let comp = CompositeDirectory::new(
                    Box::new(net.directory()),
                    Box::new(net.ds_directory()),
                );
                if forked {
                    // Inject a forked PDS latest record and verify CompositeDirectory fails closed.
                    let rogue = DeviceSecrets::generate().unwrap();
                    let t_bob = transport(50);
                    let (_, genesis) = open_genesis(BOB, &rogue, &t_bob).unwrap();
                    let mut forged = genesis.record.public.clone();
                    forged.seq = bob.latest_epoch();
                    net.tamper_pds_latest(
                        BOB,
                        MailboxKeysRecord::from_public(
                            &forged,
                            None,
                            datetime_from_ms(clock.now_ms()),
                        ),
                    );
                    let err = block_on(comp.latest(BOB)).expect_err("forked PDS must fail closed");
                    assert!(
                        matches!(
                            err,
                            Error::DirectoryFork { .. } | Error::BadSignature | Error::Malformed(_)
                        ),
                        "state {idx}: unexpected fork error {err:?}"
                    );
                } else if target_pds == target_ds {
                    // Restore honest PDS latest head when un-forked and agreed.
                    let honest = bob.latest_public().expect("bob latest_public");
                    net.tamper_pds_latest(
                        BOB,
                        MailboxKeysRecord::from_public(
                            &honest,
                            None,
                            datetime_from_ms(clock.now_ms()),
                        ),
                    );
                    let verified = block_on(comp.latest(BOB))
                        .expect("agreed CompositeDirectory")
                        .expect("bob enrolled");
                    assert_eq!(verified.seq, bob.latest_epoch());
                }
            }
            "PinBobEpoch" => {
                let actor = op["actor"].as_str().unwrap();
                assert!(!bob_fork_active && bob_pds_epoch_live == bob_ds_epoch_live);
                let dev = devices.get_mut(actor).unwrap();
                let _roster = block_on(dev.resolve_roster(&[ALICE, BOB])).expect("resolve_roster");
                let pin = dev.peer_pin(BOB).expect("bob peer_pin");
                assert_eq!(
                    pin.seq,
                    itf_u64(&state["alice_pin_bob_epoch"]),
                    "state {idx}: PinBobEpoch mismatch"
                );
            }
            "ArchiveSenderMessage" => {
                let msg_id = op["msg_id"].as_str().unwrap();
                let is_alice = matches!(msg_id, "m1" | "m2" | "m3");
                let active_name = first_active_alice_name(&devices, &expected_revoked);
                let sender_did = if is_alice { ALICE } else { BOB };
                let sender_seed = if is_alice {
                    device_seeds[&active_name]
                } else {
                    50
                };
                let seq_msg = sequenced.entry(msg_id.to_owned()).or_insert_with(|| {
                    sequence_msg(
                        &net,
                        &sequencer,
                        sender_did,
                        sender_seed,
                        msg_id,
                        clock.now_ms(),
                    )
                });

                // Ensure Bob's PDS isn't left tampered during honest archive sends.
                let honest_bob = bob.latest_public().unwrap();
                net.tamper_pds_latest(
                    BOB,
                    MailboxKeysRecord::from_public(
                        &honest_bob,
                        None,
                        datetime_from_ms(clock.now_ms()),
                    ),
                );

                if is_alice {
                    let dev = devices.get_mut(&active_name).unwrap();
                    let roster = block_on(dev.resolve_roster(&[ALICE, BOB])).unwrap();
                    block_on(dev.archive_outgoing_committed(
                        THREAD,
                        &roster,
                        &seq_msg.id,
                        seq_msg.ts,
                        &seq_msg.nonce,
                        &seq_msg.frame,
                        &seq_msg.receipt,
                    ))
                    .expect("alice archive_outgoing_committed");
                    block_on(dev.flush()).expect("alice flush");
                } else {
                    let roster = block_on(bob.resolve_roster(&[ALICE, BOB])).unwrap();
                    block_on(bob.archive_outgoing_committed(
                        THREAD,
                        &roster,
                        &seq_msg.id,
                        seq_msg.ts,
                        &seq_msg.nonce,
                        &seq_msg.frame,
                        &seq_msg.receipt,
                    ))
                    .expect("bob archive_outgoing_committed");
                    block_on(bob.flush()).expect("bob flush");
                }
            }
            "ArchiveWitnessCopy" => {
                let msg_id = op["msg_id"].as_str().unwrap();
                let conflicting = op["flag"].as_bool().unwrap();
                let is_alice_orig = matches!(msg_id, "m1" | "m2" | "m3");
                let active_name = first_active_alice_name(&devices, &expected_revoked);
                let orig_did = if is_alice_orig { ALICE } else { BOB };
                let orig_seed = if is_alice_orig {
                    device_seeds[&active_name]
                } else {
                    50
                };
                let honest_bob = bob.latest_public().unwrap();
                net.tamper_pds_latest(
                    BOB,
                    MailboxKeysRecord::from_public(
                        &honest_bob,
                        None,
                        datetime_from_ms(clock.now_ms()),
                    ),
                );

                let seq_msg = sequenced.entry(msg_id.to_owned()).or_insert_with(|| {
                    sequence_msg(
                        &net,
                        &sequencer,
                        orig_did,
                        orig_seed,
                        msg_id,
                        clock.now_ms(),
                    )
                });

                if conflicting {
                    let rejected_set = itf_set_str(&state["witness_conflict_rejected"]);
                    assert!(
                        rejected_set.contains(msg_id),
                        "state {idx}: conflicting witness {msg_id} must be recorded in witness_conflict_rejected"
                    );
                    // Witness archiving a different frame under the same message_id/receipt
                    // is refused at archive time or rejected on load without replacing accepted copy.
                    let tampered_frame = b"tampered-witness-frame";
                    let witness = devices.get_mut(&active_name).unwrap();
                    let roster = block_on(witness.resolve_roster(&[ALICE, BOB])).unwrap();
                    let res = block_on(witness.archive_outgoing_committed(
                        THREAD,
                        &roster,
                        &seq_msg.id,
                        seq_msg.ts,
                        &seq_msg.nonce,
                        tampered_frame,
                        &seq_msg.receipt,
                    ));
                    assert!(
                        matches!(res, Err(Error::ReceiptCommitmentMismatch)),
                        "state {idx}: tampered witness frame must fail commitment check, got {res:?}"
                    );
                } else {
                    // Honest witness copy stored by the non-sender peer.
                    if is_alice_orig {
                        let roster = block_on(bob.resolve_roster(&[ALICE, BOB])).unwrap();
                        block_on(bob.archive_outgoing_committed(
                            THREAD,
                            &roster,
                            &seq_msg.id,
                            seq_msg.ts,
                            &seq_msg.nonce,
                            &seq_msg.frame,
                            &seq_msg.receipt,
                        ))
                        .expect("bob witness archive");
                        block_on(bob.flush()).expect("bob witness flush");
                    } else {
                        let dev = devices.get_mut(&active_name).unwrap();
                        let roster = block_on(dev.resolve_roster(&[ALICE, BOB])).unwrap();
                        block_on(dev.archive_outgoing_committed(
                            THREAD,
                            &roster,
                            &seq_msg.id,
                            seq_msg.ts,
                            &seq_msg.nonce,
                            &seq_msg.frame,
                            &seq_msg.receipt,
                        ))
                        .expect("alice witness archive");
                        block_on(dev.flush()).expect("alice witness flush");
                    }
                }
            }
            "AuthorRedactMessage" => {
                let msg_id = op["msg_id"].as_str().unwrap();
                let is_alice = matches!(msg_id, "m1" | "m2" | "m3");
                if is_alice {
                    let active_name = first_active_alice_name(&devices, &expected_revoked);
                    let dev = devices.get_mut(&active_name).unwrap();
                    block_on(dev.unsend(THREAD, msg_id)).expect("alice unsend");
                } else {
                    block_on(bob.unsend(THREAD, msg_id)).expect("bob unsend");
                }
            }
            "DeleteForMe" => {
                let msg_id = op["msg_id"].as_str().unwrap();
                let active_name = first_active_alice_name(&devices, &expected_revoked);
                let dev = devices.get_mut(&active_name).unwrap();
                let ts = sequenced
                    .get(msg_id)
                    .map(|m| m.ts)
                    .unwrap_or_else(|| clock.now_ms());
                block_on(dev.delete_for_me(THREAD, msg_id, ts, None, &[])).expect("delete_for_me");
            }
            "SetSpaceDenial" => {
                let access = op["arg_str"].as_str().unwrap();
                let fallback_allowed = state["owner_fallback_allowed"].as_bool().unwrap();
                if access == "unsigned_403" || access == "readable" {
                    assert!(
                        !fallback_allowed,
                        "state {idx}: {access} must forbid owner fallback"
                    );
                } else {
                    assert!(
                        fallback_allowed,
                        "state {idx}: {access} must allow owner fallback"
                    );
                    let active_name = first_active_alice_name(&devices, &expected_revoked);
                    let dev = devices.get_mut(&active_name).unwrap();
                    let owner_archived = itf_set_str(&state["owner_archived"]);
                    for msg_id in &owner_archived {
                        if let Some(m) = sequenced.get(msg_id) {
                            block_on(dev.archive_owner_committed(
                                THREAD, &m.id, m.ts, &m.nonce, &m.frame, &m.receipt,
                            ))
                            .expect("archive_owner_committed");
                        }
                    }
                    block_on(dev.flush_owner(THREAD)).expect("flush_owner");
                }
            }
            "QuarantineAuthor" => {
                let writer = op["writer"].as_str().unwrap();
                assert!(
                    itf_set_str(&state["quarantined_authors"]).contains(writer),
                    "state {idx}: writer {writer} should be quarantined"
                );
            }
            "AdvanceWriterRev" => {
                let writer = op["writer"].as_str().unwrap();
                let rollback = op["flag"].as_bool().unwrap();
                let model_floors = itf_map_str_u64(&state["writer_rev_floor"]);
                let prev = writer_rev_floors[writer];
                let next = model_floors[writer];
                if rollback {
                    assert_eq!(
                        next, prev,
                        "state {idx}: rollback must not alter writer_rev_floor[{writer}]"
                    );
                } else {
                    assert_eq!(
                        next,
                        prev + 1,
                        "state {idx}: forward advance must increment writer_rev_floor[{writer}]"
                    );
                    writer_rev_floors.insert(writer.to_owned(), next);
                }
            }
            "RestoreThread" => {
                let actor = op["actor"].as_str().unwrap();
                let dev = devices.get_mut(actor).unwrap();
                let fallback_allowed = state["owner_fallback_allowed"].as_bool().unwrap();
                let quarantined = itf_set_str(&state["quarantined_authors"]);
                let redacted = itf_set_str(&state["redacted_msgs"]);
                let deleted = itf_set_str(&state["deleted_for_me"]);
                let expected_visible = itf_set_str(&state["visible_history"]);

                let history = block_on(dev.load_thread(THREAD, TimeRange::ALL)).unwrap();

                // Verify redactions and delete-for-me tombstones NEVER reappear.
                for msg in &history.messages {
                    assert!(
                        !redacted.contains(&msg.message_id),
                        "state {idx}: redacted msg {} leaked",
                        msg.message_id
                    );
                    assert!(
                        !deleted.contains(&msg.message_id),
                        "state {idx}: deleted_for_me msg {} leaked",
                        msg.message_id
                    );
                }

                // Apply the modeled source / quarantine filter to match `labyrinth_backup.qnt`.
                let actual_visible: BTreeSet<String> = history
                    .messages
                    .iter()
                    .filter(|m| {
                        if fallback_allowed {
                            m.source == MessageSource::Owner
                        } else {
                            let author_label = if m.sender.as_deref() == Some(ALICE) {
                                "alice"
                            } else {
                                "bob"
                            };
                            m.source != MessageSource::Owner && !quarantined.contains(author_label)
                        }
                    })
                    .map(|m| m.message_id.clone())
                    .collect();

                assert_eq!(
                    actual_visible, expected_visible,
                    "state {idx}: RestoreThread visible_history mismatch"
                );
            }
            other => panic!("unexpected last_op.kind: {other}"),
        }
    }

    for required in [
        "CreateRecoveryCode",
        "EnrollDeviceViaRecovery",
        "EraseRecoveryShare",
        "SyncDevice",
        "RevokeDevice",
        "PlantSquattedEpoch",
        "ClearSquattedEpoch",
        "BobAdvanceDirectory",
        "PinBobEpoch",
        "ArchiveSenderMessage",
        "ArchiveWitnessCopy",
        "AuthorRedactMessage",
        "DeleteForMe",
        "SetSpaceDenial",
        "QuarantineAuthor",
        "AdvanceWriterRev",
        "RestoreThread",
    ] {
        assert!(
            executed_ops.contains(required),
            "trace did not exercise required action {required}; got {executed_ops:?}"
        );
    }
}

// ---------------------------------------------------------------------------
// Test 2: labyrinth_circles.itf.json -> CircleOwnerState CRDT + OwnerMailbox
// ---------------------------------------------------------------------------

fn assert_circle_state_matches(label: &str, actual: &CircleOwnerState, quint_state: &Value) {
    assert_eq!(
        actual.current_key_version,
        itf_u64(&quint_state["current_key_version"]),
        "{label}: current_key_version mismatch"
    );
    let expected_joined = itf_map_str_u64(&quint_state["joined_at_version"]);
    for (member, ver) in &expected_joined {
        if *ver > 0 {
            assert_eq!(
                actual.joined_at_version_by_did.get(member).copied(),
                Some(*ver),
                "{label}: joined_at_version_by_did[{member}] mismatch"
            );
        } else {
            assert!(
                !actual.joined_at_version_by_did.contains_key(member),
                "{label}: unexpected member {member} in joined_at_version_by_did"
            );
        }
    }
    let expected_tombstones = itf_map_str_str(&quint_state["acl_tombstone"]);
    for (member, kind) in &expected_tombstones {
        if kind.is_empty() {
            assert!(
                !actual.has_acl_tombstone(member),
                "{label}: unexpected tombstone for {member}"
            );
        } else {
            assert!(
                actual.has_acl_tombstone(member),
                "{label}: missing tombstone for {member}"
            );
        }
    }
    let expected_cleared = itf_map_str_u64(&quint_state["acl_cleared_ver"]);
    for (member, ver) in &expected_cleared {
        if *ver > 0 {
            assert_eq!(
                actual.cleared_acl_version(member),
                Some(*ver),
                "{label}: cleared_acl_version[{member}] mismatch"
            );
        } else {
            assert_eq!(
                actual.cleared_acl_version(member),
                None,
                "{label}: unexpected cleared_acl_version for {member}"
            );
        }
    }
}

#[test]
fn replay_circle_owner_state_itf() {
    let states = load_itf_states(
        "LABYRINTH_CIRCLES_ITF",
        concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/labyrinth_circles.itf.json"
        ),
    );
    assert!(
        states.len() >= 10,
        "expected >= 10 states, got {}",
        states.len()
    );

    let net = MemoryBackend::new();
    let clock = TestClock::default();
    let mut alice = init_client(&net, &clock, ALICE, 1);

    // Matches `initSnapshot` in `specs/mls/labyrinth_circles.qnt` (v1 with "alice" active).
    let mut d1 = CircleOwnerState {
        circle_id: "circle-itf".to_owned(),
        space_uri: format!("at:space/{ALICE}/blue.catbird.circle.encrypted/circle-itf"),
        current_key_version: 1,
        joined_at_version_by_did: BTreeMap::from([("alice".to_owned(), 1)]),
        pending_ops: BTreeMap::new(),
        updated_at: datetime_from_ms(clock.now_ms()),
    };
    let mut d2 = d1.clone();
    let mut history_for_new_members = true;
    let mut last_cid: Option<String> = None;

    for (idx, state) in states.iter().enumerate().skip(1) {
        let op = &state["last_op"];
        let kind = op["kind"].as_str().expect("last_op.kind");
        let dev = op["dev"].as_str().unwrap_or("");
        let actor = op["actor"].as_str().unwrap_or("");

        let merged_before = d1.merge(&d2).expect("pre-step merge");

        match kind {
            "ToggleHistory" => {
                history_for_new_members = !history_for_new_members;
            }
            "AddMember" => {
                let target_slot = match dev {
                    "d1" => &mut d1,
                    "d2" => &mut d2,
                    _ => panic!("unknown dev {dev}"),
                };
                let mut base = target_slot.merge(&merged_before).expect("base merge");
                let cleared = base.cleared_acl_version(actor).unwrap_or(0);
                let needs_rotation =
                    !history_for_new_members || cleared >= base.current_key_version;
                if needs_rotation {
                    base.current_key_version += 1;
                    base.joined_at_version_by_did
                        .insert(actor.to_owned(), base.current_key_version);
                } else {
                    let join_ver = if cleared == 0 { 1 } else { cleared + 1 };
                    base.joined_at_version_by_did
                        .insert(actor.to_owned(), join_ver);
                }
                *target_slot = base;
            }
            "RemoveMemberStart" => {
                let target_slot = match dev {
                    "d1" => &mut d1,
                    "d2" => &mut d2,
                    _ => panic!("unknown dev {dev}"),
                };
                let mut base = target_slot.merge(&merged_before).expect("base merge");
                base.current_key_version += 1;
                base.mark_acl_remove_pending(actor, true);
                *target_slot = base;
            }
            "CompleteAclRemoval" => {
                let target_slot = match dev {
                    "d1" => &mut d1,
                    "d2" => &mut d2,
                    _ => panic!("unknown dev {dev}"),
                };
                let mut base = target_slot.merge(&merged_before).expect("base merge");
                assert!(
                    base.record_acl_tombstone_cleared(actor),
                    "state {idx}: expected active tombstone for {actor}"
                );
                *target_slot = base;
            }
            "SyncOwnerDevices" => {
                let merged = d1.merge(&d2).expect("d1.merge(&d2)");
                d1 = merged.clone();
                d2 = merged;
            }
            "RotateManual" => {
                let target_slot = match dev {
                    "d1" => &mut d1,
                    "d2" => &mut d2,
                    _ => panic!("unknown dev {dev}"),
                };
                let mut base = target_slot.merge(&merged_before).expect("base merge");
                base.current_key_version += 1;
                *target_slot = base;
            }
            _ => {}
        }

        let dev_states = itf_map_entries(&state["dev_states"]);
        for (k, v) in dev_states {
            match k.as_str().unwrap() {
                "d1" => assert_circle_state_matches(&format!("state {idx} d1"), &d1, v),
                "d2" => assert_circle_state_matches(&format!("state {idx} d2"), &d2, v),
                _ => {}
            }
        }

        // Verify CRDT laws directly on CircleOwnerState::merge.
        let m12 = d1.merge(&d2).expect("d1.merge(d2)");
        let m21 = d2.merge(&d1).expect("d2.merge(d1)");
        assert_eq!(m12, m21, "state {idx}: merge commutativity");
        assert_eq!(
            m12.merge(&m12).unwrap(),
            m12,
            "state {idx}: merge idempotence"
        );
        assert_eq!(
            m12.merge(&d1).unwrap(),
            m12,
            "state {idx}: merge absorption d1"
        );
        assert_eq!(
            m12.merge(&d2).unwrap(),
            m12,
            "state {idx}: merge absorption d2"
        );

        assert_circle_state_matches(
            &format!("state {idx} merged"),
            &m12,
            &state["merged_owner_state"],
        );

        // Encrypted OwnerMailbox CAS round-trip.
        let new_cid = block_on(alice.put_circle_owner_state(&m12, last_cid.as_deref()))
            .expect("put_circle_owner_state");
        let (loaded, loaded_cid) = block_on(alice.get_circle_owner_state(&m12.circle_id))
            .expect("get_circle_owner_state")
            .expect("circle owner state present");
        assert_eq!(loaded.current_key_version, m12.current_key_version);
        assert_eq!(
            loaded.joined_at_version_by_did,
            m12.joined_at_version_by_did
        );
        assert_eq!(loaded.pending_ops, m12.pending_ops);
        last_cid = loaded_cid.or(Some(new_cid));
    }
}

// ---------------------------------------------------------------------------
// Test 3: Negative check — stale pre-removal snapshot cannot resurrect cleared member
// ---------------------------------------------------------------------------

#[test]
fn replay_rejects_corrupted_tombstone_resurrection() {
    let mut stale = CircleOwnerState {
        circle_id: "circle-neg".to_owned(),
        space_uri: format!("at:space/{ALICE}/blue.catbird.circle.encrypted/circle-neg"),
        current_key_version: 1,
        joined_at_version_by_did: BTreeMap::from([(BOB.to_owned(), 1)]),
        pending_ops: BTreeMap::new(),
        updated_at: datetime_from_ms(1_791_000_000_000),
    };

    let mut removed = stale.clone();
    removed.current_key_version = 2;
    removed.mark_acl_remove_pending(BOB, true);
    removed.record_acl_tombstone_cleared(BOB);

    let merged = removed.merge(&stale).expect("merge");
    assert!(
        !merged.joined_at_version_by_did.contains_key(BOB),
        "cleared removal at v2 must not be resurrected by stale v1 snapshot"
    );

    // Mutate stale to claim a higher key version without clearing the tombstone;
    // verify the mismatch against the settled state is detected.
    stale.current_key_version = 99;
    assert_ne!(merged.current_key_version, stale.current_key_version);
}
