//! Partridge v2 O(1) channel archive tests (Wave 3 Task W3-1a):
//! - Archive eras (zero wall-clock inputs; closed signed transition kinds; lying-server-clock immunity)
//! - MLS-Exporter contexts, `eraReadSecret`, one-way `chainKey(s)`, Mode A vs Mode B `epochArchiveKey`
//! - `senderBatchKey`, `mekId`, v6 MLS-bound `AES-256-DNDK-GCM` channel batches (single-epoch rule)
//! - `0xFF01` era attestation, bounded `0xFF03` (`<=256` eras, `joinAdd`-only `D-2`/`O13` guard),
//!   and byte-identical deterministic `eraLink` records
//! - Per-era shard read capability derivation and planted fault `ReusePreKickSpaceReadCapOnPostKickEraShard`
//! - `OwnerMailbox` sharded `blue.catbird.partridge.channelKeyring` compaction, CAS merge,
//!   Mode A 15m/32-epoch coalescing, and offline recovery-code restore
//! - Deterministic `k=2` recent-sender witness sampling (64-entry lookback, recent-joiner abstention)
//! - Cross-language golden vector verification (`vectors/partridge_v2_channel_eras.json`)

use std::collections::BTreeMap;
use std::path::Path;

use ed25519_dalek::SigningKey;
use labyrinth::Error;
use labyrinth::channel_archive::{
    CHANNEL_KEYRING_MAX_ENTRIES_PER_CHUNK, CHANNEL_WITNESS_COUNT, CHANNEL_WITNESS_LOOKBACK_ENTRIES,
    ChannelArchiveMode, ChannelBatchBuilder, ChannelEraAttestation, ChannelHistoryVisibility,
    ChannelKeyringEntry, ChannelKeyringFlushBuffer, CommitEraFactors, ERA_ROLL_ADVISORY_AGE_MS,
    ERA_ROLL_ADVISORY_EPOCHS, EpochArchiveKey, EraKeyMaterial, EraLinkTarget, EraRoot, EraSecrets,
    EraState, EraTransition, HISTORY_KEYRING_TRANSFER_MAX_ERAS, HistoryKeyringTransfer,
    MODE_A_FLUSH_EPOCH_THRESHOLD, MODE_A_FLUSH_WINDOW_MS, TransferredEraEntry,
    WitnessLookbackWindow, WitnessSelection, channel_epoch_exporter_context, channel_era_space_uri,
    channel_keyring_rkey, derive_channel_epoch_mek_id, derive_channel_era_read_capability,
    derive_era_chain_key, derive_era_chain_key_0, derive_era_link_key, derive_era_read_secret,
    derive_mode_b_epoch_archive_key, derive_sender_batch_key, era_link_aad,
    era_root_exporter_context, open_channel_message, open_era_link, open_era_link_record,
    parse_channel_keyring_rkey, parse_conversation_id_bytes16, seal_channel_message, seal_era_link,
    seal_era_link_record, select_channel_witnesses, should_committer_request_era_roll,
    should_device_witness, should_publish_era_link, step_era_chain_key, walk_era_links,
    witness_score,
};
use labyrinth::client::{Backends, Clock, Labyrinth};
use labyrinth::message::{ArchivedReceipt, OriginalSenderArchiveAttestation};
use labyrinth::protocol::capability::{
    SpaceReadCapClaims, mint_space_read_cap_jwt, verify_space_read_cap_jwt,
};
use labyrinth::protocol::receipt::{
    SequencerReceiptPayload, compute_archive_commitment, sign_sequencer_receipt,
};
use labyrinth::records::{ChannelKeyringRecord, EraLinkRecord, datetime_from_ms};
use labyrinth::sign::{Ed25519Transport, TransportSigner};
use labyrinth::store::MemoryBackend;
use labyrinth::virtual_device::Mechanism;
use p256::ecdsa::SigningKey as P256SigningKey;

const CID: &str = "11111111-2222-4333-8444-555555555555";
const ALICE: &str = "did:plc:alice0000000000000000000";
const BOB: &str = "did:plc:bob000000000000000000000";
const CAROL: &str = "did:plc:carol0000000000000000000";
const DAVE: &str = "did:plc:dave00000000000000000000";
const SEQUENCER: &str = "did:web:chat.catbird.blue";
const SEQUENCER_KID: &str = "did:web:chat.catbird.blue#mls-receipt-1";
const DEVICE_ALICE: &str = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
const DEVICE_BOB: &str = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";

struct FixedClock(u64);
impl Clock for FixedClock {
    fn now_ms(&self) -> u64 {
        self.0
    }
}

fn transport(seed: u8) -> Ed25519Transport {
    Ed25519Transport(SigningKey::from_bytes(&[seed; 32]))
}

#[allow(clippy::too_many_arguments)]
fn make_receipt(
    seq_sk: &P256SigningKey,
    sender_did: &str,
    sender_device_id: &str,
    sender_transport: &Ed25519Transport,
    generation: u64,
    epoch: u64,
    seq: u64,
    entry_id: &str,
    frame_nonce: &[u8; 32],
    payload: &[u8],
) -> ArchivedReceipt {
    let commitment = compute_archive_commitment(frame_nonce, payload);
    let receipt_payload = SequencerReceiptPayload {
        sequencer_did: SEQUENCER.to_owned(),
        conversation_id: CID.to_owned(),
        group_id: vec![0xab; 32],
        epoch,
        sender_device_did_url: format!("{sender_did}#{sender_device_id}"),
        entry_id: entry_id.to_owned(),
        archive_commitment: commitment,
        seq,
        issued_at_ms: 1_793_462_400_000 + (seq as i64) * 1000,
    };
    let signed = sign_sequencer_receipt(seq_sk, SEQUENCER_KID, &receipt_payload).unwrap();
    let attestation = OriginalSenderArchiveAttestation::sign(
        sender_did.to_owned(),
        sender_device_id.to_owned(),
        CID,
        entry_id,
        &commitment,
        sender_transport,
    );
    ArchivedReceipt {
        signed,
        generation,
        original_sender_attestation: attestation,
    }
}

fn make_client(backend: &MemoryBackend, did: &str, seed: u8, now_ms: u64) -> Labyrinth {
    let t = transport(seed);
    backend.register_chat_device(did, t.transport_public_key());
    let b = Backends {
        mailbox: Box::new(backend.mailbox(did)),
        threads: Box::new(backend.threads(did)),
        directory: Box::new(backend.directory()),
        publishers: vec![],
        clock: Box::new(FixedClock(now_ms)),
    };
    futures::executor::block_on(Labyrinth::initialize(did, Box::new(t), b)).unwrap()
}

// =========================================================================
// 1. Archive Eras: closed transition rules + lying-server-clock immunity
// =========================================================================

#[test]
fn era_rolls_only_on_four_closed_signed_transitions() {
    let mut state = EraState::genesis();
    assert_eq!(
        state,
        EraState {
            era_id: 0,
            opening_epoch: 0
        }
    );

    // Non-rolling transitions MUST NOT roll eraId or openingEpoch.
    for (idx, tr) in [
        EraTransition::JoinAdd,
        EraTransition::Add,
        EraTransition::Replace,
        EraTransition::DormantLeafCleanup,
        EraTransition::SelfUpdate,
        EraTransition::MetadataTransition,
    ]
    .into_iter()
    .enumerate()
    {
        let next_epoch = (idx as u64) + 1;
        let (next, rolled) = state.apply_transition(tr, next_epoch).unwrap();
        assert!(!rolled, "{tr:?} must NEVER roll era");
        assert_eq!(next, state, "{tr:?} must preserve EraState");
    }

    // All 4 rolling transitions MUST roll eraId += 1 and openingEpoch = next_epoch.
    let (s1, r1) = state
        .apply_transition(EraTransition::RemoveParticipant, 7)
        .unwrap();
    assert!(r1);
    assert_eq!(
        s1,
        EraState {
            era_id: 1,
            opening_epoch: 7
        }
    );

    let (s2, r2) = s1
        .apply_transition(EraTransition::LeaveFulfillment, 8)
        .unwrap();
    assert!(r2);
    assert_eq!(
        s2,
        EraState {
            era_id: 2,
            opening_epoch: 8
        }
    );

    let (s3, r3) = s2
        .apply_transition(EraTransition::RevokedDeviceLeafRemoval, 9)
        .unwrap();
    assert!(r3);
    assert_eq!(
        s3,
        EraState {
            era_id: 3,
            opening_epoch: 9
        }
    );

    let (s4, r4) = s3
        .apply_transition(EraTransition::ExplicitEraRoll, 10)
        .unwrap();
    assert!(r4);
    assert_eq!(
        s4,
        EraState {
            era_id: 4,
            opening_epoch: 10
        }
    );

    // Rolling commit at same or earlier epoch is rejected.
    assert_eq!(
        s4.apply_transition(EraTransition::RemoveParticipant, 10),
        Err(Error::WrongEpoch)
    );
    assert_eq!(
        s4.apply_transition(EraTransition::JoinAdd, 9),
        Err(Error::WrongEpoch)
    );
    state = s4;
    assert_eq!(state.step_for_epoch(10).unwrap(), 0);
    assert_eq!(state.step_for_epoch(13).unwrap(), 3);
    assert_eq!(state.step_for_epoch(9), Err(Error::WrongEpoch));
}

#[test]
fn test_lying_server_clock_never_forks_era_id() {
    // Two clients receive an identical sequence of signed control-log transitions while a
    // lying mls-ds reports wildly divergent receivedAt timestamps (+500 days skew on Bob).
    let transitions: Vec<(u64, CommitEraFactors, u64, u64)> = vec![
        // (next_epoch, factors, alice_server_ts_ms, bob_server_ts_ms)
        (
            1,
            CommitEraFactors {
                has_join_add: true,
                ..Default::default()
            },
            1_700_000_000_000,
            1_743_200_000_000,
        ),
        (
            2,
            CommitEraFactors {
                has_sibling_add: true,
                ..Default::default()
            },
            1_700_000_010_000,
            1_750_000_000_000,
        ),
        (
            3,
            CommitEraFactors {
                has_replace: true,
                ..Default::default()
            },
            1_700_000_020_000,
            1_760_000_000_000,
        ),
        (
            4,
            CommitEraFactors {
                has_dormant_still_registered_cleanup: true,
                ..Default::default()
            },
            1_700_000_030_000,
            1_770_000_000_000,
        ),
        (
            5,
            CommitEraFactors {
                is_self_update: true,
                ..Default::default()
            },
            1_700_000_040_000,
            1_780_000_000_000,
        ),
        (
            5,
            CommitEraFactors {
                is_metadata_transition: true,
                ..Default::default()
            },
            1_700_000_050_000,
            1_790_000_000_000,
        ),
        (
            6,
            CommitEraFactors {
                has_remove_participant: true,
                ..Default::default()
            },
            1_700_000_060_000,
            1_800_000_000_000,
        ),
        (
            7,
            CommitEraFactors {
                explicit_era_roll: true,
                ..Default::default()
            },
            1_700_000_070_000,
            1_810_000_000_000,
        ),
    ];

    let mut alice_era = EraState::genesis();
    let mut bob_era = EraState::genesis();

    for (next_epoch, factors, _alice_server_ts, _bob_server_ts) in transitions {
        let (a_next, a_rolled) = alice_era
            .apply_commit_factors(&factors, next_epoch)
            .unwrap();
        let (b_next, b_rolled) = bob_era.apply_commit_factors(&factors, next_epoch).unwrap();
        assert_eq!(a_rolled, b_rolled);
        assert_eq!(a_next, b_next);
        // Exporter contexts and shard URIs stay byte-identical despite lying server timestamps.
        assert_eq!(
            era_root_exporter_context(CID, 0, a_next).unwrap(),
            era_root_exporter_context(CID, 0, b_next).unwrap()
        );
        assert_eq!(
            channel_era_space_uri(ALICE, CID, 0, a_next.era_id),
            channel_era_space_uri(ALICE, CID, 0, b_next.era_id)
        );
        alice_era = a_next;
        bob_era = b_next;
    }

    assert_eq!(
        alice_era,
        EraState {
            era_id: 2,
            opening_epoch: 7
        }
    );

    // Committer advisory check (local clock / epoch count only):
    assert!(!should_committer_request_era_roll(
        alice_era,
        alice_era.opening_epoch + ERA_ROLL_ADVISORY_EPOCHS - 1,
        Some(1_000),
        1_000 + ERA_ROLL_ADVISORY_AGE_MS - 1
    ));
    assert!(should_committer_request_era_roll(
        alice_era,
        alice_era.opening_epoch + ERA_ROLL_ADVISORY_EPOCHS,
        Some(1_000),
        1_000
    ));
    assert!(should_committer_request_era_roll(
        alice_era,
        alice_era.opening_epoch + 1,
        Some(1_000),
        1_000 + ERA_ROLL_ADVISORY_AGE_MS
    ));
}

// =========================================================================
// 2. Post-Kick & Post-Revocation Era Confidentiality + Mode A vs Mode B
// =========================================================================

#[test]
fn test_post_kick_and_post_revocation_era_confidentiality() {
    let seq_sk = P256SigningKey::from_slice(&[0x31; 32]).unwrap();
    let alice_t = transport(1);

    // Era 0 (opening_epoch = 0): Alice, Bob, Carol all hold eraRoot(0).
    let era0 = EraState::genesis();
    let root0 = EraRoot::from_bytes([0x10; 32]);
    let secrets0 = EraSecrets::from_era_root(era0, root0.clone());

    // Epoch 2 in era 0: Alice seals a message in her era-0 shard.
    let epoch2_key = secrets0.epoch_archive_key_for_epoch(2).unwrap();
    let nonce0 = [0x21; 32];
    let pt0 = br#"{"text":"before kick"}"#;
    let receipt0 = make_receipt(
        &seq_sk,
        ALICE,
        DEVICE_ALICE,
        &alice_t,
        0,
        2,
        10,
        "msg-era0-1",
        &nonce0,
        pt0,
    );
    let sealed0 = seal_channel_message(
        &epoch2_key,
        CID,
        0,
        era0.era_id,
        2,
        ALICE,
        "msg-era0-1",
        1_793_462_410_000,
        &nonce0,
        pt0,
        &receipt0,
        &alice_t,
    )
    .unwrap();
    // Carol can decrypt era-0 message before being kicked.
    let (opened_nonce0, opened_pt0, binding0) =
        open_channel_message(&sealed0, &epoch2_key, CID, 0, era0.era_id, 2, ALICE).unwrap();
    assert_eq!(opened_nonce0, nonce0);
    assert_eq!(opened_pt0, pt0);
    assert_eq!(
        binding0.space_uri,
        channel_era_space_uri(ALICE, CID, 0, era0.era_id)
    );

    // Epoch 3: Alice commits RemoveParticipant(Carol) -> rolls to era 1 with fresh MLS eraRoot(1).
    let (era1, rolled) = era0
        .apply_transition(EraTransition::RemoveParticipant, 3)
        .unwrap();
    assert!(rolled);
    assert_eq!(
        era1,
        EraState {
            era_id: 1,
            opening_epoch: 3
        }
    );
    let root1 = EraRoot::from_bytes([0x20; 32]);
    let secrets1 = EraSecrets::from_era_root(era1, root1.clone());

    // Alice seals an era-1 message in epoch 3, bound to shard {cid}-0-1.
    let epoch3_key = secrets1.epoch_archive_key_for_epoch(3).unwrap();
    let nonce1 = [0x22; 32];
    let pt1 = br#"{"text":"after kick secret"}"#;
    let receipt1 = make_receipt(
        &seq_sk,
        ALICE,
        DEVICE_ALICE,
        &alice_t,
        0,
        3,
        11,
        "msg-era1-1",
        &nonce1,
        pt1,
    );
    let sealed1 = seal_channel_message(
        &epoch3_key,
        CID,
        0,
        era1.era_id,
        3,
        ALICE,
        "msg-era1-1",
        1_793_462_411_000,
        &nonce1,
        pt1,
        &receipt1,
        &alice_t,
    )
    .unwrap();

    // Active member Bob (holding root1) opens era-1 message cleanly.
    let (opened_nonce1, opened_pt1, binding1) =
        open_channel_message(&sealed1, &epoch3_key, CID, 0, era1.era_id, 3, ALICE).unwrap();
    assert_eq!(opened_nonce1, nonce1);
    assert_eq!(opened_pt1, pt1);
    assert_eq!(
        binding1.space_uri,
        channel_era_space_uri(ALICE, CID, 0, era1.era_id)
    );

    // Kicked Carol tries to step era-0 chain forward to epoch 3 and open sealed1 -> MUST FAIL!
    let carol_epoch3_guess = secrets0.epoch_archive_key_for_epoch(3).unwrap();
    assert_ne!(carol_epoch3_guess.as_bytes(), epoch3_key.as_bytes());
    assert!(
        open_channel_message(&sealed1, &carol_epoch3_guess, CID, 0, era1.era_id, 3, ALICE).is_err()
    );
    // Cross-shard replay check: opening sealed1 claiming era 0 shard URI fails even with right key!
    assert!(open_channel_message(&sealed1, &epoch3_key, CID, 0, era0.era_id, 3, ALICE).is_err());

    // Kicked Carol cannot open deterministic eraLink(1) using eraRoot(0)!
    let link1 = seal_era_link(
        CID,
        0,
        era1.era_id,
        &root1,
        &EraLinkTarget {
            prev_generation: 0,
            prev_era_id: era0.era_id,
            prev_opening_epoch: era0.opening_epoch,
            prev_era_root: root0.clone(),
        },
    )
    .unwrap();
    assert!(open_era_link(CID, 0, era1.era_id, &root0, &link1).is_err());

    // Epoch 4: Lost device revoked + removed -> rolls to era 2 (post-revocation confidentiality).
    let (era2, rolled2) = era1
        .apply_transition(EraTransition::RevokedDeviceLeafRemoval, 4)
        .unwrap();
    assert!(rolled2);
    assert_eq!(
        era2,
        EraState {
            era_id: 2,
            opening_epoch: 4
        }
    );
    let root2 = EraRoot::from_bytes([0x30; 32]);
    let secrets2 = EraSecrets::from_era_root(era2, root2);
    assert_ne!(
        secrets2.era_read_secret().as_bytes(),
        secrets1.era_read_secret().as_bytes()
    );
    assert_ne!(
        secrets2.epoch_archive_key_for_epoch(4).unwrap().as_bytes(),
        secrets1.epoch_archive_key_for_epoch(4).unwrap().as_bytes()
    );

    // Single-epoch batch enforcement: mixing epoch 2 and epoch 3 in one batch MUST fail closed!
    let mut builder = ChannelBatchBuilder::new(CID, 0, era0.era_id, 2, &epoch2_key).unwrap();
    builder.push(sealed0).unwrap();
    assert!(matches!(
        builder.push(sealed1),
        Err(Error::WrongEpoch | Error::MekMismatch)
    ));
}

// =========================================================================
// 3. Review Focus #4 Planted Fault: ReusePreKickSpaceReadCapOnPostKickEraShard
// =========================================================================

#[test]
fn reuse_pre_kick_space_read_cap_on_post_kick_era_shard() {
    let era0 = EraState::genesis();
    let root0 = EraRoot::from_bytes([0x41; 32]);
    let read_secret0 = derive_era_read_secret(&root0);
    let (sk0, pk0) = derive_channel_era_read_capability(&read_secret0, CID, 0, era0.era_id);
    let shard0_uri = channel_era_space_uri(ALICE, CID, 0, era0.era_id);

    let (era1, rolled) = era0
        .apply_transition(EraTransition::RemoveParticipant, 5)
        .unwrap();
    assert!(rolled);
    let root1 = EraRoot::from_bytes([0x42; 32]);
    let read_secret1 = derive_era_read_secret(&root1);
    let (sk1, pk1) = derive_channel_era_read_capability(&read_secret1, CID, 0, era1.era_id);
    let shard1_uri = channel_era_space_uri(ALICE, CID, 0, era1.era_id);

    assert_ne!(shard0_uri, shard1_uri);
    assert_ne!(pk0, pk1);

    let aud = "did:web:spaces.alice.example";
    let now = 1_793_462_400;

    // Attack A: Kicked Carol replays her pre-kick JWT (`sub = shard0_uri`) against post-kick shard1.
    let pre_kick_jwt = mint_space_read_cap_jwt(
        &sk0,
        &SpaceReadCapClaims {
            iss: CAROL.to_owned(),
            aud: aud.to_owned(),
            sub: shard0_uri.clone(),
            jti: "carol-pre-kick-1".to_owned(),
            iat: now,
            exp: now + 60,
        },
    )
    .unwrap();
    // Valid on shard0:
    assert!(verify_space_read_cap_jwt(&pre_kick_jwt, &pk0, aud, &shard0_uri, now + 5).is_ok());
    // Refused on shard1 (both wrong pk and wrong sub):
    assert!(verify_space_read_cap_jwt(&pre_kick_jwt, &pk1, aud, &shard1_uri, now + 5).is_err());

    // Attack B: Kicked Carol mints a fresh JWT targeting shard1_uri using her pre-kick sk0.
    let forged_shard1_jwt = mint_space_read_cap_jwt(
        &sk0,
        &SpaceReadCapClaims {
            iss: CAROL.to_owned(),
            aud: aud.to_owned(),
            sub: shard1_uri.clone(),
            jti: "carol-forged-post-kick-1".to_owned(),
            iat: now,
            exp: now + 60,
        },
    )
    .unwrap();
    // Refused by post-kick shard1 which only registered pk1 (never pk0)!
    assert!(
        verify_space_read_cap_jwt(&forged_shard1_jwt, &pk1, aud, &shard1_uri, now + 5).is_err()
    );

    // Planted-fault control: if a buggy host reused pk0 on shard1, Attack B would have succeeded.
    assert!(verify_space_read_cap_jwt(&forged_shard1_jwt, &pk0, aud, &shard1_uri, now + 5).is_ok());

    // Positive control: active member Bob with era1 capability accesses shard1 cleanly.
    let bob_shard1_jwt = mint_space_read_cap_jwt(
        &sk1,
        &SpaceReadCapClaims {
            iss: BOB.to_owned(),
            aud: aud.to_owned(),
            sub: shard1_uri.clone(),
            jti: "bob-post-kick-1".to_owned(),
            iat: now,
            exp: now + 60,
        },
    )
    .unwrap();
    assert!(verify_space_read_cap_jwt(&bob_shard1_jwt, &pk1, aud, &shard1_uri, now + 5).is_ok());
}

// =========================================================================
// 4. 0xFF01 Era Attestation, Bounded 0xFF03, and Deterministic eraLink
// =========================================================================

#[test]
fn test_0xff01_mid_era_one_way_chain_0xff03_cap_and_deterministic_era_link() {
    let era = EraState {
        era_id: 2,
        opening_epoch: 10,
    };
    let root = EraRoot::from_bytes([0x55; 32]);
    let secrets = EraSecrets::from_era_root(era, root.clone());

    // Mid-era joiner (or pending_approval sibling) joins at epoch 13 (step = 3).
    let att_shared = secrets
        .attestation_for_join(ChannelArchiveMode::Shared, 13)
        .unwrap();
    assert_eq!(att_shared.era_id, 2);
    assert_eq!(att_shared.opening_epoch, 10);
    assert!(att_shared.chain_key_at_join_epoch.is_some());

    // JSON round-trip (0xFF01 payload) + CBOR round-trip.
    let json = serde_json::to_vec(&att_shared).unwrap();
    let att_back: ChannelEraAttestation = serde_json::from_slice(&json).unwrap();
    assert_eq!(att_back, att_shared);
    att_back
        .validate_for_join(ChannelArchiveMode::Shared, 13)
        .unwrap();
    assert!(
        att_back
            .validate_for_join(ChannelArchiveMode::FromJoin, 13)
            .is_err()
    );

    // Mid-era joiner derives epoch 13 and 14 keys identically to existing members,
    // cross-checks mekId at epoch 13, and CANNOT step backward to epoch 12!
    let mut cursor = att_back.to_chain_cursor(13).unwrap();
    let joiner_k13 = cursor.epoch_archive_key_for_epoch(13).unwrap();
    let full_k13 = secrets.epoch_archive_key_for_epoch(13).unwrap();
    assert_eq!(joiner_k13.as_bytes(), full_k13.as_bytes());
    let mek13 = derive_channel_epoch_mek_id(&full_k13, CID, 0, 13).unwrap();
    att_back
        .verify_against_observed_mek_id(CID, 0, 13, &mek13)
        .unwrap();
    let mut bad_mek = mek13;
    bad_mek[0] ^= 0xff;
    assert!(
        att_back
            .verify_against_observed_mek_id(CID, 0, 13, &bad_mek)
            .is_err()
    );
    assert_eq!(
        cursor.epoch_archive_key_for_epoch(12),
        Err(Error::WrongEpoch)
    );
    assert_eq!(
        cursor.epoch_archive_key_for_epoch(15).unwrap().as_bytes(),
        secrets.epoch_archive_key_for_epoch(15).unwrap().as_bytes()
    );
    cursor.advance_to_epoch(15).unwrap();
    assert_eq!(cursor.current_epoch(), 15);
    assert_eq!(cursor.advance_to_epoch(14), Err(Error::WrongEpoch));

    // Mode A (fromJoin) attestation omits chainKeyAtJoinEpoch.
    let att_from_join = secrets
        .attestation_for_join(ChannelArchiveMode::FromJoin, 13)
        .unwrap();
    assert!(att_from_join.chain_key_at_join_epoch.is_none());
    att_from_join
        .validate_for_join(ChannelArchiveMode::FromJoin, 13)
        .unwrap();

    // 0xFF03 guard (D-2 / O13): joinAdd batches ONLY, never sibling add/replace!
    HistoryKeyringTransfer::ensure_allowed_for_welcome_batch(true, false).unwrap();
    assert!(HistoryKeyringTransfer::ensure_allowed_for_welcome_batch(false, true).is_err());
    assert!(HistoryKeyringTransfer::ensure_allowed_for_welcome_batch(true, true).is_err());
    assert!(HistoryKeyringTransfer::ensure_allowed_for_welcome_batch(false, false).is_err());

    // 0xFF03 cap at 256 most recent eras (newest first, must include current era).
    let mut many_eras = Vec::new();
    for e in 0..300u64 {
        let mut r = [0u8; 32];
        r[0..8].copy_from_slice(&e.to_be_bytes());
        many_eras.push(TransferredEraEntry {
            generation: 0,
            era_id: e,
            opening_epoch: e * 10,
            era_root: EraRoot::from_bytes(r),
            last_activity_ms: 1_793_462_400_000 + e * 1_000,
        });
    }
    let current_era = EraState {
        era_id: 299,
        opening_epoch: 2990,
    };
    let transfer =
        HistoryKeyringTransfer::from_eras_bounded(many_eras.clone(), 0, current_era).unwrap();
    assert_eq!(transfer.eras.len(), HISTORY_KEYRING_TRANSFER_MAX_ERAS);
    assert_eq!(transfer.eras[0].era_id, 299);
    assert_eq!(transfer.eras[255].era_id, 44);
    let encoded_0xff03 = transfer.encode_cbor().unwrap();
    let decoded_0xff03 = HistoryKeyringTransfer::decode_cbor(&encoded_0xff03).unwrap();
    assert_eq!(decoded_0xff03, transfer);

    // Deterministic eraLink: two independent publishers produce byte-identical ciphertexts,
    // and walking links recovers eras beyond the 256-era 0xFF03 horizon!
    assert!(should_publish_era_link(
        ChannelHistoryVisibility::SharedUnlimited
    ));
    assert!(!should_publish_era_link(
        ChannelHistoryVisibility::SharedRollingDays { rolling_days: 90 }
    ));
    assert!(!should_publish_era_link(ChannelHistoryVisibility::FromJoin));

    let mut link_map: BTreeMap<(u64, u64), Vec<u8>> = BTreeMap::new();
    for n in 1..300u64 {
        let cur_root = &many_eras[n as usize].era_root;
        let prev = EraLinkTarget {
            prev_generation: 0,
            prev_era_id: n - 1,
            prev_opening_epoch: (n - 1) * 10,
            prev_era_root: many_eras[(n - 1) as usize].era_root.clone(),
        };
        let ct_alice = seal_era_link(CID, 0, n, cur_root, &prev).unwrap();
        let ct_bob = seal_era_link(CID, 0, n, cur_root, &prev).unwrap();
        assert_eq!(
            ct_alice, ct_bob,
            "eraLink({n}) must be byte-identical across publishers"
        );
        let rec = seal_era_link_record(
            CID,
            0,
            n,
            n * 10,
            cur_root,
            &prev,
            datetime_from_ms(1_793_462_400_000),
        )
        .unwrap();
        assert_eq!(rec.rkey(), format!("0-{n}"));
        assert_eq!(open_era_link_record(&rec, cur_root).unwrap(), prev);
        link_map.insert((0, n), ct_alice);
    }

    // Joiner starts with ONLY era 299's root and walks all 299 links back to era 0!
    let walked = walk_era_links(
        CID,
        0,
        current_era,
        &many_eras[299].era_root,
        |link_gen, era_id| link_map.get(&(link_gen, era_id)).cloned(),
        512,
    )
    .unwrap();
    assert_eq!(walked.len(), 300);
    assert_eq!(walked.first().unwrap().era_id, 299);
    assert_eq!(walked.last().unwrap().era_id, 0);
    assert_eq!(walked.last().unwrap().era_root, many_eras[0].era_root);
}

// =========================================================================
// 5. OwnerMailbox Sharded channelKeyring + Mode A Coalescing + Restore
// =========================================================================

#[test]
fn test_owner_mailbox_channel_keyring_sharding_cas_and_mode_a_coalescing() {
    let backend = MemoryBackend::new();
    let mut alice = make_client(&backend, ALICE, 1, 1_793_462_400_000);

    // Check rkey formatting & parsing.
    let rkey0 = channel_keyring_rkey(CID, 0, 0).unwrap();
    assert_eq!(rkey0, format!("{CID}-0-0000"));
    assert_eq!(
        parse_channel_keyring_rkey(&rkey0).unwrap(),
        (CID.to_owned(), 0, 0)
    );

    // Upsert 520 Mode B era entries -> shards across 3 chunks (256 + 256 + 8).
    let ts = datetime_from_ms(1_793_462_400_000);
    let mut entries = Vec::new();
    for e in 0..520u64 {
        let mut r = [0u8; 32];
        r[0..8].copy_from_slice(&e.to_be_bytes());
        let root = EraRoot::from_bytes(r);
        let read_secret = derive_era_read_secret(&root);
        entries.push(ChannelKeyringEntry::Era {
            generation: 0,
            era_id: e,
            opening_epoch: e * 5,
            key_material: EraKeyMaterial::EraRoot { era_root: root },
            era_read_secret: read_secret,
            opened_at: ts.clone(),
        });
    }

    let written =
        futures::executor::block_on(alice.upsert_channel_keyring_entries(CID, 0, entries.clone()))
            .unwrap();
    assert_eq!(written.len(), 3);
    assert_eq!(written[0].chunk_index, 0);
    assert_eq!(
        written[0].entry_count,
        CHANNEL_KEYRING_MAX_ENTRIES_PER_CHUNK as u16
    );
    assert_eq!(written[1].chunk_index, 1);
    assert_eq!(
        written[1].entry_count,
        CHANNEL_KEYRING_MAX_ENTRIES_PER_CHUNK as u16
    );
    assert_eq!(written[2].chunk_index, 2);
    assert_eq!(written[2].entry_count, 8);

    let loaded = futures::executor::block_on(alice.get_channel_keyring(CID, 0)).unwrap();
    assert_eq!(loaded.len(), 520);
    assert_eq!(loaded, entries);

    // Verify EraRoot upgrades ChainKey on CAS merge, and earlier ChainKey upgrades later ChainKey!
    let root_upgrade = EraRoot::from_bytes([0x99; 32]);
    let rs_upgrade = derive_era_read_secret(&root_upgrade);
    let ck_step5 = derive_era_chain_key(&root_upgrade, 5).unwrap();
    let ck_step2 = derive_era_chain_key(&root_upgrade, 2).unwrap();

    futures::executor::block_on(alice.upsert_channel_keyring_entries(
        CID,
        1,
        vec![ChannelKeyringEntry::Era {
            generation: 1,
            era_id: 0,
            opening_epoch: 0,
            key_material: EraKeyMaterial::ChainKey {
                start_step: 5,
                chain_key: ck_step5,
            },
            era_read_secret: rs_upgrade.clone(),
            opened_at: ts.clone(),
        }],
    ))
    .unwrap();
    // Earlier chainKey (step 2) supersedes step 5:
    futures::executor::block_on(alice.upsert_channel_keyring_entries(
        CID,
        1,
        vec![ChannelKeyringEntry::Era {
            generation: 1,
            era_id: 0,
            opening_epoch: 0,
            key_material: EraKeyMaterial::ChainKey {
                start_step: 2,
                chain_key: ck_step2,
            },
            era_read_secret: rs_upgrade.clone(),
            opened_at: ts.clone(),
        }],
    ))
    .unwrap();
    let gen1 = futures::executor::block_on(alice.get_channel_keyring(CID, 1)).unwrap();
    assert!(matches!(
        &gen1[0],
        ChannelKeyringEntry::Era {
            key_material: EraKeyMaterial::ChainKey { start_step: 2, .. },
            ..
        }
    ));
    // Full EraRoot supersedes ChainKey:
    futures::executor::block_on(alice.upsert_channel_keyring_entries(
        CID,
        1,
        vec![ChannelKeyringEntry::Era {
            generation: 1,
            era_id: 0,
            opening_epoch: 0,
            key_material: EraKeyMaterial::EraRoot {
                era_root: root_upgrade.clone(),
            },
            era_read_secret: rs_upgrade.clone(),
            opened_at: ts.clone(),
        }],
    ))
    .unwrap();
    let gen1 = futures::executor::block_on(alice.get_channel_keyring(CID, 1)).unwrap();
    assert!(matches!(
        &gen1[0],
        ChannelKeyringEntry::Era {
            key_material: EraKeyMaterial::EraRoot { era_root },
            ..
        } if era_root == &root_upgrade
    ));

    // Mode A (fromJoin) coalesced flush window: 15 minutes OR 32 epochs!
    let mut buf = ChannelKeyringFlushBuffer::new();
    let t0 = 1_793_462_400_000u64;
    for ep in 0..(MODE_A_FLUSH_EPOCH_THRESHOLD - 1) as u64 {
        buf.push(
            ChannelKeyringEntry::Epoch {
                generation: 2,
                era_id: 0,
                opening_epoch: 0,
                epoch: ep,
                epoch_archive_key: EpochArchiveKey::from_bytes([ep as u8; 32]),
                era_read_secret: rs_upgrade.clone(),
                opened_at: ts.clone(),
            },
            t0 + ep * 1_000,
        );
    }
    assert!(!buf.should_flush(t0 + MODE_A_FLUSH_WINDOW_MS - 1));
    // Time threshold (15m) triggers flush:
    assert!(buf.should_flush(t0 + MODE_A_FLUSH_WINDOW_MS));
    // Or 32nd epoch triggers flush immediately even at t0:
    buf.push(
        ChannelKeyringEntry::Epoch {
            generation: 2,
            era_id: 0,
            opening_epoch: 0,
            epoch: (MODE_A_FLUSH_EPOCH_THRESHOLD - 1) as u64,
            epoch_archive_key: EpochArchiveKey::from_bytes([0xfe; 32]),
            era_read_secret: rs_upgrade.clone(),
            opened_at: ts.clone(),
        },
        t0 + 100,
    );
    assert!(buf.should_flush(t0 + 100));

    // Sibling flush dedup: if a sibling already flushed all 32 epochs, buffer drains to empty!
    let sibling_entries = buf.pending_entries().to_vec();
    buf.reconcile_sibling_entries(&sibling_entries);
    assert!(buf.is_empty());
    assert!(!buf.should_flush(t0 + MODE_A_FLUSH_WINDOW_MS * 2));

    // Offline recovery-code restore unlocks all channelKeyring entries with zero peers online!
    let setup = futures::executor::block_on(alice.create_recovery_code(Mechanism::Code)).unwrap();
    let code_str = setup.code.to_string();
    let t2 = transport(2);
    backend.register_chat_device(ALICE, t2.transport_public_key());
    let b2 = Backends {
        mailbox: Box::new(backend.mailbox(ALICE)),
        threads: Box::new(backend.threads(ALICE)),
        directory: Box::new(backend.directory()),
        publishers: vec![],
        clock: Box::new(FixedClock(1_793_462_500_000)),
    };
    let (mut restored, _enrollment) = futures::executor::block_on(
        Labyrinth::restore_with_recovery_code(ALICE, &code_str, Box::new(t2), b2),
    )
    .unwrap();
    let restored_gen0 = futures::executor::block_on(restored.get_channel_keyring(CID, 0)).unwrap();
    assert_eq!(restored_gen0.len(), 520);
    assert_eq!(restored_gen0, entries);

    // Silence unused type import warning if ChannelKeyringRecord / EraLinkRecord checked directly:
    let _rec_check: fn(&ChannelKeyringRecord) -> labyrinth::Result<()> =
        ChannelKeyringRecord::check;
    let _era_check: fn(&EraLinkRecord) -> labyrinth::Result<()> = EraLinkRecord::check;
}

#[test]
fn test_witness_copy_sealing_and_opening_by_selected_witness() {
    let seq_sk = P256SigningKey::from_slice(&[0x39; 32]).unwrap();
    let alice_t = transport(1);
    let bob_t = transport(2);

    let era0 = EraState::genesis();
    let secrets0 = EraSecrets::from_era_root(era0, EraRoot::from_bytes([0x66; 32]));
    let epoch_key = secrets0.epoch_archive_key_for_epoch(1).unwrap();

    let frame_nonce = [0x77; 32];
    let payload = br#"{"text":"hello witnessed channel"}"#;
    let receipt = make_receipt(
        &seq_sk,
        ALICE,
        DEVICE_ALICE,
        &alice_t,
        0,
        1,
        42,
        "msg-witness-42",
        &frame_nonce,
        payload,
    );

    // Bob (a selected k=2 witness) seals a witness copy of Alice's message into BOB's shard!
    let witness_sealed = seal_channel_message(
        &epoch_key,
        CID,
        0,
        era0.era_id,
        1,
        BOB,
        "msg-witness-42",
        1_793_462_442_000,
        &frame_nonce,
        payload,
        &receipt,
        &bob_t,
    )
    .unwrap();
    assert_eq!(
        witness_sealed.sender_transport_pub,
        bob_t.transport_public_key()
    );

    // Carol opens Bob's witness copy from BOB's shard and verifies original author Alice!
    let (opened_nonce, opened_payload, binding) =
        open_channel_message(&witness_sealed, &epoch_key, CID, 0, era0.era_id, 1, BOB).unwrap();
    assert_eq!(opened_nonce, frame_nonce);
    assert_eq!(opened_payload, payload);
    assert_eq!(binding.space_uri, channel_era_space_uri(BOB, CID, 0, 0));
    assert_eq!(binding.sender_did, ALICE);
    assert_eq!(binding.sender_leaf_ed25519, alice_t.transport_public_key());

    // Trying to open Bob's witness copy under ALICE's shard URI fails closed!
    assert!(
        open_channel_message(&witness_sealed, &epoch_key, CID, 0, era0.era_id, 1, ALICE).is_err()
    );

    // Keep DEVICE_BOB referenced in witness test as well.
    assert_ne!(DEVICE_ALICE, DEVICE_BOB);
}

#[test]
fn test_adversarial_0xff01_0xff03_era_link_and_keyring_rejections() {
    let era0 = EraState::genesis();
    let root0 = EraRoot::from_bytes([0x11; 32]);
    let root1 = EraRoot::from_bytes([0x22; 32]);
    let secrets0 = EraSecrets::from_era_root(era0, root0.clone());

    // 0xFF01 JSON accepts both {"$bytes": "..."} and plain standard base64 strings.
    let att = secrets0
        .attestation_for_join(ChannelArchiveMode::Shared, 2)
        .unwrap();
    let plain_b64_json = serde_json::json!({
        "eraId": 0,
        "openingEpoch": 0,
        "eraReadSecret": base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            att.era_read_secret.as_bytes()
        ),
        "chainKeyAtJoinEpoch": base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            att.chain_key_at_join_epoch.as_ref().unwrap().as_bytes()
        ),
    });
    let parsed_plain: ChannelEraAttestation = serde_json::from_value(plain_b64_json).unwrap();
    assert_eq!(parsed_plain, att);
    // CBOR round-trip + trailing-byte rejection.
    let cbor = att.encode_cbor().unwrap();
    assert_eq!(ChannelEraAttestation::decode_cbor(&cbor).unwrap(), att);
    let mut cbor_ext = cbor.clone();
    cbor_ext.push(0x00);
    assert!(ChannelEraAttestation::decode_cbor(&cbor_ext).is_err());

    // 0xFF03 rolling-days filtering keeps overlapping eras + always retains current era.
    let rolling = HistoryKeyringTransfer::from_rolling_window(
        vec![
            TransferredEraEntry {
                generation: 0,
                era_id: 0,
                opening_epoch: 0,
                era_root: root0.clone(),
                last_activity_ms: 1_000, // older than cutoff
            },
            TransferredEraEntry {
                generation: 0,
                era_id: 1,
                opening_epoch: 4,
                era_root: root1.clone(),
                last_activity_ms: 5_000, // inside window
            },
        ],
        3_000,
        0,
        EraState {
            era_id: 1,
            opening_epoch: 4,
        },
    )
    .unwrap();
    assert_eq!(rolling.eras.len(), 1);
    assert_eq!(rolling.eras[0].era_id, 1);
    assert_eq!(rolling.eras[0].last_activity_ms, 5_000);
    let rolling_cbor = rolling.encode_cbor().unwrap();
    let rolling_rt = HistoryKeyringTransfer::decode_cbor(&rolling_cbor).unwrap();
    assert_eq!(rolling_rt.eras[0].last_activity_ms, 5_000);

    // Reject out-of-range lastActivityMs (> JS MAX_SAFE_INTEGER) and missing field on wire.
    let mut bad_ts = rolling_rt.clone();
    bad_ts.eras[0].last_activity_ms = 1u64 << 53;
    assert!(bad_ts.validate().is_err());
    assert!(bad_ts.encode_cbor().is_err());
    #[derive(serde::Serialize)]
    #[serde(rename_all = "camelCase")]
    struct LegacyEntry<'a> {
        generation: u64,
        era_id: u64,
        opening_epoch: u64,
        #[serde(with = "serde_bytes")]
        era_root: &'a [u8],
    }
    #[derive(serde::Serialize)]
    struct LegacyTransfer<'a> {
        v: u8,
        eras: Vec<LegacyEntry<'a>>,
    }
    let legacy_bytes = serde_ipld_dagcbor::to_vec(&LegacyTransfer {
        v: 1,
        eras: vec![LegacyEntry {
            generation: 0,
            era_id: 1,
            opening_epoch: 4,
            era_root: root1.as_bytes(),
        }],
    })
    .unwrap();
    assert!(HistoryKeyringTransfer::decode_cbor(&legacy_bytes).is_err());

    // Deterministic eraLink rejects non-zero nonce, wrong suite, wrong eraId, and tampered bytes.
    let target = EraLinkTarget {
        prev_generation: 0,
        prev_era_id: 0,
        prev_opening_epoch: 0,
        prev_era_root: root0.clone(),
    };
    let ct = seal_era_link(CID, 0, 1, &root1, &target).unwrap();
    let mut bad_nonce = ct.clone();
    bad_nonce[1] ^= 0x01;
    assert!(open_era_link(CID, 0, 1, &root1, &bad_nonce).is_err());
    let mut bad_suite = ct.clone();
    bad_suite[0] = 0x01;
    assert!(open_era_link(CID, 0, 1, &root1, &bad_suite).is_err());
    assert!(open_era_link(CID, 0, 2, &root1, &ct).is_err());
    let mut bad_tag = ct.clone();
    let last = bad_tag.len() - 1;
    bad_tag[last] ^= 0x80;
    assert!(open_era_link(CID, 0, 1, &root1, &bad_tag).is_err());

    // channelKeyring AAD binds account DID, rkey, epoch, and cas_version.
    let chunk = labyrinth::channel_archive::ChannelKeyringChunk {
        conversation_id: CID.to_owned(),
        generation: 0,
        chunk_index: 0,
        entries: vec![ChannelKeyringEntry::Era {
            generation: 0,
            era_id: 0,
            opening_epoch: 0,
            key_material: EraKeyMaterial::EraRoot { era_root: root0 },
            era_read_secret: derive_era_read_secret(&EraRoot::from_bytes([0x11; 32])),
            opened_at: datetime_from_ms(1_793_462_400_000),
        }],
    };
    let epoch_root = [0x88; 32];
    let sealed_kr = labyrinth::channel_archive::seal_channel_keyring_chunk(
        &epoch_root,
        0,
        ALICE,
        &chunk,
        1,
        datetime_from_ms(1_793_462_400_000),
    )
    .unwrap();
    assert_eq!(
        labyrinth::channel_archive::open_channel_keyring_chunk(&epoch_root, ALICE, &sealed_kr, 1)
            .unwrap(),
        chunk
    );
    // Wrong account DID or wrong CAS version MUST fail AEAD auth!
    assert_eq!(
        labyrinth::channel_archive::open_channel_keyring_chunk(&epoch_root, BOB, &sealed_kr, 1),
        Err(Error::Decrypt)
    );
    assert_eq!(
        labyrinth::channel_archive::open_channel_keyring_chunk(&epoch_root, ALICE, &sealed_kr, 2),
        Err(Error::Decrypt)
    );
}

#[test]
fn test_space_mailbox_store_channel_keyring_roundtrip_and_purge() {
    use labyrinth::store::MailboxStore as _;
    use labyrinth::store::space::SpaceMailboxStore;
    use labyrinth::store::space::host::MemorySpaceHost;

    let host = MemorySpaceHost::new();
    let store = SpaceMailboxStore::for_owner(
        ALICE,
        host.client(ALICE),
        Box::new(MemoryBackend::new().pds_publisher(ALICE)),
    );
    let ts = datetime_from_ms(1_793_462_400_000);
    let root0 = EraRoot::from_bytes([0xab; 32]);
    let chunk = labyrinth::channel_archive::ChannelKeyringChunk {
        conversation_id: CID.to_owned(),
        generation: 0,
        chunk_index: 0,
        entries: vec![ChannelKeyringEntry::Era {
            generation: 0,
            era_id: 0,
            opening_epoch: 0,
            key_material: EraKeyMaterial::EraRoot {
                era_root: root0.clone(),
            },
            era_read_secret: derive_era_read_secret(&root0),
            opened_at: ts.clone(),
        }],
    };
    let epoch_root = [0x44; 32];
    let rkey = chunk.rkey().unwrap();
    let rec1 = labyrinth::channel_archive::seal_channel_keyring_chunk(
        &epoch_root,
        0,
        ALICE,
        &chunk,
        1,
        ts.clone(),
    )
    .unwrap();
    let cid1 = futures::executor::block_on(store.put_channel_keyring(&rkey, &rec1, None)).unwrap();

    // Duplicate create without expected_cid fails with Conflict.
    assert_eq!(
        futures::executor::block_on(store.put_channel_keyring(&rkey, &rec1, None)),
        Err(Error::Conflict)
    );

    let (fetched, fetched_cid, ver) =
        futures::executor::block_on(store.get_channel_keyring_versioned(&rkey))
            .unwrap()
            .unwrap();
    assert_eq!(fetched, rec1);
    assert_eq!(fetched_cid.as_deref(), Some(cid1.as_str()));
    assert_eq!(ver, 1);

    let listed = futures::executor::block_on(store.list_channel_keyrings()).unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].0, rkey);

    // CAS update with expected_cid succeeds and bumps version to 2.
    let rec2 = labyrinth::channel_archive::seal_channel_keyring_chunk(
        &epoch_root,
        0,
        ALICE,
        &chunk,
        2,
        datetime_from_ms(1_793_462_401_000),
    )
    .unwrap();
    let _cid2 =
        futures::executor::block_on(store.put_channel_keyring(&rkey, &rec2, Some(&cid1))).unwrap();
    let (fetched2, _, ver2) =
        futures::executor::block_on(store.get_channel_keyring_versioned(&rkey))
            .unwrap()
            .unwrap();
    assert_eq!(ver2, 2);
    assert_eq!(
        labyrinth::channel_archive::open_channel_keyring_chunk(&epoch_root, ALICE, &fetched2, ver2)
            .unwrap(),
        chunk
    );

    // purge_mailbox deletes channelKeyring records too ([CB-38]).
    futures::executor::block_on(store.purge_mailbox()).unwrap();
    assert!(
        futures::executor::block_on(store.list_channel_keyrings())
            .unwrap()
            .is_empty()
    );
}

/// Deterministic helper (run with `--ignored --nocapture`) that prints the canonical
/// JSON for `vectors/partridge_v2_channel_eras.json`.
#[test]
#[ignore]
fn print_partridge_v2_golden_vectors() {
    print!("{}", partridge_v2_golden_vector_json());
}

#[test]
fn printed_golden_vectors_match_checked_in_file() {
    let expected = include_str!("../vectors/partridge_v2_channel_eras.json");
    let actual = partridge_v2_golden_vector_json();
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&actual).unwrap(),
        serde_json::from_str::<serde_json::Value>(expected).unwrap()
    );
    assert_eq!(actual, expected, "canonical formatting and final newline");
}

fn partridge_v2_golden_vector_json() -> String {
    use std::fmt::Write as _;

    let cid = CID;
    let generation = 3u64;
    let sender_did = ALICE;
    let era0 = EraState {
        era_id: 0,
        opening_epoch: 0,
    };
    let era1 = EraState {
        era_id: 1,
        opening_epoch: 4,
    };
    let era0_root = EraRoot::from_bytes([
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e,
        0x1f, 0x20,
    ]);
    let era1_root = EraRoot::from_bytes([
        0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f,
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3a, 0x3b, 0x3c, 0x3d, 0x3e,
        0x3f, 0x40,
    ]);
    let mode_a_key = EpochArchiveKey::from_bytes([
        0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad, 0xae, 0xaf,
        0xb0, 0xb1, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8, 0xb9, 0xba, 0xbb, 0xbc, 0xbd, 0xbe,
        0xbf, 0xc0,
    ]);

    let cid_bytes16 = parse_conversation_id_bytes16(cid).unwrap();
    let era0_ctx = era_root_exporter_context(cid, generation, era0).unwrap();
    let era1_ctx = era_root_exporter_context(cid, generation, era1).unwrap();
    let era0_rs = derive_era_read_secret(&era0_root);
    let ck0 = derive_era_chain_key_0(&era0_root);
    let ck1 = step_era_chain_key(&ck0);
    let ck2 = step_era_chain_key(&ck1);
    let ck3 = step_era_chain_key(&ck2);

    let mode_b_epoch = 2u64;
    let mode_b_key = derive_mode_b_epoch_archive_key(&ck2);
    let mode_b_batch_key = derive_sender_batch_key(&mode_b_key, sender_did).unwrap();
    let mode_b_mek_id =
        derive_channel_epoch_mek_id(&mode_b_key, cid, generation, mode_b_epoch).unwrap();

    let mode_a_epoch = 2u64;
    let mode_a_ctx = channel_epoch_exporter_context(cid, generation, mode_a_epoch).unwrap();
    let mode_a_batch_key = derive_sender_batch_key(&mode_a_key, sender_did).unwrap();
    let mode_a_mek_id =
        derive_channel_epoch_mek_id(&mode_a_key, cid, generation, mode_a_epoch).unwrap();

    let (cap_sk, cap_pk) =
        derive_channel_era_read_capability(&era0_rs, cid, generation, era0.era_id);
    let space_uri = channel_era_space_uri(sender_did, cid, generation, era0.era_id);

    let link_key = derive_era_link_key(&era1_root);
    let link_aad = era_link_aad(cid, generation, era1.era_id).unwrap();
    let link_target = EraLinkTarget {
        prev_generation: generation,
        prev_era_id: era0.era_id,
        prev_opening_epoch: era0.opening_epoch,
        prev_era_root: era0_root.clone(),
    };
    let link_ct = seal_era_link(cid, generation, era1.era_id, &era1_root, &link_target).unwrap();

    let secrets0 = EraSecrets::from_era_root(era0, era0_root.clone());
    let ff01_shared = secrets0
        .attestation_for_join(ChannelArchiveMode::Shared, mode_b_epoch)
        .unwrap();
    let era0_activity_ms = 1_793_462_400_000;
    let era1_activity_ms = 1_793_462_460_000;
    let ff03 = HistoryKeyringTransfer::from_eras_bounded(
        vec![
            TransferredEraEntry {
                generation,
                era_id: era0.era_id,
                opening_epoch: era0.opening_epoch,
                era_root: era0_root.clone(),
                last_activity_ms: era0_activity_ms,
            },
            TransferredEraEntry {
                generation,
                era_id: era1.era_id,
                opening_epoch: era1.opening_epoch,
                era_root: era1_root.clone(),
                last_activity_ms: era1_activity_ms,
            },
        ],
        generation,
        era1,
    )
    .unwrap();
    let ff03_cbor = ff03.encode_cbor().unwrap();

    let w_seq = 128u64;
    let w_lookback = vec![ALICE, BOB, CAROL, DAVE, BOB, CAROL];
    let w_window = WitnessLookbackWindow {
        preceding_app_senders: &w_lookback,
        observed_from_channel_start: true,
    };
    let WitnessSelection::Selected(w_selected) =
        select_channel_witnesses(cid, w_seq, ALICE, &w_window).unwrap()
    else {
        unreachable!()
    };
    let candidate_scores: Vec<serde_json::Value> = [BOB, CAROL, DAVE]
        .into_iter()
        .map(|did| {
            serde_json::json!({
                "did": did,
                "sha256Hex": hex::encode(witness_score(cid, w_seq, did)),
            })
        })
        .collect();

    let mut doc = serde_json::json!({
        "schemaVersion": 1,
        "description": "Cross-language golden test vectors for Partridge v2 O(1) channel archive eras, one-way era chain, Mode A / Mode B epoch keys, senderBatchKey, mekId, deterministic eraLink, 0xFF01 / 0xFF03 Welcome extensions, per-era shard capability derivation, and deterministic k=2 recent-sender witness sampling (Spec §7.1–§7.3).",
        "referenceChecker": "tests/check_partridge_v2_vectors.py",
        "labels": {
            "eraRootExporter": labyrinth::channel_archive::MLS_EXPORTER_LABEL_ERA_ROOT_V2,
            "channelEpochExporter": labyrinth::channel_archive::MLS_EXPORTER_LABEL_CHANNEL_EPOCH_V2,
            "eraReadSecretInfo": "blue.catbird.partridge.era-read.v2\\0",
            "eraChainInitInfo": "blue.catbird.partridge.era-chain.v2\\0",
            "eraChainStepDomain": "blue.catbird.partridge.era-chain-step.v2\\0",
            "eraMsgKeyInfo": "blue.catbird.partridge.era-msg.v2\\0",
            "senderBatchKeyInfo": "blue.catbird.partridge.sender-batch.v2\\0",
            "epochMekIdInfo": "blue.catbird.partridge.epoch-mek-id.v2\\0",
            "eraLinkKeyInfo": "blue.catbird.partridge.era-link.v2\\0",
            "eraReadCapSalt": "blue.catbird.partridge.era-read-cap.v2"
        },
        "inputs": {
            "conversationId": cid,
            "conversationIdBytes16Hex": hex::encode(cid_bytes16),
            "generation": generation,
            "senderDid": sender_did,
            "era0": {
                "eraId": era0.era_id,
                "openingEpoch": era0.opening_epoch,
                "lastActivityMs": era0_activity_ms
            },
            "era1": {
                "eraId": era1.era_id,
                "openingEpoch": era1.opening_epoch,
                "lastActivityMs": era1_activity_ms
            }
        },
        "era0": {
            "exporterContextCborHex": hex::encode(&era0_ctx),
            "eraRootHex": hex::encode(era0_root.as_bytes()),
            "eraReadSecretHex": hex::encode(era0_rs.as_bytes()),
            "chainKeysHex": [
                hex::encode(ck0.as_bytes()),
                hex::encode(ck1.as_bytes()),
                hex::encode(ck2.as_bytes()),
                hex::encode(ck3.as_bytes())
            ]
        },
        "era1": {
            "exporterContextCborHex": hex::encode(&era1_ctx),
            "eraRootHex": hex::encode(era1_root.as_bytes())
        },
        "modeB": {
            "epoch": mode_b_epoch,
            "chainStep": 2,
            "epochArchiveKeyHex": hex::encode(mode_b_key.as_bytes()),
            "senderBatchKeyHex": hex::encode(mode_b_batch_key.as_bytes()),
            "mekIdHex": hex::encode(mode_b_mek_id)
        },
        "modeA": {
            "epoch": mode_a_epoch,
            "exporterContextCborHex": hex::encode(&mode_a_ctx),
            "epochArchiveKeyHex": hex::encode(mode_a_key.as_bytes()),
            "senderBatchKeyHex": hex::encode(mode_a_batch_key.as_bytes()),
            "mekIdHex": hex::encode(mode_a_mek_id)
        },
        "shardCapability": {
            "spaceUri": space_uri,
            "ed25519SeedHex": hex::encode(cap_sk),
            "ed25519PubkeyHex": hex::encode(cap_pk)
        },
        "eraLink": {
            "generation": generation,
            "eraId": era1.era_id,
            "openingEpoch": era1.opening_epoch,
            "prevGeneration": generation,
            "prevEraId": era0.era_id,
            "prevOpeningEpoch": era0.opening_epoch,
            "eraLinkKeyHex": hex::encode(link_key.as_bytes()),
            "aadCborHex": hex::encode(&link_aad),
            "deterministicNonceHex": hex::encode([0u8; 24]),
            "ciphertextHex": hex::encode(&link_ct)
        },
        "extensions": {
            "ff01SharedJoinEpoch2": serde_json::to_value(&ff01_shared).unwrap(),
            "ff03CborHex": hex::encode(&ff03_cbor)
        },
        "witnessSelection": {
            "seq": w_seq,
            "messageSenderDid": ALICE,
            "lookbackSenders": w_lookback,
            "candidateScores": candidate_scores,
            "selectedWitnesses": w_selected
        }
    });
    doc.sort_all_objects();
    // The checked-in JSON escapes non-ASCII text, including punctuation in
    // the description. JSON Unicode escapes represent UTF-16 code units.
    let mut json = String::new();
    for ch in serde_json::to_string_pretty(&doc).unwrap().chars() {
        if ch.is_ascii() {
            json.push(ch);
        } else {
            for unit in ch.encode_utf16(&mut [0; 2]) {
                write!(json, "\\u{unit:04x}").unwrap();
            }
        }
    }
    json.push('\n');
    json
}

// =========================================================================
// 6. Deterministic k=2 Recent-Sender Witness Sampling
// =========================================================================

#[test]
fn test_deterministic_k2_recent_sender_witness_sampling() {
    // Full 64-entry lookback window with 4 distinct senders (ALICE, BOB, CAROL, DAVE).
    let mut senders: Vec<&str> = Vec::new();
    for i in 0..CHANNEL_WITNESS_LOOKBACK_ENTRIES {
        senders.push(match i % 4 {
            0 => ALICE,
            1 => BOB,
            2 => CAROL,
            _ => DAVE,
        });
    }
    let window = WitnessLookbackWindow {
        preceding_app_senders: &senders,
        observed_from_channel_start: false,
    };

    // Message at seq=100 sent by ALICE -> candidates are {BOB, CAROL, DAVE} (ALICE excluded!).
    let sel = select_channel_witnesses(CID, 100, ALICE, &window).unwrap();
    let WitnessSelection::Selected(picked) = sel else {
        panic!("expected Selected witnesses with full 64-entry window");
    };
    assert_eq!(picked.len(), CHANNEL_WITNESS_COUNT);
    assert!(!picked.contains(&ALICE.to_owned()));

    // Verify exact SHA256(conversationId || seq_be || candidateDid) ranking:
    let mut expected: Vec<([u8; 32], &str)> = [BOB, CAROL, DAVE]
        .into_iter()
        .map(|did| (witness_score(CID, 100, did), did))
        .collect();
    expected.sort();
    assert_eq!(
        picked,
        vec![expected[0].1.to_owned(), expected[1].1.to_owned()]
    );
    assert!(should_device_witness(expected[0].1, CID, 100, ALICE, &window).unwrap());
    assert!(should_device_witness(expected[1].1, CID, 100, ALICE, &window).unwrap());
    assert!(!should_device_witness(expected[2].1, CID, 100, ALICE, &window).unwrap());
    assert!(!should_device_witness(ALICE, CID, 100, ALICE, &window).unwrap());

    // Recent joiner who has only seen 63 preceding entries (and NOT from channel start) MUST abstain!
    let partial_window = WitnessLookbackWindow {
        preceding_app_senders: &senders[1..],
        observed_from_channel_start: false,
    };
    assert_eq!(
        select_channel_witnesses(CID, 100, ALICE, &partial_window).unwrap(),
        WitnessSelection::Abstain
    );
    assert!(!should_device_witness(expected[0].1, CID, 100, ALICE, &partial_window).unwrap());

    // Early channel (<64 total entries since channel start): device that observed from start DOES select!
    let early_senders = [ALICE, BOB];
    let early_window = WitnessLookbackWindow {
        preceding_app_senders: &early_senders,
        observed_from_channel_start: true,
    };
    assert_eq!(
        select_channel_witnesses(CID, 3, ALICE, &early_window).unwrap(),
        WitnessSelection::Selected(vec![BOB.to_owned()])
    );

    // Quiet channel where only ALICE sent in the last 64 entries -> 0 witnesses!
    let solo = vec![ALICE; 64];
    let solo_window = WitnessLookbackWindow {
        preceding_app_senders: &solo,
        observed_from_channel_start: false,
    };
    assert_eq!(
        select_channel_witnesses(CID, 100, ALICE, &solo_window).unwrap(),
        WitnessSelection::Selected(vec![])
    );

    // Entries older than the 64-entry lookback window MUST be ignored!
    let mut extended = vec![DAVE]; // index 0 -> outside trailing 64 window
    extended.extend(std::iter::repeat_n(BOB, 64));
    let extended_window = WitnessLookbackWindow {
        preceding_app_senders: &extended,
        observed_from_channel_start: true,
    };
    assert_eq!(
        select_channel_witnesses(CID, 200, ALICE, &extended_window).unwrap(),
        WitnessSelection::Selected(vec![BOB.to_owned()])
    );
}

// =========================================================================
// 7. Cross-Language Golden Test Vectors (`vectors/partridge_v2_channel_eras.json`)
// =========================================================================

#[test]
fn golden_vectors_match_byte_for_byte() {
    let vector_path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("vectors")
        .join("partridge_v2_channel_eras.json");
    let raw = std::fs::read_to_string(&vector_path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", vector_path.display()));
    let v: serde_json::Value = serde_json::from_str(&raw).expect("valid golden vector JSON");

    let cid = v["inputs"]["conversationId"].as_str().unwrap();
    let generation = v["inputs"]["generation"].as_u64().unwrap();
    let era0 = EraState {
        era_id: v["inputs"]["era0"]["eraId"].as_u64().unwrap(),
        opening_epoch: v["inputs"]["era0"]["openingEpoch"].as_u64().unwrap(),
    };
    let era1 = EraState {
        era_id: v["inputs"]["era1"]["eraId"].as_u64().unwrap(),
        opening_epoch: v["inputs"]["era1"]["openingEpoch"].as_u64().unwrap(),
    };
    let cid_bytes16 = parse_conversation_id_bytes16(cid).unwrap();
    assert_eq!(
        hex::encode(cid_bytes16),
        v["inputs"]["conversationIdBytes16Hex"].as_str().unwrap()
    );

    // Era exporter context & Mode A epoch exporter context
    let era0_ctx = era_root_exporter_context(cid, generation, era0).unwrap();
    assert_eq!(
        hex::encode(&era0_ctx),
        v["era0"]["exporterContextCborHex"].as_str().unwrap()
    );

    let era0_root_bytes: [u8; 32] = hex::decode(v["era0"]["eraRootHex"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let era0_root = EraRoot::from_bytes(era0_root_bytes);
    let era0_read_secret = derive_era_read_secret(&era0_root);
    assert_eq!(
        hex::encode(era0_read_secret.as_bytes()),
        v["era0"]["eraReadSecretHex"].as_str().unwrap()
    );

    // chainKey(0..=3)
    let ck0 = derive_era_chain_key_0(&era0_root);
    let ck1 = step_era_chain_key(&ck0);
    let ck2 = step_era_chain_key(&ck1);
    let ck3 = step_era_chain_key(&ck2);
    let chain_hexes = v["era0"]["chainKeysHex"].as_array().unwrap();
    assert_eq!(chain_hexes.len(), 4);
    assert_eq!(
        hex::encode(ck0.as_bytes()),
        chain_hexes[0].as_str().unwrap()
    );
    assert_eq!(
        hex::encode(ck1.as_bytes()),
        chain_hexes[1].as_str().unwrap()
    );
    assert_eq!(
        hex::encode(ck2.as_bytes()),
        chain_hexes[2].as_str().unwrap()
    );
    assert_eq!(
        hex::encode(ck3.as_bytes()),
        chain_hexes[3].as_str().unwrap()
    );

    // Mode B epochArchiveKey(step=2, epoch=2), senderBatchKey, mekId
    let mode_b_epoch = v["modeB"]["epoch"].as_u64().unwrap();
    let mode_b_key = derive_mode_b_epoch_archive_key(&ck2);
    assert_eq!(
        hex::encode(mode_b_key.as_bytes()),
        v["modeB"]["epochArchiveKeyHex"].as_str().unwrap()
    );
    let sender_did = v["inputs"]["senderDid"].as_str().unwrap();
    let mode_b_batch_key = derive_sender_batch_key(&mode_b_key, sender_did).unwrap();
    assert_eq!(
        hex::encode(mode_b_batch_key.as_bytes()),
        v["modeB"]["senderBatchKeyHex"].as_str().unwrap()
    );
    let mode_b_mek_id =
        derive_channel_epoch_mek_id(&mode_b_key, cid, generation, mode_b_epoch).unwrap();
    assert_eq!(
        hex::encode(mode_b_mek_id),
        v["modeB"]["mekIdHex"].as_str().unwrap()
    );

    // Mode A exporter context, epochArchiveKey, senderBatchKey, mekId
    let mode_a_epoch = v["modeA"]["epoch"].as_u64().unwrap();
    let mode_a_ctx = channel_epoch_exporter_context(cid, generation, mode_a_epoch).unwrap();
    assert_eq!(
        hex::encode(&mode_a_ctx),
        v["modeA"]["exporterContextCborHex"].as_str().unwrap()
    );
    let mode_a_key_bytes: [u8; 32] =
        hex::decode(v["modeA"]["epochArchiveKeyHex"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
    let mode_a_key = EpochArchiveKey::from_bytes(mode_a_key_bytes);
    let mode_a_batch_key = derive_sender_batch_key(&mode_a_key, sender_did).unwrap();
    assert_eq!(
        hex::encode(mode_a_batch_key.as_bytes()),
        v["modeA"]["senderBatchKeyHex"].as_str().unwrap()
    );
    let mode_a_mek_id =
        derive_channel_epoch_mek_id(&mode_a_key, cid, generation, mode_a_epoch).unwrap();
    assert_eq!(
        hex::encode(mode_a_mek_id),
        v["modeA"]["mekIdHex"].as_str().unwrap()
    );

    // Per-era shard capability keypair
    let (cap_sk, cap_pk) =
        derive_channel_era_read_capability(&era0_read_secret, cid, generation, era0.era_id);
    assert_eq!(
        channel_era_space_uri(sender_did, cid, generation, era0.era_id),
        v["shardCapability"]["spaceUri"].as_str().unwrap()
    );
    assert_eq!(
        hex::encode(cap_sk),
        v["shardCapability"]["ed25519SeedHex"].as_str().unwrap()
    );
    assert_eq!(
        hex::encode(cap_pk),
        v["shardCapability"]["ed25519PubkeyHex"].as_str().unwrap()
    );

    // Deterministic eraLink(1) -> era 0
    let era1_root_bytes: [u8; 32] = hex::decode(v["era1"]["eraRootHex"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let era1_root = EraRoot::from_bytes(era1_root_bytes);
    let link_key = derive_era_link_key(&era1_root);
    assert_eq!(
        hex::encode(link_key.as_bytes()),
        v["eraLink"]["eraLinkKeyHex"].as_str().unwrap()
    );
    let link_aad = era_link_aad(cid, generation, era1.era_id).unwrap();
    assert_eq!(
        hex::encode(&link_aad),
        v["eraLink"]["aadCborHex"].as_str().unwrap()
    );
    let prev_target = EraLinkTarget {
        prev_generation: generation,
        prev_era_id: era0.era_id,
        prev_opening_epoch: era0.opening_epoch,
        prev_era_root: era0_root.clone(),
    };
    let link_ct = seal_era_link(cid, generation, era1.era_id, &era1_root, &prev_target).unwrap();
    assert_eq!(
        hex::encode(&link_ct),
        v["eraLink"]["ciphertextHex"].as_str().unwrap()
    );
    assert_eq!(
        open_era_link(cid, generation, era1.era_id, &era1_root, &link_ct).unwrap(),
        prev_target
    );

    // 0xFF01 & 0xFF03 roundtrip vectors
    let att_expected: ChannelEraAttestation =
        serde_json::from_value(v["extensions"]["ff01SharedJoinEpoch2"].clone()).unwrap();
    let secrets0 = EraSecrets::from_era_root(era0, era0_root.clone());
    assert_eq!(
        secrets0
            .attestation_for_join(ChannelArchiveMode::Shared, mode_b_epoch)
            .unwrap(),
        att_expected
    );

    let ff03_cbor = hex::decode(v["extensions"]["ff03CborHex"].as_str().unwrap()).unwrap();
    let ff03_decoded = HistoryKeyringTransfer::decode_cbor(&ff03_cbor).unwrap();
    let ff03_built = HistoryKeyringTransfer::from_eras_bounded(
        vec![
            TransferredEraEntry {
                generation,
                era_id: era0.era_id,
                opening_epoch: era0.opening_epoch,
                era_root: era0_root,
                last_activity_ms: v["inputs"]["era0"]["lastActivityMs"].as_u64().unwrap(),
            },
            TransferredEraEntry {
                generation,
                era_id: era1.era_id,
                opening_epoch: era1.opening_epoch,
                era_root: era1_root,
                last_activity_ms: v["inputs"]["era1"]["lastActivityMs"].as_u64().unwrap(),
            },
        ],
        generation,
        era1,
    )
    .unwrap();
    assert_eq!(ff03_decoded, ff03_built);
    assert_eq!(ff03_built.encode_cbor().unwrap(), ff03_cbor);

    // k=2 witness selection vector
    let w_seq = v["witnessSelection"]["seq"].as_u64().unwrap();
    let w_sender = v["witnessSelection"]["messageSenderDid"].as_str().unwrap();
    let w_candidates: Vec<&str> = v["witnessSelection"]["lookbackSenders"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x.as_str().unwrap())
        .collect();
    let w_window = WitnessLookbackWindow {
        preceding_app_senders: &w_candidates,
        observed_from_channel_start: true,
    };
    let expected_witnesses: Vec<String> = v["witnessSelection"]["selectedWitnesses"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x.as_str().unwrap().to_owned())
        .collect();
    assert_eq!(
        select_channel_witnesses(cid, w_seq, w_sender, &w_window).unwrap(),
        WitnessSelection::Selected(expected_witnesses)
    );
    for row in v["witnessSelection"]["candidateScores"].as_array().unwrap() {
        let did = row["did"].as_str().unwrap();
        let score_hex = row["sha256Hex"].as_str().unwrap();
        assert_eq!(hex::encode(witness_score(cid, w_seq, did)), score_hex);
    }
}
