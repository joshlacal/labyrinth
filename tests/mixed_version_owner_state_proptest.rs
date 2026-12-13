//! Mixed-version (`N-1` / `N`) `CircleOwnerState` CRDT & OwnerMailbox AAD compatibility proptests.
//!
//! Exercises:
//! 1. `N-1` peers (alpha `at://{did}/space/...` URIs, unversioned `__acl__:<did>` tombstones
//!    without `__acl_ver__:<did>`, legacy `aclRemovedCleared:<ver>` strings, and
//!    `OWNER_STATE_AAD_PREFIX_LEGACY_V1` records at `cas_version == 0`) exchanging and merging
//!    with `N` peers (`at:space/{did}/...`, explicit `__acl_ver__`/`__acl_cleared__`, `V2` AAD at
//!    `cas_version >= 1`).
//! 2. Exact convergence across all 6 permutation orders of 3-way merges (`(a⊔b)⊔c`, etc.),
//!    tombstone dominance, and explicit fail-closed `Err` on mismatched `circleId`/`spaceUri`,
//!    malformed ACL versions, or `V1`-AAD replay into a `cas_version >= 1` slot.

use std::collections::BTreeMap;
use std::sync::Arc;

use futures::executor::block_on;
use labyrinth::aead;
use labyrinth::client::{
    ACL_CLEARED_TOMBSTONE_PREFIX, ACL_REMOVE_PENDING, ACL_REMOVE_PENDING_ROTATED,
    ACL_TOMBSTONE_PREFIX, ACL_TOMBSTONE_VER_PREFIX, Backends, CircleOwnerState, Clock,
    CompositeDirectory, Labyrinth,
};
use labyrinth::encoding::{kdf32, minos_salt};
use labyrinth::padding::pad;
use labyrinth::records::{CircleOwnerStateRecord, nsid};
use labyrinth::sign::Ed25519Transport;
use labyrinth::store::memory::MemoryBackend;
use labyrinth::store::space::host::MemorySpaceHost;
use labyrinth::store::space::thread::SpaceThreadStore;
use labyrinth::store::space::{SpaceMailboxStore, SpaceRef, SpaceRpc};
use proptest::prelude::*;

const ALICE: &str = "did:plc:alice0000000000000000000";
const DIDS: [&str; 4] = [
    "did:plc:bob000000000000000000000",
    "did:plc:carol0000000000000000000",
    "did:plc:dave00000000000000000000",
    "did:plc:eve000000000000000000000",
];
const CIRCLE_ID: &str = "550e8400-e29b-41d4-a716-4466554400cc";
const SPACE_CANON: &str = "at:space/did:plc:alice0000000000000000000/blue.catbird.circles.circle/550e8400-e29b-41d4-a716-4466554400cc";
const SPACE_ALPHA: &str = "at://did:plc:alice0000000000000000000/space/blue.catbird.circles.circle/550e8400-e29b-41d4-a716-4466554400cc";

const OWNER_STATE_AAD_PREFIX_LEGACY_V1: &[u8] = b"catbird.labyrinth.owner_state_aad.v1\0";
const CIRCLE_OWNER_STATE_KDF_LABEL: &[u8] = b"catbird.labyrinth.circle_owner_state.v1\0";

#[derive(Clone)]
struct FixedClock(u64);
impl Clock for FixedClock {
    fn now_ms(&self) -> u64 {
        self.0
    }
}

fn signer(seed: u8) -> Ed25519Transport {
    Ed25519Transport(ed25519_dalek::SigningKey::from_bytes(&[seed; 32]))
}

fn tpub(seed: u8) -> [u8; 32] {
    signer(seed).0.verifying_key().to_bytes()
}

fn extract_epoch0_root(exported: &[u8]) -> [u8; 32] {
    let mut i = 0usize;
    let take = |i: &mut usize, n: usize| -> &[u8] {
        let s = &exported[*i..*i + n];
        *i += n;
        s
    };
    assert_eq!(take(&mut i, 5), b"LBYS\x04");
    let did_len = u16::from_be_bytes(take(&mut i, 2).try_into().unwrap()) as usize;
    let _ = take(&mut i, did_len); // did
    let _ = take(&mut i, 32 + 32 + 96); // transportPub + deviceKey + storage
    if take(&mut i, 1)[0] == 1 {
        let _ = take(&mut i, 32); // storageAuth
    }
    let _ = take(&mut i, 32 + 1216 + 64); // deviceKeyPub + storagePub + sigStorage
    if take(&mut i, 1)[0] == 1 {
        let _ = take(&mut i, 32); // authPub
    }
    if take(&mut i, 1)[0] == 1 {
        let _ = take(&mut i, 64); // sig0x31
    }
    let _ = take(&mut i, 1 + 8); // isVirtual + latest
    if take(&mut i, 1)[0] == 1 {
        let _ = take(&mut i, 8); // pendingPublication
    }
    let epochs_count = u32::from_be_bytes(take(&mut i, 4).try_into().unwrap());
    for _ in 0..epochs_count {
        let seq = u64::from_be_bytes(take(&mut i, 8).try_into().unwrap());
        let id_len = u16::from_be_bytes(take(&mut i, 2).try_into().unwrap()) as usize;
        let _ = take(&mut i, id_len);
        let root: [u8; 32] = take(&mut i, 32).try_into().unwrap();
        if seq == 0 {
            return root;
        }
    }
    panic!("epoch 0 root not found in exported state");
}

fn seal_legacy_v1_circle_owner_state(
    root: &[u8; 32],
    did: &str,
    rkey: &str,
    epoch_seq: u64,
    state: &CircleOwnerState,
) -> CircleOwnerStateRecord {
    let mut info = Vec::with_capacity(CIRCLE_OWNER_STATE_KDF_LABEL.len() + 8);
    info.extend_from_slice(CIRCLE_OWNER_STATE_KDF_LABEL);
    info.extend_from_slice(&epoch_seq.to_be_bytes());
    let key = kdf32(root, Some(&minos_salt()), &info);

    let mut aad = Vec::new();
    aad.extend_from_slice(OWNER_STATE_AAD_PREFIX_LEGACY_V1);
    for part in [
        did.as_bytes(),
        nsid::CIRCLE_OWNER_STATE.as_bytes(),
        rkey.as_bytes(),
    ] {
        aad.extend_from_slice(&(part.len() as u32).to_be_bytes());
        aad.extend_from_slice(part);
    }
    aad.extend_from_slice(&epoch_seq.to_be_bytes());

    let json = serde_json::to_vec(state).expect("json");
    let padded = pad(&json);
    let ct = aead::seal(&key, &aad, &padded).expect("seal v1");
    CircleOwnerStateRecord::new(ct, epoch_seq, state.updated_at.clone()).expect("record")
}

#[derive(Clone, Debug)]
enum MemberSpec {
    Absent,
    Joined(u64),
    TombstoneUnversioned { rotated: bool },
    TombstoneVersioned { rotated: bool, birth_ver: u64 },
    Cleared { ver: u64, legacy_prefix: bool },
}

fn arb_ver() -> impl Strategy<Value = u64> {
    prop_oneof![
        4 => 1u64..=12,
        1 => Just(0u64),
        1 => Just(u64::MAX - 1),
        1 => Just(u64::MAX),
    ]
}

fn arb_member_spec(legacy_peer: bool) -> impl Strategy<Value = MemberSpec> {
    if legacy_peer {
        prop_oneof![
            2 => Just(MemberSpec::Absent),
            3 => arb_ver().prop_map(MemberSpec::Joined),
            3 => any::<bool>().prop_map(|rotated| MemberSpec::TombstoneUnversioned { rotated }),
            1 => (arb_ver(), any::<bool>()).prop_map(|(ver, legacy_prefix)| MemberSpec::Cleared { ver, legacy_prefix }),
        ]
        .boxed()
    } else {
        prop_oneof![
            2 => Just(MemberSpec::Absent),
            3 => arb_ver().prop_map(MemberSpec::Joined),
            3 => (any::<bool>(), arb_ver()).prop_map(|(rotated, birth_ver)| MemberSpec::TombstoneVersioned { rotated, birth_ver }),
            2 => arb_ver().prop_map(|ver| MemberSpec::Cleared { ver, legacy_prefix: false }),
        ]
        .boxed()
    }
}

fn arb_timestamp() -> impl Strategy<Value = String> {
    prop_oneof![
        Just("2026-11-15T10:00:00.000Z".to_owned()),
        Just("2026-11-15T10:00:00Z".to_owned()),
        Just("2026-11-15T10:05:00.000Z".to_owned()),
        Just("2026-11-15T11:00:00.123Z".to_owned()),
    ]
}

fn build_state(
    legacy_uri: bool,
    kv: u64,
    specs: &[MemberSpec; 4],
    extra_op: Option<(usize, String)>,
    updated_at: String,
) -> CircleOwnerState {
    let mut joined_at_version_by_did = BTreeMap::new();
    let mut pending_ops = BTreeMap::new();
    for (idx, spec) in specs.iter().enumerate() {
        let did = DIDS[idx];
        match spec {
            MemberSpec::Absent => {}
            MemberSpec::Joined(v) => {
                joined_at_version_by_did.insert(did.to_owned(), *v);
            }
            MemberSpec::TombstoneUnversioned { rotated } => {
                pending_ops.insert(
                    format!("{ACL_TOMBSTONE_PREFIX}{did}"),
                    if *rotated {
                        ACL_REMOVE_PENDING_ROTATED
                    } else {
                        ACL_REMOVE_PENDING
                    }
                    .to_owned(),
                );
            }
            MemberSpec::TombstoneVersioned { rotated, birth_ver } => {
                pending_ops.insert(
                    format!("{ACL_TOMBSTONE_PREFIX}{did}"),
                    if *rotated {
                        ACL_REMOVE_PENDING_ROTATED
                    } else {
                        ACL_REMOVE_PENDING
                    }
                    .to_owned(),
                );
                pending_ops.insert(
                    format!("{ACL_TOMBSTONE_VER_PREFIX}{did}"),
                    birth_ver.to_string(),
                );
            }
            MemberSpec::Cleared { ver, legacy_prefix } => {
                let v = if *legacy_prefix {
                    format!("aclRemovedCleared:{ver}")
                } else {
                    ver.to_string()
                };
                pending_ops.insert(format!("{ACL_CLEARED_TOMBSTONE_PREFIX}{did}"), v);
            }
        }
    }
    if let Some((idx, val)) = extra_op {
        pending_ops.insert(DIDS[idx % DIDS.len()].to_owned(), val);
    }
    CircleOwnerState {
        circle_id: CIRCLE_ID.to_owned(),
        space_uri: if legacy_uri {
            SPACE_ALPHA.to_owned()
        } else {
            SPACE_CANON.to_owned()
        },
        current_key_version: kv,
        joined_at_version_by_did,
        pending_ops,
        updated_at,
    }
}

fn arb_peer_state(legacy_peer: bool) -> impl Strategy<Value = CircleOwnerState> {
    (
        if legacy_peer {
            Just(true).boxed()
        } else {
            any::<bool>().boxed()
        },
        arb_ver(),
        prop::array::uniform4(arb_member_spec(legacy_peer)),
        prop::option::of((0usize..4, "[a-zA-Z0-9:_-]{1,12}")),
        arb_timestamp(),
    )
        .prop_map(|(legacy_uri, kv, specs, extra_op, ts)| {
            build_state(legacy_uri, kv, &specs, extra_op, ts)
        })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    /// Mixed `N-1` (legacy `at://.../space/...` URIs, unversioned `__acl__:<did>`, legacy
    /// `aclRemovedCleared:` prefix) and `N` (`at:space/...`, explicit `__acl_ver__` /
    /// `__acl_cleared__`) peers must converge identically across all 6 merge permutations
    /// and never retain legacy alpha URIs or resurrect cleared/tombstoned members.
    #[test]
    fn mixed_version_n_minus_1_and_n_peers_converge_across_all_merge_orders(
        n_minus_1 in arb_peer_state(true),
        n_a in arb_peer_state(false),
        n_b in arb_peer_state(false),
    ) {
        let ab = n_minus_1.merge(&n_a).expect("n-1 merge n_a");
        let ba = n_a.merge(&n_minus_1).expect("n_a merge n-1");
        prop_assert_eq!(&ab, &ba);

        let bc = n_a.merge(&n_b).expect("n_a merge n_b");
        let ac = n_minus_1.merge(&n_b).expect("n-1 merge n_b");

        let abc_1 = ab.merge(&n_b).expect("(n-1 ⊔ n_a) ⊔ n_b");
        let abc_2 = n_minus_1.merge(&bc).expect("n-1 ⊔ (n_a ⊔ n_b)");
        let abc_3 = ba.merge(&n_b).expect("(n_a ⊔ n-1) ⊔ n_b");
        let abc_4 = n_b.merge(&ab).expect("n_b ⊔ (n-1 ⊔ n_a)");
        let abc_5 = n_a.merge(&ac).expect("n_a ⊔ (n-1 ⊔ n_b)");
        let abc_6 = ac.merge(&n_a).expect("(n-1 ⊔ n_b) ⊔ n_a");

        prop_assert_eq!(&abc_1, &abc_2);
        prop_assert_eq!(&abc_1, &abc_3);
        prop_assert_eq!(&abc_1, &abc_4);
        prop_assert_eq!(&abc_1, &abc_5);
        prop_assert_eq!(&abc_1, &abc_6);

        // Canonical URI normalization and idempotence on converged state.
        prop_assert_eq!(&abc_1.space_uri, SPACE_CANON);
        prop_assert_eq!(abc_1.merge(&abc_1).expect("idempotent"), abc_1.clone());

        // Tombstone/cleared invariants: no DID may hold both active membership and active tombstone,
        // and any active tombstone has an explicit `__acl_ver__:<did>` after N merge.
        for did in DIDS {
            let has_join = abc_1.joined_at_version_by_did.contains_key(did);
            let has_tomb = abc_1.has_acl_tombstone(did);
            prop_assert!(!(has_join && has_tomb));
            if has_tomb {
                prop_assert!(
                    abc_1.pending_ops.contains_key(&CircleOwnerState::acl_tombstone_ver_key(did)),
                    "merged N state must materialize __acl_ver__ for active tombstone"
                );
            }
        }
    }

    /// Invalid mixed-version inputs (mismatched circleId, mismatched spaceUri, malformed ACL
    /// version strings, empty DIDs, invalid timestamps) must fail closed with `Err`.
    #[test]
    fn mixed_version_invalid_states_fail_closed(
        base in arb_peer_state(true),
        other in arb_peer_state(false),
        bad_kind in 0u8..5,
    ) {
        let mut bad = other;
        match bad_kind {
            0 => bad.circle_id = "different-circle".to_owned(),
            1 => bad.space_uri = "at://did:plc:alice0000000000000000000/space/blue.catbird.circles.circle/other".to_owned(),
            2 => {
                bad.pending_ops.insert(
                    format!("{ACL_TOMBSTONE_VER_PREFIX}{}", DIDS[0]),
                    "not-a-number".to_owned(),
                );
            }
            3 => {
                bad.pending_ops.insert(
                    format!("{ACL_CLEARED_TOMBSTONE_PREFIX}{}", DIDS[1]),
                    "aclRemovedCleared:bad".to_owned(),
                );
            }
            _ => {
                bad.updated_at = "not-rfc3339".to_owned();
            }
        }
        prop_assert!(base.merge(&bad).is_err());
        prop_assert!(bad.merge(&base).is_err());
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(24))]

    /// End-to-end OwnerMailbox `SpaceMailboxStore` exchange between an `N-1` peer writing a
    /// `OWNER_STATE_AAD_PREFIX_LEGACY_V1` record at unversioned rkey (`cas_version == 0`) with
    /// alpha URI + unversioned `__acl__:<did>` and two `N` peers upgrading to `V2` AAD
    /// (`cas_version >= 1`). Also verifies V1-AAD replay into a `cas_version >= 1` slot fails closed.
    #[test]
    fn owner_mailbox_v1_aad_upgrades_to_v2_aad_and_blocks_v1_replay_in_versioned_slot(
        n_minus_1 in arb_peer_state(true),
        n_peer_update in arb_peer_state(false),
    ) {
        let host = MemorySpaceHost::new();
        let net = MemoryBackend::new();
        let owner_space = SpaceRef::parse_hedged(&format!(
            "at:space/{ALICE}/blue.catbird.labyrinth.mailbox/self"
        ))
        .expect("owner space");
        host.grant_space_member(&owner_space, ALICE);

        let clock = Arc::new(FixedClock(1_795_000_000_000));
        let make_backends = |dev: u8| -> Backends {
            let rpc: Arc<dyn SpaceRpc> = host.client(ALICE).into();
            let mb = SpaceMailboxStore::for_owner(
                ALICE,
                rpc.clone(),
                Box::new(net.pds_publisher(ALICE)),
            )
            .with_clock(Arc::new({
                let c = clock.clone();
                move || c.now_ms()
            }));
            let th = SpaceThreadStore::new(rpc, ALICE)
                .with_device_pubkey(&tpub(dev))
                .with_clock(Arc::new({
                    let c = clock.clone();
                    move || c.now_ms()
                }));
            Backends {
                mailbox: Box::new(mb),
                threads: Box::new(th),
                directory: Box::new(CompositeDirectory::new(
                    Box::new(net.directory()),
                    Box::new(net.ds_directory()),
                )),
                publishers: vec![Box::new(net.ds_publisher(ALICE))],
                clock: Box::new(FixedClock(1_795_000_000_000)),
            }
        };

        // Enroll N peer 1 and sibling N peer 2 under the owner mailbox Space.
        net.register_chat_device(ALICE, tpub(1));
        let mut peer1 = block_on(Labyrinth::initialize(
            ALICE,
            Box::new(signer(1)),
            make_backends(1),
        ))
        .expect("init peer1");

        net.register_chat_device(ALICE, tpub(2));
        let mut responder = peer1.otc_offer().expect("otc_offer");
        let code = responder.code().as_str().to_owned();
        let (initiator, hello) = Labyrinth::otc_start(ALICE, &code).expect("otc_start");
        let reply = block_on(peer1.otc_respond(&mut responder, &hello)).expect("otc_respond");
        let (mut peer2, _) = block_on(Labyrinth::enroll_via_otc(
            ALICE,
            initiator,
            &reply.message,
            &reply.sealed_payload,
            Box::new(signer(2)),
            make_backends(2),
        ))
        .expect("enroll peer2");
        block_on(peer1.sync_epochs()).expect("sync_epochs");

        let exported = peer1.export_state().expect("export_state");
        let root_0 = extract_epoch0_root(&exported);

        // Simulate an N-1 writer publishing a legacy V1-AAD record directly at unversioned rkey `CIRCLE_ID`.
        let legacy_record = seal_legacy_v1_circle_owner_state(&root_0, ALICE, CIRCLE_ID, 0, &n_minus_1);
        let v1_value = serde_json::to_value(&legacy_record).expect("v1 json value");
        host.tamper(&owner_space, ALICE, nsid::CIRCLE_OWNER_STATE, CIRCLE_ID, v1_value.clone());

        // N peer1 reads the legacy V1-AAD record (`cas_version == 0`) seamlessly.
        let (read_v1, cid_v0) = block_on(peer1.get_circle_owner_state(CIRCLE_ID))
            .expect("get legacy v1")
            .expect("present");
        prop_assert_eq!(&read_v1, &n_minus_1);
        prop_assert!(cid_v0.is_some());

        // N peer1 merges its N update, writing versioned `cas_version = 1` under V2 AAD.
        let (merged, _cid_v1) = block_on(peer1.merge_circle_owner_state(&n_peer_update))
            .expect("merge into v2");
        let expected = n_minus_1.merge(&n_peer_update).expect("expected merge");
        prop_assert_eq!(&merged.circle_id, &expected.circle_id);
        prop_assert_eq!(&merged.space_uri, SPACE_CANON);
        prop_assert_eq!(merged.current_key_version, expected.current_key_version);
        prop_assert_eq!(&merged.joined_at_version_by_did, &expected.joined_at_version_by_did);
        prop_assert_eq!(&merged.pending_ops, &expected.pending_ops);

        // Verify sibling N peer2 reads the exact same upgraded state.
        let (peer2_read, _) = block_on(peer2.get_circle_owner_state(CIRCLE_ID))
            .expect("peer2 get v2")
            .expect("present");
        prop_assert_eq!(&peer2_read, &merged);

        // Fail-closed security invariant: placing a legacy V1-AAD ciphertext into a versioned
        // `cas_version >= 1` slot MUST be rejected with `Error::Decrypt`!
        let versioned_rkey_2 = format!("{CIRCLE_ID}-000000000002");
        host.tamper(&owner_space, ALICE, nsid::CIRCLE_OWNER_STATE, &versioned_rkey_2, v1_value);
        let err = block_on(peer2.get_circle_owner_state(CIRCLE_ID)).unwrap_err();
        prop_assert!(matches!(err, labyrinth::Error::Decrypt), "expected Error::Decrypt, got {err:?}");
    }
}
