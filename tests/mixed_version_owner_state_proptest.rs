//! Convergence of `CircleOwnerState` copies and compatibility of stored records.
//!
//! 1. Any three valid copies of one Circle's state merge to the same result in
//!    every order, and no merge approves an account that the newest decision
//!    about it removed.
//! 2. A record from before the roster existed reads as "no roster": it stays
//!    listable, authorizes nobody, and is replaced by the owner's confirmation.
//! 3. A record sealed with the unversioned AAD never opens in a versioned slot.

use std::collections::BTreeMap;
use std::sync::Arc;

use futures::executor::block_on;
use labyrinth::aead;
use labyrinth::client::{
    Backends, CircleOwnerState, Clock, CompositeDirectory, HistoryPolicy, Labyrinth,
    RosterConfirmation, RosterConfirmed, RosterEntry, RosterStanding, RosterState, WrapDecision,
};
use labyrinth::encoding::{kdf32, minos_salt};
use labyrinth::padding::pad;
use labyrinth::records::{CircleOwnerStateRecord, datetime_from_ms, nsid};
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
    assert_eq!(take(&mut i, 5), b"LBYS\x05");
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
    payload: &serde_json::Value,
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

    let json = serde_json::to_vec(payload).expect("json");
    let padded = pad(&json);
    let ct = aead::seal(&key, &aad, &padded).expect("seal v1");
    CircleOwnerStateRecord::new(ct, epoch_seq, datetime_from_ms(1_795_000_000_000)).expect("record")
}

fn arb_entry() -> impl Strategy<Value = RosterEntry> {
    (1u64..4, any::<bool>(), 1u64..5, any::<bool>(), 0u64..3).prop_map(
        |(seq, removed, history_from, settled, at)| RosterEntry {
            state: if removed {
                RosterState::Removed
            } else {
                RosterState::Approved
            },
            seq,
            history_from,
            settled,
            decided_at: datetime_from_ms(1_795_000_000_000 + at),
        },
    )
}

fn arb_state() -> impl Strategy<Value = CircleOwnerState> {
    (
        prop::array::uniform4(prop::option::of(arb_entry())),
        prop::option::of((any::<bool>(), 1u64..4)),
        (1u64..4, 0u64..3),
        (0u64..5, 0u64..6, 3u64..5, 0u64..3),
    )
        .prop_map(
            |(entries, policy, confirmed, (current, required, seq, at))| CircleOwnerState {
                current_key_version: current,
                required_key_version: required,
                roster_seq: seq,
                roster: DIDS
                    .iter()
                    .zip(entries)
                    .filter_map(|(did, e)| Some(((*did).to_owned(), e?)))
                    .collect::<BTreeMap<_, _>>(),
                history_policy: policy.map(|(on, seq)| HistoryPolicy {
                    new_members_see_history: on,
                    seq,
                }),
                roster_confirmed: Some(RosterConfirmed {
                    seq: confirmed.0,
                    at: datetime_from_ms(1_795_000_000_000 + confirmed.1),
                }),
                ..CircleOwnerState::without_roster(
                    CIRCLE_ID,
                    SPACE_CANON,
                    &datetime_from_ms(1_795_000_000_000 + at),
                )
            },
        )
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn copies_converge_across_all_merge_orders(
        a in arb_state(),
        b in arb_state(),
        c in arb_state(),
    ) {
        let m = |x: &CircleOwnerState, y: &CircleOwnerState| x.merge(y).unwrap();
        let all = m(&m(&a, &b), &c);
        prop_assert!(all.validate().is_ok());
        prop_assert_eq!(&all, &m(&a, &m(&b, &c)));
        prop_assert_eq!(&all, &m(&m(&b, &a), &c));
        prop_assert_eq!(&all, &m(&c, &m(&a, &b)));
        prop_assert_eq!(&all, &m(&b, &m(&a, &c)));
        prop_assert_eq!(&all, &m(&m(&a, &c), &b));
        prop_assert_eq!(&m(&all, &all), &all);
        for copy in [&a, &b, &c] {
            prop_assert!(all.covers(copy));
        }
        for did in DIDS {
            let decisions: Vec<&RosterEntry> =
                [&a, &b, &c].into_iter().filter_map(|s| s.roster.get(did)).collect();
            let newest = decisions.iter().map(|e| e.seq).max();
            let removed_last = decisions
                .iter()
                .any(|e| Some(e.seq) == newest && e.state == RosterState::Removed);
            prop_assert_eq!(all.is_approved(did), newest.is_some() && !removed_last);
        }
    }

    #[test]
    fn copies_of_different_circles_never_merge(a in arb_state(), b in arb_state(), kind in 0u8..3) {
        let mut bad = b;
        match kind {
            0 => bad.circle_id = "different-circle".to_owned(),
            1 => bad.space_uri.push('x'),
            _ => bad.updated_at = "not-rfc3339".to_owned(),
        }
        prop_assert!(a.merge(&bad).is_err());
        prop_assert!(bad.merge(&a).is_err());
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(24))]

    /// End to end through the owner mailbox Space, with two enrolled devices.
    #[test]
    fn a_record_without_a_roster_authorizes_nobody_until_the_owner_confirms(
        old_version in 1u64..50,
        listed in prop::sample::subsequence(DIDS.to_vec(), 0..=4),
    ) {
        let host = MemorySpaceHost::new();
        let net = MemoryBackend::new();
        let owner_space = SpaceRef::parse_hedged(&format!(
            "at:space/{ALICE}/blue.catbird.partridge.mailbox/self"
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

        // The payload written before there was a roster, under the unversioned AAD.
        let joined: BTreeMap<&str, u64> = listed.iter().map(|d| (*d, 1)).collect();
        let old = serde_json::json!({
            "circleId": CIRCLE_ID,
            "spaceUri": SPACE_ALPHA,
            "currentKeyVersion": old_version,
            "joinedAtVersionByDid": joined,
            "pendingOps": {},
            "updatedAt": "2026-11-15T10:00:00.000Z",
        });
        let record = seal_legacy_v1_circle_owner_state(&root_0, ALICE, CIRCLE_ID, 0, &old);
        let v1_value = serde_json::to_value(&record).expect("v1 json value");
        host.tamper(&owner_space, ALICE, nsid::CIRCLE_OWNER_STATE, CIRCLE_ID, v1_value);

        let (read, standing) = block_on(peer1.read_circle_roster(CIRCLE_ID, None))
            .expect("read old record")
            .expect("present");
        prop_assert_eq!(standing, RosterStanding::NoRoster);
        prop_assert_eq!(&read.state.space_uri, SPACE_CANON);
        prop_assert_eq!(read.state.current_key_version, old_version);
        for did in &listed {
            prop_assert_eq!(
                read.state.wrap_decision(did, old_version, true),
                WrapDecision::Unapproved { previously_removed: false }
            );
        }
        prop_assert_eq!(
            block_on(peer1.approve_circle_member(CIRCLE_ID, None, DIDS[0], false)).unwrap_err(),
            labyrinth::Error::RosterUnconfirmed
        );

        let answer = RosterConfirmation {
            approved: listed.iter().map(|d| (*d).to_owned()).collect(),
            listed: listed.iter().map(|d| (*d).to_owned()).collect(),
            ..RosterConfirmation::default()
        };
        let confirmed = block_on(peer1.confirm_circle_roster(CIRCLE_ID, SPACE_CANON, &answer))
            .expect("confirm");
        prop_assert_eq!(confirmed.cas_version, 1);
        prop_assert_eq!(confirmed.state.required_key_version, old_version + 1);
        let (seen, standing) = block_on(peer2.read_circle_roster(CIRCLE_ID, None))
            .expect("peer2 read")
            .expect("present");
        prop_assert_eq!(standing, RosterStanding::Current);
        prop_assert_eq!(&seen, &confirmed);

        // The same kind of ciphertext must not open in a versioned slot.
        let other = "circle-versioned-slot";
        let mut payload = old;
        payload["circleId"] = other.into();
        let record = seal_legacy_v1_circle_owner_state(&root_0, ALICE, other, 0, &payload);
        let slot = format!("{other}-000000000001");
        let value = serde_json::to_value(&record).expect("json value");
        host.tamper(&owner_space, ALICE, nsid::CIRCLE_OWNER_STATE, &slot, value);
        let err = block_on(peer2.read_circle_owner_state(other)).unwrap_err();
        prop_assert!(matches!(err, labyrinth::Error::Decrypt), "expected Error::Decrypt, got {err:?}");
    }
}
