//! Stateful property-based tests for `labyrinth::client::{CircleOwnerState, ReadState}`
//! and encrypted `OwnerMailbox` seal/unseal persistence via `Labyrinth`.

#[path = "support/net.rs"]
mod net;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use futures::executor::block_on;
use labyrinth::client::{
    Backends, CircleOwnerState, Clock, Labyrinth, ReadState, RosterConfirmation, RosterStanding,
    WrapDecision,
};
use labyrinth::records::{ReadStateRecord, datetime_from_ms};
use labyrinth::sign::Ed25519Transport;
use labyrinth::store::MailboxStore as _;
use labyrinth::store::memory::MemoryBackend;
use proptest::prelude::*;

const OWNER_DID: &str = "did:plc:owner0000000000000000000";
const MEMBER_DIDS: [&str; 4] = [
    "did:plc:alice0000000000000000000",
    "did:plc:bob000000000000000000000",
    "did:plc:carol0000000000000000000",
    "did:plc:dave00000000000000000000",
];
const NUM_REPLICAS: usize = 4;

#[derive(Clone, Default)]
struct PropClock(Arc<AtomicU64>);

impl Clock for PropClock {
    fn now_ms(&self) -> u64 {
        1_792_000_000_000 + self.0.fetch_add(1, Ordering::Relaxed)
    }
}

fn init_test_labyrinth(net: &MemoryBackend, clock: &PropClock, did: &str, seed: u8) -> Labyrinth {
    let signer = Ed25519Transport(ed25519_dalek::SigningKey::from_bytes(&[seed; 32]));
    let pub_key = signer.0.verifying_key().to_bytes();
    net.register_chat_device(did, pub_key);
    let backends = Backends {
        mailbox: Box::new(net.mailbox(did)),
        threads: Box::new(net.threads(did)),
        directory: Box::new(net.directory()),
        publishers: vec![],
        clock: Box::new(clock.clone()),
    };
    block_on(Labyrinth::initialize(did, Box::new(signer), backends)).expect("Labyrinth::initialize")
}

struct MachineEnv {
    net: MemoryBackend,
    labyrinth: Labyrinth,
}

impl MachineEnv {
    fn new() -> Self {
        let net = MemoryBackend::new();
        let clock = PropClock::default();
        let labyrinth = init_test_labyrinth(&net, &clock, OWNER_DID, 7);
        Self { net, labyrinth }
    }
}

fn read_env() -> &'static Mutex<MachineEnv> {
    static ENV: OnceLock<Mutex<MachineEnv>> = OnceLock::new();
    ENV.get_or_init(|| Mutex::new(MachineEnv::new()))
}

fn next_case_id() -> u64 {
    static NEXT_ID: AtomicU64 = AtomicU64::new(1);
    NEXT_ID.fetch_add(1, Ordering::Relaxed)
}

// ---------------------------------------------------------------------------
// Circle roster: random owner decisions from two devices against a plain model
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
enum CircleOp {
    Confirm {
        approved: u8,
        rejected: u8,
        listed: u8,
        see_history: bool,
        claimed_version: u64,
    },
    Approve {
        member: usize,
        missed_posts: bool,
    },
    Remove {
        member: usize,
    },
    Settle {
        member: usize,
    },
    SetHistory(bool),
    RecordVersion,
    RequireVersion,
}

fn circle_op_strategy() -> impl Strategy<Value = CircleOp> {
    let m = 0..MEMBER_DIDS.len();
    prop_oneof![
        1 => (0u8..16, 0u8..16, 0u8..16, any::<bool>(), 0u64..6).prop_map(
            |(approved, rejected, listed, see_history, claimed_version)| CircleOp::Confirm {
                approved,
                rejected: rejected & !approved,
                listed,
                see_history,
                claimed_version,
            }
        ),
        6 => (m.clone(), any::<bool>())
            .prop_map(|(member, missed_posts)| CircleOp::Approve { member, missed_posts }),
        5 => m.clone().prop_map(|member| CircleOp::Remove { member }),
        3 => m.prop_map(|member| CircleOp::Settle { member }),
        2 => any::<bool>().prop_map(CircleOp::SetHistory),
        4 => Just(CircleOp::RecordVersion),
        1 => Just(CircleOp::RequireVersion),
    ]
}

fn pick(mask: u8) -> BTreeSet<String> {
    (0..MEMBER_DIDS.len())
        .filter(|i| mask & (1 << i) != 0)
        .map(|i| MEMBER_DIDS[i].to_owned())
        .collect()
}

/// Who the owner last said is in, and since which version. Kept without any
/// of the machinery under test.
#[derive(Default)]
struct CircleModel {
    approved: BTreeMap<String, u64>,
    ever_decided: BTreeSet<String>,
    version: u64,
    see_history: bool,
}

/// Property: whatever a server lists, only approved accounts are included, and
/// each only from the version its approval starts at.
fn assert_recipients_are_approved(state: &CircleOwnerState, model: &CircleModel) {
    for listed_mask in 0..16u8 {
        let listed = pick(listed_mask);
        for version in 1..=state.next_key_version().unwrap() {
            for did in MEMBER_DIDS {
                let decision = state.wrap_decision(did, version, listed.contains(did));
                match model.approved.get(did) {
                    Some(from) => assert_eq!(
                        decision == WrapDecision::Include,
                        *from <= version
                            && (listed.contains(did)
                                || (!state.roster[did].settled
                                    && version >= state.current_key_version)),
                    ),
                    None if listed.contains(did) => assert_eq!(
                        decision,
                        WrapDecision::Unapproved {
                            previously_removed: model.ever_decided.contains(did),
                        }
                    ),
                    None => assert_eq!(decision, WrapDecision::Absent),
                }
            }
        }
    }
}

fn apply_circle_ops(ops: &[(bool, CircleOp)]) {
    static DEVICES: OnceLock<Mutex<(Labyrinth, Labyrinth)>> = OnceLock::new();
    let mut devices = DEVICES
        .get_or_init(|| {
            let net = MemoryBackend::new();
            let clock = net::TestClock::default();
            let mut phone = net::init(&net, &clock, net::A, 1);
            let tablet = net::sibling(&net, &clock, &mut phone, 2);
            Mutex::new((phone, tablet))
        })
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let (phone, tablet) = &mut *devices;
    let circle = &format!("circle-prop-{}", next_case_id());
    let uri = format!("at:space/{}/blue.catbird.circle.encrypted/{circle}", net::A);

    let first = RosterConfirmation {
        approved: pick(0b0011),
        ..RosterConfirmation::default()
    };
    let mut last = block_on(phone.confirm_circle_roster(circle, &uri, &first)).unwrap();
    let mut model = CircleModel {
        approved: first.approved.iter().map(|d| (d.clone(), 1)).collect(),
        ever_decided: first.approved.clone(),
        ..CircleModel::default()
    };

    for (on_tablet, op) in ops {
        let device = if *on_tablet {
            &mut *tablet
        } else {
            &mut *phone
        };
        let accepted = last.state.clone();
        let accepted = Some(&accepted);
        let before = &last.state;
        last = match op {
            CircleOp::Confirm {
                approved,
                rejected,
                listed,
                see_history,
                claimed_version,
            } => {
                let answer = RosterConfirmation {
                    approved: pick(*approved),
                    rejected: pick(*rejected),
                    listed: pick(*listed),
                    new_members_see_history: *see_history,
                    highest_key_version: *claimed_version,
                };
                let next = block_on(device.confirm_circle_roster(circle, &uri, &answer)).unwrap();
                assert!(next.state.required_key_version > before.required_key_version);
                model.version = model.version.max(*claimed_version);
                model.see_history = *see_history;
                model.ever_decided.extend(answer.approved.iter().cloned());
                model.ever_decided.extend(answer.rejected.iter().cloned());
                model.approved = answer
                    .approved
                    .into_iter()
                    .map(|d| (d, next.state.required_key_version))
                    .collect();
                next
            }
            CircleOp::Approve {
                member,
                missed_posts,
            } => {
                let did = MEMBER_DIDS[*member];
                let (next, plan) =
                    block_on(device.approve_circle_member(circle, accepted, did, *missed_posts))
                        .unwrap();
                if !model.approved.contains_key(did) {
                    let returning = model.ever_decided.contains(did);
                    assert_eq!(plan.previously_removed, returning);
                    if returning && !*missed_posts || !returning && !model.see_history {
                        // Starts at a version that did not exist before.
                        assert!(plan.history_from > before.required_key_version);
                        assert!(plan.history_from > before.current_key_version);
                        assert!(plan.needs_new_version);
                    }
                    model.approved.insert(did.to_owned(), plan.history_from);
                    model.ever_decided.insert(did.to_owned());
                }
                assert_eq!(model.approved[did], plan.history_from);
                next
            }
            CircleOp::Remove { member } => {
                let did = MEMBER_DIDS[*member];
                let next = block_on(device.remove_circle_member(circle, accepted, did)).unwrap();
                if model.approved.remove(did).is_some() {
                    assert!(next.state.required_key_version > before.required_key_version);
                    assert!(next.state.needs_new_version());
                }
                model.ever_decided.insert(did.to_owned());
                next
            }
            CircleOp::Settle { member } => {
                let did = MEMBER_DIDS[*member];
                let seq = before.roster.get(did).map_or(1, |e| e.seq);
                block_on(device.settle_circle_member(circle, accepted, did, seq)).unwrap()
            }
            CircleOp::SetHistory(on) => {
                model.see_history = *on;
                block_on(device.set_circle_history_policy(circle, accepted, *on)).unwrap()
            }
            CircleOp::RecordVersion => {
                model.version = before.next_key_version().unwrap();
                block_on(device.record_circle_key_version(circle, accepted, model.version)).unwrap()
            }
            CircleOp::RequireVersion => {
                block_on(device.require_circle_key_version(circle, accepted, 0)).unwrap()
            }
        };
        assert_eq!(last.state.current_key_version, model.version);
        assert_eq!(last.state.new_members_see_history(), model.see_history);
        assert!(accepted.is_some_and(|a| last.state.covers(a)));
        assert_recipients_are_approved(&last.state, &model);
    }

    // Both devices read back the same, usable list.
    for device in [phone, tablet] {
        let (read, standing) = block_on(device.read_circle_roster(circle, Some(&last.state)))
            .unwrap()
            .unwrap();
        assert_eq!(read, last);
        assert_eq!(standing, RosterStanding::Current);
    }
}

// ---------------------------------------------------------------------------
// ReadState CRDT + Encrypted OwnerMailbox Stateful Property
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
enum ReadOp {
    AdvanceSeq { replica: usize, seq: u64 },
    MergePair { dst: usize, src: usize },
    RoundtripMailbox { replica: usize },
}

fn read_op_strategy() -> impl Strategy<Value = ReadOp> {
    let r = 0..NUM_REPLICAS;
    prop_oneof![
        80 => (r.clone(), 1u64..10_000).prop_map(|(replica, seq)| ReadOp::AdvanceSeq { replica, seq }),
        60 => (r.clone(), r.clone()).prop_map(|(dst, src)| ReadOp::MergePair { dst, src }),
        1 => r.prop_map(|replica| ReadOp::RoundtripMailbox { replica }),
    ]
}

fn apply_read_ops(ops: &[ReadOp], convo_id: &str) {
    let mut ref_seqs = [0u64; NUM_REPLICAS];
    let mut replicas: Vec<ReadState> = (0..NUM_REPLICAS)
        .map(|_| ReadState::new(convo_id, 0, datetime_from_ms(1_792_000_000_000)).unwrap())
        .collect();
    let mut mailbox_max_seq = 0u64;
    let mut did_mailbox_roundtrip = false;

    for (step, op) in ops.iter().enumerate() {
        match *op {
            ReadOp::AdvanceSeq { replica, seq } => {
                let ts = datetime_from_ms(1_792_000_000_001 + step as u64);
                let next_seq = replicas[replica].read_through_seq.max(seq);
                replicas[replica] = ReadState::new(convo_id, next_seq, ts).unwrap();
                ref_seqs[replica] = ref_seqs[replica].max(seq);
                assert_eq!(replicas[replica].read_through_seq, ref_seqs[replica]);
            }
            ReadOp::MergePair { dst, src } => {
                let ab = replicas[dst].merge(&replicas[src]).unwrap();
                let ba = replicas[src].merge(&replicas[dst]).unwrap();
                assert_eq!(ab, ba, "ReadState commutativity");
                assert_eq!(ab.merge(&ab).unwrap(), ab, "ReadState idempotence");
                if replicas.len() >= 3 {
                    let third = (dst + 1) % replicas.len();
                    let lhs = ab.merge(&replicas[third]).unwrap();
                    let rhs = replicas[dst]
                        .merge(&replicas[src].merge(&replicas[third]).unwrap())
                        .unwrap();
                    assert_eq!(lhs, rhs, "ReadState associativity");
                }
                replicas[dst] = ab;
                ref_seqs[dst] = ref_seqs[dst].max(ref_seqs[src]);
                assert_eq!(replicas[dst].read_through_seq, ref_seqs[dst]);
            }
            ReadOp::RoundtripMailbox { replica } => {
                if !did_mailbox_roundtrip {
                    did_mailbox_roundtrip = true;
                    let target = replicas[replica].read_through_seq;
                    let mut env = read_env().lock().unwrap_or_else(|e| e.into_inner());
                    let returned = block_on(env.labyrinth.advance_read_state(convo_id, target))
                        .expect("advance_read_state");
                    mailbox_max_seq = mailbox_max_seq.max(target);
                    assert_eq!(returned.read_through_seq, mailbox_max_seq);

                    let fetched = block_on(env.labyrinth.get_read_state(convo_id))
                        .expect("get_read_state")
                        .expect("read_state exists");
                    assert_eq!(fetched.read_through_seq, mailbox_max_seq);

                    // JSON + DAG-CBOR roundtrip on ReadState + ReadStateRecord.
                    let json = serde_json::to_vec(&fetched).unwrap();
                    assert_eq!(serde_json::from_slice::<ReadState>(&json).unwrap(), fetched);
                    let cbor = serde_ipld_dagcbor::to_vec(&fetched).unwrap();
                    assert_eq!(
                        serde_ipld_dagcbor::from_slice::<ReadState>(&cbor).unwrap(),
                        fetched
                    );

                    let mailbox = env.net.mailbox(OWNER_DID);
                    let (raw_rec, _, _) = block_on(mailbox.get_read_state_versioned(convo_id))
                        .unwrap()
                        .unwrap();
                    let rec_cbor = serde_ipld_dagcbor::to_vec(&raw_rec).unwrap();
                    assert_eq!(
                        serde_ipld_dagcbor::from_slice::<ReadStateRecord>(&rec_cbor).unwrap(),
                        raw_rec
                    );
                }
            }
        }
    }

    // Always verify final ReadState OwnerMailbox seal/unseal roundtrip if not already run in ops.
    if !did_mailbox_roundtrip {
        let target = replicas[0].read_through_seq;
        let mut env = read_env().lock().unwrap_or_else(|e| e.into_inner());
        let returned = block_on(env.labyrinth.advance_read_state(convo_id, target))
            .expect("final advance_read_state");
        mailbox_max_seq = mailbox_max_seq.max(target);
        assert_eq!(returned.read_through_seq, mailbox_max_seq);
        let fetched = block_on(env.labyrinth.get_read_state(convo_id))
            .expect("final get_read_state")
            .expect("final read_state exists");
        assert_eq!(fetched.read_through_seq, mailbox_max_seq);
    }
}

// ---------------------------------------------------------------------------
// Proptest Suites
// ---------------------------------------------------------------------------

fn labyrinth_proptest_config() -> ProptestConfig {
    let cases = std::env::var("PROPTEST_CASES")
        .ok()
        .and_then(|v| v.parse::<u32>().ok())
        .unwrap_or(64);
    ProptestConfig {
        cases,
        failure_persistence: None,
        ..ProptestConfig::default()
    }
}

proptest! {
    #![proptest_config(labyrinth_proptest_config())]
    #[test]
    fn circle_roster_state_machine(
        ops in proptest::collection::vec((any::<bool>(), circle_op_strategy()), 1..=25)
    ) {
        apply_circle_ops(&ops);
    }

    #[test]
    fn read_state_crdt_and_mailbox_state_machine(
        ops in proptest::collection::vec(read_op_strategy(), 50..=200)
    ) {
        let id = next_case_id();
        let convo_id = format!("conv-pt-{id}");
        apply_read_ops(&ops, &convo_id);
    }
}
