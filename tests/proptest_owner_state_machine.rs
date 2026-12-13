//! Stateful property-based tests for `labyrinth::client::{CircleOwnerState, ReadState}`
//! and encrypted `OwnerMailbox` seal/unseal persistence via `Labyrinth`.

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use futures::executor::block_on;
use labyrinth::client::owner_state::from_legacy_space_uri;
use labyrinth::client::{
    ACL_CLEARED_TOMBSTONE_PREFIX, ACL_REMOVE_PENDING, ACL_REMOVE_PENDING_ROTATED,
    ACL_TOMBSTONE_PREFIX, ACL_TOMBSTONE_VER_PREFIX, Backends, CircleOwnerState, Clock, Labyrinth,
    ReadState,
};
use labyrinth::records::{CircleOwnerStateRecord, ReadStateRecord, datetime_from_ms};
use labyrinth::sign::Ed25519Transport;
use labyrinth::store::MailboxStore as _;
use labyrinth::store::memory::MemoryBackend;
use proptest::prelude::*;
use proptest::strategy::{NewTree, Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestError, TestRng, TestRunner};

const OWNER_DID: &str = "did:plc:owner0000000000000000000";
const MEMBER_DIDS: [&str; 4] = [
    "did:plc:alice0000000000000000000",
    "did:plc:bob000000000000000000000",
    "did:plc:carol0000000000000000000",
    "did:plc:dave00000000000000000000",
];
const NON_ACL_KEYS: [&str; 3] = ["k1", "k2", "rewrap-meta"];
const NON_ACL_VALS: [&str; 4] = ["a", "b", "x", "y"];
const DEFAULT_CIRCLE_ID: &str = "circle-proptest-main";
const NUM_REPLICAS: usize = 4;

fn canonical_space_uri(circle_id: &str) -> String {
    format!("at:space/{OWNER_DID}/blue.catbird.circle.encrypted/{circle_id}")
}

fn legacy_space_uri(circle_id: &str) -> String {
    format!("at://{OWNER_DID}/space/blue.catbird.circle.encrypted/{circle_id}")
}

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

// ---------------------------------------------------------------------------
// Minimal Pure In-Memory Reference Oracle (`RefCircleLattice`)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum TombstoneRank {
    Unrotated = 1,
    Rotated = 2,
}

impl TombstoneRank {
    fn as_str(self) -> &'static str {
        match self {
            Self::Unrotated => ACL_REMOVE_PENDING,
            Self::Rotated => ACL_REMOVE_PENDING_ROTATED,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct RefMemberAcl {
    cleared_ver: Option<u64>,
    active_tombstone: Option<(TombstoneRank, u64)>,
    joined_at_ver: Option<u64>,
}

impl RefMemberAcl {
    fn join(self, other: Self) -> Self {
        let cleared_ver = match (self.cleared_ver, other.cleared_ver) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (Some(a), None) | (None, Some(a)) => Some(a),
            (None, None) => None,
        };

        let mut active_tombstone: Option<(TombstoneRank, u64)> = None;
        for (rank, birth) in [self.active_tombstone, other.active_tombstone]
            .into_iter()
            .flatten()
        {
            if cleared_ver.is_some_and(|c| birth <= c) {
                continue;
            }
            match active_tombstone {
                Some((cur_rank, cur_birth)) => {
                    if (birth, rank) > (cur_birth, cur_rank) {
                        active_tombstone = Some((rank, birth));
                    }
                }
                None => active_tombstone = Some((rank, birth)),
            }
        }

        let mut joined_at_ver: Option<u64> = None;
        for ver in [self.joined_at_ver, other.joined_at_ver]
            .into_iter()
            .flatten()
        {
            if cleared_ver.is_some_and(|c| ver <= c) {
                continue;
            }
            if active_tombstone.is_some_and(|(_, birth)| birth >= ver) {
                continue;
            }
            joined_at_ver = Some(joined_at_ver.map_or(ver, |cur| cur.max(ver)));
        }

        if let (Some(jv), Some((_, bv))) = (joined_at_ver, active_tombstone)
            && jv > bv
        {
            active_tombstone = None;
        }

        Self {
            cleared_ver,
            active_tombstone,
            joined_at_ver,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct RefCircleReplica {
    current_key_version: u64,
    members: BTreeMap<String, RefMemberAcl>,
    non_acl_ops: BTreeMap<String, String>,
    updated_at_ms: u64,
    has_legacy_uri: bool,
}

impl RefCircleReplica {
    fn new(updated_at_ms: u64) -> Self {
        Self {
            current_key_version: 1,
            members: BTreeMap::new(),
            non_acl_ops: BTreeMap::new(),
            updated_at_ms,
            has_legacy_uri: false,
        }
    }

    fn join(&self, other: &Self) -> Self {
        let mut all_dids: BTreeSet<&str> = BTreeSet::new();
        for d in self.members.keys().chain(other.members.keys()) {
            all_dids.insert(d.as_str());
        }

        let mut members = BTreeMap::new();
        for did in all_dids {
            let a = self.members.get(did).copied().unwrap_or_default();
            let b = other.members.get(did).copied().unwrap_or_default();
            let merged = a.join(b);
            if merged != RefMemberAcl::default() {
                members.insert(did.to_owned(), merged);
            }
        }

        let mut non_acl_ops: BTreeMap<String, String> = BTreeMap::new();
        for src in [self, other] {
            for (k, v) in &src.non_acl_ops {
                let acl = members.get(k).copied().unwrap_or_default();
                if acl.active_tombstone.is_some() {
                    continue;
                }
                if let Some(win_ver) = acl.joined_at_ver {
                    let src_ver = src.members.get(k).and_then(|m| m.joined_at_ver);
                    if src_ver != Some(win_ver) {
                        continue;
                    }
                } else if acl.cleared_ver.is_some() {
                    continue;
                }
                non_acl_ops
                    .entry(k.clone())
                    .and_modify(|cur| {
                        if v.as_str() > cur.as_str() {
                            *cur = v.clone();
                        }
                    })
                    .or_insert_with(|| v.clone());
            }
        }

        Self {
            current_key_version: self.current_key_version.max(other.current_key_version),
            members,
            non_acl_ops,
            updated_at_ms: self.updated_at_ms.max(other.updated_at_ms),
            has_legacy_uri: false,
        }
    }
}

#[derive(Clone, Debug)]
struct RefCircleLattice {
    replicas: Vec<RefCircleReplica>,
    next_ts_ms: u64,
}

impl RefCircleLattice {
    fn new(n: usize) -> Self {
        let base_ts = 1_792_000_000_000;
        Self {
            replicas: vec![RefCircleReplica::new(base_ts); n],
            next_ts_ms: base_ts + 1,
        }
    }

    fn tick_ms(&mut self) -> u64 {
        let ts = self.next_ts_ms;
        self.next_ts_ms += 1;
        ts
    }
}

// ---------------------------------------------------------------------------
// State Machine Operations
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
enum CircleOp {
    AddOrRejoinMember {
        replica: usize,
        member_idx: usize,
        force_kv_bump: bool,
    },
    MarkAclRemovePending {
        replica: usize,
        member_idx: usize,
        rotated: bool,
    },
    AdvanceKeyVersion {
        replica: usize,
    },
    RecordAclTombstoneCleared {
        replica: usize,
        member_idx: usize,
    },
    SetNonAclPendingOp {
        replica: usize,
        key_idx: usize,
        val_idx: usize,
        target_member: Option<usize>,
    },
    ClearNonAclPendingOp {
        replica: usize,
        key_idx: usize,
        target_member: Option<usize>,
    },
    SetLegacySpaceUri {
        replica: usize,
    },
    MergePair {
        dst: usize,
        src: usize,
    },
    CheckThreeWayMergeAssociativity {
        i: usize,
        j: usize,
        k: usize,
    },
    SerializationAndMailboxSealRoundtrip {
        replica: usize,
    },
}

fn op_strategy() -> impl Strategy<Value = CircleOp> {
    let r = 0..NUM_REPLICAS;
    let m = 0..MEMBER_DIDS.len();
    prop_oneof![
        3 => (r.clone(), m.clone(), any::<bool>()).prop_map(|(replica, member_idx, force_kv_bump)| {
            CircleOp::AddOrRejoinMember {
                replica,
                member_idx,
                force_kv_bump,
            }
        }),
        4 => (r.clone(), m.clone(), any::<bool>()).prop_map(|(replica, member_idx, rotated)| {
            CircleOp::MarkAclRemovePending {
                replica,
                member_idx,
                rotated,
            }
        }),
        2 => r.clone().prop_map(|replica| CircleOp::AdvanceKeyVersion { replica }),
        3 => (r.clone(), m.clone()).prop_map(|(replica, member_idx)| {
            CircleOp::RecordAclTombstoneCleared {
                replica,
                member_idx,
            }
        }),
        2 => (
            r.clone(),
            0..NON_ACL_KEYS.len(),
            0..NON_ACL_VALS.len(),
            prop::option::of(m.clone()),
        )
            .prop_map(|(replica, key_idx, val_idx, target_member)| {
                CircleOp::SetNonAclPendingOp {
                    replica,
                    key_idx,
                    val_idx,
                    target_member,
                }
            }),
        1 => (r.clone(), 0..NON_ACL_KEYS.len(), prop::option::of(m))
            .prop_map(|(replica, key_idx, target_member)| CircleOp::ClearNonAclPendingOp {
                replica,
                key_idx,
                target_member,
            }),
        1 => r.clone().prop_map(|replica| CircleOp::SetLegacySpaceUri { replica }),
        4 => (r.clone(), r.clone()).prop_map(|(dst, src)| CircleOp::MergePair { dst, src }),
        2 => (r.clone(), r.clone(), r.clone())
            .prop_map(|(i, j, k)| CircleOp::CheckThreeWayMergeAssociativity { i, j, k }),
        1 => r.prop_map(|replica| CircleOp::SerializationAndMailboxSealRoundtrip { replica }),
    ]
}

fn assert_replica_matches_oracle(
    step: usize,
    op_name: &str,
    circle_id: &str,
    actual: &CircleOwnerState,
    expected: &RefCircleReplica,
) {
    assert_eq!(
        actual.circle_id, circle_id,
        "step {step} {op_name}: circle_id"
    );
    let expected_uri = if expected.has_legacy_uri {
        legacy_space_uri(circle_id)
    } else {
        canonical_space_uri(circle_id)
    };
    assert_eq!(
        actual.space_uri, expected_uri,
        "step {step} {op_name}: space_uri"
    );
    assert_eq!(
        actual.current_key_version, expected.current_key_version,
        "step {step} {op_name}: current_key_version"
    );
    assert_eq!(
        actual.updated_at,
        datetime_from_ms(expected.updated_at_ms),
        "step {step} {op_name}: updated_at"
    );

    let mut expected_joined = BTreeMap::new();
    let mut expected_pending = expected.non_acl_ops.clone();
    for (did, acl) in &expected.members {
        if let Some(jv) = acl.joined_at_ver {
            expected_joined.insert(did.clone(), jv);
        }
        if let Some(cv) = acl.cleared_ver {
            expected_pending.insert(
                CircleOwnerState::acl_cleared_tombstone_key(did),
                cv.to_string(),
            );
        }
        if let Some((rank, birth)) = acl.active_tombstone {
            expected_pending.insert(
                CircleOwnerState::acl_tombstone_key(did),
                rank.as_str().to_owned(),
            );
            expected_pending.insert(
                CircleOwnerState::acl_tombstone_ver_key(did),
                birth.to_string(),
            );
        }
    }

    assert_eq!(
        actual.joined_at_version_by_did, expected_joined,
        "step {step} {op_name}: joined_at_version_by_did"
    );
    assert_eq!(
        actual.pending_ops, expected_pending,
        "step {step} {op_name}: pending_ops"
    );

    // Every internal ACL key invariant holds.
    for (did, acl) in &expected.members {
        let proj = actual.member_acl_state(did);
        assert_eq!(
            proj.cleared_ver, acl.cleared_ver,
            "step {step} {op_name}: cleared_ver"
        );
        assert_eq!(
            proj.joined_at_ver, acl.joined_at_ver,
            "step {step} {op_name}: joined_at_ver"
        );
        match (proj.active_tombstone, acl.active_tombstone) {
            (Some((v, b)), Some((er, eb))) => {
                assert_eq!(v, er.as_str(), "step {step} {op_name}: tombstone val");
                assert_eq!(b, eb, "step {step} {op_name}: tombstone birth");
            }
            (None, None) => {}
            other => {
                panic!("step {step} {op_name}: active_tombstone mismatch for {did}: {other:?}")
            }
        }
    }
    for k in actual.pending_ops.keys() {
        if let Some(did) = k.strip_prefix(ACL_TOMBSTONE_VER_PREFIX) {
            assert!(
                actual
                    .pending_ops
                    .contains_key(&format!("{ACL_TOMBSTONE_PREFIX}{did}")),
                "step {step} {op_name}: orphan __acl_ver__ key for {did}"
            );
        }
        if let Some(did) = k.strip_prefix(ACL_TOMBSTONE_PREFIX) {
            assert!(
                actual
                    .pending_ops
                    .contains_key(&format!("{ACL_TOMBSTONE_VER_PREFIX}{did}")),
                "step {step} {op_name}: active __acl__ missing __acl_ver__ for {did}"
            );
        }
        if let Some(did) = k.strip_prefix(ACL_CLEARED_TOMBSTONE_PREFIX) {
            assert!(
                actual.cleared_acl_version(did).is_some(),
                "step {step} {op_name}: unparseable cleared key for {did}"
            );
        }
    }
}

fn check_lattice_laws(replicas: &[CircleOwnerState]) {
    for (i, a) in replicas.iter().enumerate() {
        let aa = a.merge(a).expect("a.merge(a)");
        assert_eq!(
            aa.merge(&aa).expect("aa.merge(aa)"),
            aa,
            "idempotence after URI normalization on replica {i}"
        );
        if from_legacy_space_uri(&a.space_uri).is_none() {
            assert_eq!(aa, *a, "strict idempotence on canonical replica {i}");
        }
        for (j, b) in replicas.iter().enumerate() {
            let ab = a.merge(b).expect("a.merge(b)");
            let ba = b.merge(a).expect("b.merge(a)");
            assert_eq!(ab, ba, "commutativity ({i}, {j})");
            assert_eq!(ab.merge(&ab).expect("ab.merge(ab)"), ab, "idempotence");
        }
    }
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

fn circle_env() -> &'static Mutex<MachineEnv> {
    static ENV: OnceLock<Mutex<MachineEnv>> = OnceLock::new();
    ENV.get_or_init(|| Mutex::new(MachineEnv::new()))
}

fn read_env() -> &'static Mutex<MachineEnv> {
    static ENV: OnceLock<Mutex<MachineEnv>> = OnceLock::new();
    ENV.get_or_init(|| Mutex::new(MachineEnv::new()))
}

fn next_case_id() -> u64 {
    static NEXT_ID: AtomicU64 = AtomicU64::new(1);
    NEXT_ID.fetch_add(1, Ordering::Relaxed)
}

fn apply_circle_ops(
    ops: &[CircleOp],
    circle_id: &str,
    use_mailbox: bool,
    inject_stale_rotated_fault: bool,
) {
    let mut last_cid: Option<String> = None;
    let mut did_mailbox_roundtrip = false;
    let canon_uri = canonical_space_uri(circle_id);
    let legacy_uri = legacy_space_uri(circle_id);
    let mut oracle = RefCircleLattice::new(NUM_REPLICAS);
    let init_ts = datetime_from_ms(oracle.replicas[0].updated_at_ms);
    let mut replicas: Vec<CircleOwnerState> = (0..NUM_REPLICAS)
        .map(|_| CircleOwnerState {
            circle_id: circle_id.to_owned(),
            space_uri: canon_uri.clone(),
            current_key_version: 1,
            joined_at_version_by_did: BTreeMap::new(),
            pending_ops: BTreeMap::new(),
            updated_at: init_ts.clone(),
        })
        .collect();

    for (step, op) in ops.iter().enumerate() {
        match *op {
            CircleOp::AddOrRejoinMember {
                replica,
                member_idx,
                force_kv_bump,
            } => {
                let did = MEMBER_DIDS[member_idx];
                let ts_ms = oracle.tick_ms();
                let ts = datetime_from_ms(ts_ms);

                // Real state update: bump key version when required to supersede any cleared/tombstoned floor
                // (or when force_kv_bump is chosen).
                let st = &mut replicas[replica];
                let cleared = st.cleared_acl_version(did).unwrap_or(0);
                let active_birth = st
                    .member_acl_state(did)
                    .active_tombstone
                    .map_or(0, |(_, b)| b);
                let must_bump = force_kv_bump
                    || cleared >= st.current_key_version
                    || active_birth >= st.current_key_version;
                if must_bump {
                    st.current_key_version += 1;
                }
                let join_ver = st.current_key_version;
                st.joined_at_version_by_did.insert(did.to_owned(), join_ver);
                st.pending_ops
                    .remove(&CircleOwnerState::acl_tombstone_key(did));
                st.pending_ops
                    .remove(&CircleOwnerState::acl_tombstone_ver_key(did));
                st.updated_at = ts;

                // Oracle update:
                let r_ref = &mut oracle.replicas[replica];
                let m = r_ref.members.entry(did.to_owned()).or_default();
                let ref_cleared = m.cleared_ver.unwrap_or(0);
                let ref_birth = m.active_tombstone.map_or(0, |(_, b)| b);
                if force_kv_bump
                    || ref_cleared >= r_ref.current_key_version
                    || ref_birth >= r_ref.current_key_version
                {
                    r_ref.current_key_version += 1;
                }
                m.joined_at_ver = Some(r_ref.current_key_version);
                m.active_tombstone = None;
                r_ref.updated_at_ms = ts_ms;

                assert_replica_matches_oracle(
                    step,
                    "AddOrRejoinMember",
                    circle_id,
                    &replicas[replica],
                    &oracle.replicas[replica],
                );
            }
            CircleOp::MarkAclRemovePending {
                replica,
                member_idx,
                rotated,
            } => {
                let did = MEMBER_DIDS[member_idx];
                let ts_ms = oracle.tick_ms();
                let ts = datetime_from_ms(ts_ms);

                let st = &mut replicas[replica];
                st.mark_acl_remove_pending(did, rotated);
                st.updated_at = ts;

                // Oracle update:
                let r_ref = &mut oracle.replicas[replica];
                let m = r_ref.members.entry(did.to_owned()).or_default();
                let next_kv = match m.cleared_ver {
                    Some(c) if r_ref.current_key_version <= c => c.saturating_add(1),
                    _ => r_ref.current_key_version,
                };
                let next_rank = if rotated {
                    TombstoneRank::Rotated
                } else {
                    TombstoneRank::Unrotated
                };
                let chosen = match m.active_tombstone {
                    Some((cur_r, prev_b)) if prev_b > next_kv => (cur_r, prev_b),
                    Some((cur_r, prev_b)) if prev_b == next_kv => {
                        if next_rank > cur_r {
                            (next_rank, prev_b)
                        } else {
                            (cur_r, prev_b)
                        }
                    }
                    _ => (next_rank, next_kv),
                };
                r_ref.current_key_version = next_kv;
                m.joined_at_ver = None;
                m.active_tombstone = Some(chosen);
                r_ref.non_acl_ops.remove(did);
                r_ref.updated_at_ms = ts_ms;

                assert_replica_matches_oracle(
                    step,
                    "MarkAclRemovePending",
                    circle_id,
                    &replicas[replica],
                    &oracle.replicas[replica],
                );
            }
            CircleOp::AdvanceKeyVersion { replica } => {
                let ts_ms = oracle.tick_ms();
                let ts = datetime_from_ms(ts_ms);

                replicas[replica].current_key_version += 1;
                replicas[replica].updated_at = ts;

                oracle.replicas[replica].current_key_version += 1;
                oracle.replicas[replica].updated_at_ms = ts_ms;

                assert_replica_matches_oracle(
                    step,
                    "AdvanceKeyVersion",
                    circle_id,
                    &replicas[replica],
                    &oracle.replicas[replica],
                );
            }
            CircleOp::RecordAclTombstoneCleared {
                replica,
                member_idx,
            } => {
                let did = MEMBER_DIDS[member_idx];
                let ts_ms = oracle.tick_ms();

                let actual_changed = replicas[replica].record_acl_tombstone_cleared(did);

                let r_ref = &mut oracle.replicas[replica];
                let m = r_ref.members.get(did).copied().unwrap_or_default();
                let has_non_acl = r_ref.non_acl_ops.contains_key(did);
                let ref_changed =
                    m.active_tombstone.is_some() || m.joined_at_ver.is_some() || has_non_acl;
                assert_eq!(
                    actual_changed, ref_changed,
                    "step {step} record_acl_tombstone_cleared return mismatch"
                );
                if ref_changed {
                    let settle_ver = r_ref
                        .current_key_version
                        .max(m.active_tombstone.map_or(0, |(_, b)| b))
                        .max(m.joined_at_ver.unwrap_or(0))
                        .max(m.cleared_ver.unwrap_or(0));
                    let entry = r_ref.members.entry(did.to_owned()).or_default();
                    entry.active_tombstone = None;
                    entry.joined_at_ver = None;
                    entry.cleared_ver = Some(settle_ver);
                    r_ref.non_acl_ops.remove(did);
                    replicas[replica].updated_at = datetime_from_ms(ts_ms);
                    r_ref.updated_at_ms = ts_ms;
                }

                assert_replica_matches_oracle(
                    step,
                    "RecordAclTombstoneCleared",
                    circle_id,
                    &replicas[replica],
                    &oracle.replicas[replica],
                );
            }
            CircleOp::SetNonAclPendingOp {
                replica,
                key_idx,
                val_idx,
                target_member,
            } => {
                let key = match target_member {
                    Some(m_idx) => {
                        let did = MEMBER_DIDS[m_idx];
                        // Only attach a member-scoped non-ACL op if that DID is currently active on this replica.
                        if replicas[replica].joined_at_version_by_did.contains_key(did)
                            && !replicas[replica].has_acl_tombstone(did)
                        {
                            did.to_owned()
                        } else {
                            NON_ACL_KEYS[key_idx].to_owned()
                        }
                    }
                    None => NON_ACL_KEYS[key_idx].to_owned(),
                };
                let val = NON_ACL_VALS[val_idx].to_owned();
                let ts_ms = oracle.tick_ms();
                let ts = datetime_from_ms(ts_ms);

                replicas[replica]
                    .pending_ops
                    .insert(key.clone(), val.clone());
                replicas[replica].updated_at = ts;

                oracle.replicas[replica].non_acl_ops.insert(key, val);
                oracle.replicas[replica].updated_at_ms = ts_ms;

                assert_replica_matches_oracle(
                    step,
                    "SetNonAclPendingOp",
                    circle_id,
                    &replicas[replica],
                    &oracle.replicas[replica],
                );
            }
            CircleOp::ClearNonAclPendingOp {
                replica,
                key_idx,
                target_member,
            } => {
                let key = match target_member {
                    Some(m_idx) => MEMBER_DIDS[m_idx].to_owned(),
                    None => NON_ACL_KEYS[key_idx].to_owned(),
                };
                let ts_ms = oracle.tick_ms();
                let ts = datetime_from_ms(ts_ms);

                if replicas[replica].pending_ops.remove(&key).is_some() {
                    replicas[replica].updated_at = ts;
                    oracle.replicas[replica].non_acl_ops.remove(&key);
                    oracle.replicas[replica].updated_at_ms = ts_ms;
                }

                assert_replica_matches_oracle(
                    step,
                    "ClearNonAclPendingOp",
                    circle_id,
                    &replicas[replica],
                    &oracle.replicas[replica],
                );
            }
            CircleOp::SetLegacySpaceUri { replica } => {
                replicas[replica].space_uri = legacy_uri.clone();
                oracle.replicas[replica].has_legacy_uri = true;
                assert_eq!(
                    from_legacy_space_uri(&replicas[replica].space_uri).as_deref(),
                    Some(canon_uri.as_str())
                );
                assert_replica_matches_oracle(
                    step,
                    "SetLegacySpaceUri",
                    circle_id,
                    &replicas[replica],
                    &oracle.replicas[replica],
                );
            }
            CircleOp::MergePair { dst, src } => {
                let a_snap = &replicas[dst];
                let b_snap = &replicas[src];
                let mut merged = a_snap.merge(b_snap).expect("merge pair");
                let rev = b_snap.merge(a_snap).expect("reverse merge");
                if inject_stale_rotated_fault {
                    // Fault-injection mode for shrinking proof: simulate the pre-fix bug
                    // where a stale `:rotated` tombstone on one side promotes a newer
                    // unrotated `aclRemovePending` in the merged result.
                    for did in MEMBER_DIDS {
                        let a_rot = a_snap
                            .member_acl_state(did)
                            .active_tombstone
                            .is_some_and(|(v, _)| v == ACL_REMOVE_PENDING_ROTATED);
                        let b_rot = b_snap
                            .member_acl_state(did)
                            .active_tombstone
                            .is_some_and(|(v, _)| v == ACL_REMOVE_PENDING_ROTATED);
                        if (a_rot || b_rot)
                            && merged
                                .member_acl_state(did)
                                .active_tombstone
                                .is_some_and(|(v, _)| v == ACL_REMOVE_PENDING)
                        {
                            merged.pending_ops.insert(
                                CircleOwnerState::acl_tombstone_key(did),
                                ACL_REMOVE_PENDING_ROTATED.to_owned(),
                            );
                        }
                    }
                } else {
                    assert_eq!(merged, rev, "step {step} commutativity ({dst}, {src})");
                    assert_eq!(
                        merged.merge(&merged).expect("idempotence"),
                        merged,
                        "step {step} idempotence"
                    );
                }
                let expected = oracle.replicas[dst].join(&oracle.replicas[src]);
                replicas[dst] = merged;
                oracle.replicas[dst] = expected;

                assert_replica_matches_oracle(
                    step,
                    "MergePair",
                    circle_id,
                    &replicas[dst],
                    &oracle.replicas[dst],
                );
            }
            CircleOp::CheckThreeWayMergeAssociativity { i, j, k } => {
                let lhs = replicas[i]
                    .merge(&replicas[j])
                    .expect("i.merge(j)")
                    .merge(&replicas[k])
                    .expect("(i⊔j).merge(k)");
                let rhs = replicas[i]
                    .merge(&replicas[j].merge(&replicas[k]).expect("j.merge(k)"))
                    .expect("i.merge(j⊔k)");
                assert_eq!(lhs, rhs, "step {step}: 3-way associativity ({i},{j},{k})");

                let ref_lhs = oracle.replicas[i]
                    .join(&oracle.replicas[j])
                    .join(&oracle.replicas[k]);
                let ref_rhs =
                    oracle.replicas[i].join(&oracle.replicas[j].join(&oracle.replicas[k]));
                assert_eq!(ref_lhs, ref_rhs);
                assert_replica_matches_oracle(step, "ThreeWay", circle_id, &lhs, &ref_lhs);
            }
            CircleOp::SerializationAndMailboxSealRoundtrip { replica } => {
                let snap = &replicas[replica];
                // 1. CircleOwnerState JSON + DAG-CBOR roundtrips.
                let json_bytes = serde_json::to_vec(snap).expect("CircleOwnerState JSON encode");
                let from_json: CircleOwnerState =
                    serde_json::from_slice(&json_bytes).expect("CircleOwnerState JSON decode");
                assert_eq!(&from_json, snap, "step {step}: JSON roundtrip");

                let cbor_bytes =
                    serde_ipld_dagcbor::to_vec(snap).expect("CircleOwnerState DAG-CBOR encode");
                let from_cbor: CircleOwnerState = serde_ipld_dagcbor::from_slice(&cbor_bytes)
                    .expect("CircleOwnerState DAG-CBOR decode");
                assert_eq!(&from_cbor, snap, "step {step}: DAG-CBOR roundtrip");

                // 2. Real Labyrinth OwnerMailbox AEAD seal/unseal + CAS + CircleOwnerStateRecord JSON/DAG-CBOR.
                //    Run OwnerMailbox seal/unseal at most twice mid-sequence (plus end-of-case guarantee)
                //    while running JSON/DAG-CBOR on every SerializationAndMailboxSealRoundtrip op.
                if use_mailbox && !did_mailbox_roundtrip {
                    did_mailbox_roundtrip = true;
                    let mut m_env = circle_env().lock().unwrap_or_else(|e| e.into_inner());
                    let new_cid = block_on(
                        m_env
                            .labyrinth
                            .put_circle_owner_state(snap, last_cid.as_deref()),
                    )
                    .expect("put_circle_owner_state");
                    let (unsealed, fetched_cid) =
                        block_on(m_env.labyrinth.get_circle_owner_state(&snap.circle_id))
                            .expect("get_circle_owner_state")
                            .expect("circleOwnerState exists in OwnerMailbox");
                    assert_eq!(
                        &unsealed, snap,
                        "step {step}: OwnerMailbox seal/unseal roundtrip"
                    );
                    last_cid = fetched_cid.or(Some(new_cid));

                    let mailbox = m_env.net.mailbox(OWNER_DID);
                    let (raw_rec, _, _) =
                        block_on(mailbox.get_circle_owner_state_versioned(&snap.circle_id))
                            .expect("get raw record")
                            .expect("raw record exists");
                    let rec_json = serde_json::to_vec(&raw_rec).expect("record JSON encode");
                    let rec_from_json: CircleOwnerStateRecord =
                        serde_json::from_slice(&rec_json).expect("record JSON decode");
                    assert_eq!(rec_from_json, raw_rec);
                    let rec_cbor =
                        serde_ipld_dagcbor::to_vec(&raw_rec).expect("record DAG-CBOR encode");
                    let rec_from_cbor: CircleOwnerStateRecord =
                        serde_ipld_dagcbor::from_slice(&rec_cbor).expect("record DAG-CBOR decode");
                    assert_eq!(rec_from_cbor, raw_rec);
                }
            }
        }
    }

    if !inject_stale_rotated_fault {
        check_lattice_laws(&replicas);
        if use_mailbox && !did_mailbox_roundtrip {
            // Always verify at least one OwnerMailbox seal/unseal + JSON/DAG-CBOR roundtrip per case.
            let snap = &replicas[0];
            let mut m_env = circle_env().lock().unwrap_or_else(|e| e.into_inner());
            let _ = block_on(
                m_env
                    .labyrinth
                    .put_circle_owner_state(snap, last_cid.as_deref()),
            )
            .expect("final put_circle_owner_state");
            let (unsealed, _) = block_on(m_env.labyrinth.get_circle_owner_state(&snap.circle_id))
                .expect("final get_circle_owner_state")
                .expect("final circleOwnerState exists");
            assert_eq!(&unsealed, snap, "final OwnerMailbox roundtrip");
        }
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
    fn circle_owner_state_crdt_and_mailbox_state_machine(
        ops in proptest::collection::vec(op_strategy(), 50..=200)
    ) {
        let id = next_case_id();
        let circle_id = format!("circle-pt-{id}");
        apply_circle_ops(&ops, &circle_id, true, false);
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

// ---------------------------------------------------------------------------
// Targeted Regression & Shrinking Proof
// ---------------------------------------------------------------------------

#[test]
fn targeted_regression_invariants_hold() {
    // 1. Stale v1 :rotated never promotes newer unrotated v2 removal.
    // 2. current_key_version > prev_birth never carries stale :rotated forward.
    // 3. Unrelated key/updated_at bumps on replica 3 never launder stale k1.
    let canon_uri = canonical_space_uri(DEFAULT_CIRCLE_ID);
    let legacy_uri = legacy_space_uri(DEFAULT_CIRCLE_ID);
    let mut r0 = CircleOwnerState {
        circle_id: DEFAULT_CIRCLE_ID.to_owned(),
        space_uri: canon_uri.clone(),
        current_key_version: 1,
        joined_at_version_by_did: BTreeMap::new(),
        pending_ops: BTreeMap::new(),
        updated_at: datetime_from_ms(1_792_000_000_000),
    };
    r0.mark_acl_remove_pending(MEMBER_DIDS[1], true);

    let mut r1 = CircleOwnerState {
        circle_id: DEFAULT_CIRCLE_ID.to_owned(),
        space_uri: legacy_uri,
        current_key_version: 2,
        joined_at_version_by_did: BTreeMap::new(),
        pending_ops: BTreeMap::from([("k1".to_owned(), "b".to_owned())]),
        updated_at: datetime_from_ms(1_792_000_000_010),
    };
    r1.mark_acl_remove_pending(MEMBER_DIDS[1], false);

    let r2 = CircleOwnerState {
        circle_id: DEFAULT_CIRCLE_ID.to_owned(),
        space_uri: canon_uri.clone(),
        current_key_version: 2,
        joined_at_version_by_did: BTreeMap::new(),
        pending_ops: BTreeMap::from([("k1".to_owned(), "a".to_owned())]),
        updated_at: datetime_from_ms(1_792_000_000_005),
    };

    let r3 = CircleOwnerState {
        circle_id: DEFAULT_CIRCLE_ID.to_owned(),
        space_uri: canon_uri.clone(),
        current_key_version: 3,
        joined_at_version_by_did: BTreeMap::new(),
        pending_ops: BTreeMap::from([("k2".to_owned(), "y".to_owned())]),
        updated_at: datetime_from_ms(1_792_000_000_999),
    };

    let m01 = r0.merge(&r1).unwrap();
    assert_eq!(
        m01.pending_ops
            .get(&CircleOwnerState::acl_tombstone_key(MEMBER_DIDS[1]))
            .map(String::as_str),
        Some(ACL_REMOVE_PENDING)
    );
    assert_eq!(m01.space_uri, canon_uri);

    // r0 advancing kv=2 and marking rotated=false overwrites stale v1 :rotated.
    let mut r0_v2 = r0.clone();
    r0_v2.current_key_version = 2;
    r0_v2.mark_acl_remove_pending(MEMBER_DIDS[1], false);
    assert_eq!(
        r0_v2
            .pending_ops
            .get(&CircleOwnerState::acl_tombstone_key(MEMBER_DIDS[1]))
            .map(String::as_str),
        Some(ACL_REMOVE_PENDING)
    );

    // Associativity across (r1, r2, r3): stale k1="a" never wins regardless of r3's updated_at.
    let lhs = r1.merge(&r2).unwrap().merge(&r3).unwrap();
    let rhs = r1.merge(&r2.merge(&r3).unwrap()).unwrap();
    assert_eq!(lhs, rhs);
    assert_eq!(lhs.pending_ops.get("k1").map(String::as_str), Some("b"));
    assert_eq!(lhs.pending_ops.get("k2").map(String::as_str), Some("y"));
}

/// Strategy whose initial generated sequences always have length 50..=200,
/// while delegating to a `VecValueTree` with `min_size = 0` so `proptest`
/// can shrink any counterexample all the way down to minimal <=4 ops.
#[derive(Debug)]
struct InitialMinLenVec<S>(S);

impl<S> Strategy for InitialMinLenVec<S>
where
    S: Strategy<Value = Vec<CircleOp>> + std::fmt::Debug,
{
    type Tree = S::Tree;
    type Value = Vec<CircleOp>;

    fn new_tree(&self, runner: &mut TestRunner) -> NewTree<Self> {
        for _ in 0..64 {
            let tree = self.0.new_tree(runner)?;
            if tree.current().len() >= 50 {
                return Ok(tree);
            }
        }
        self.0.new_tree(runner)
    }
}

#[test]
fn proptest_shrinking_finds_minimal_reproducer() {
    let strategy = InitialMinLenVec(proptest::collection::vec(op_strategy(), 0..=200));
    let mut runner = TestRunner::new_with_rng(
        Config {
            cases: 512,
            max_shrink_iters: 10_000,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::deterministic_rng(RngAlgorithm::ChaCha),
    );

    let first_fail_len = Cell::new(None);
    let result = runner.run(&strategy, |ops| {
        let len = ops.len();
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            apply_circle_ops(&ops, DEFAULT_CIRCLE_ID, false, true);
        }));
        match outcome {
            Ok(()) => Ok(()),
            Err(_) => {
                if first_fail_len.get().is_none() {
                    first_fail_len.set(Some(len));
                }
                Err(TestCaseError::fail(
                    "injected stale :rotated promotion fault",
                ))
            }
        }
    });

    let initial_len = first_fail_len
        .get()
        .expect("fault-injected proptest must discover a failing sequence");
    assert!(
        (50..=200).contains(&initial_len),
        "expected initial failing sequence in 50..=200 ops, got {initial_len}"
    );

    match result {
        Err(TestError::Fail(_, shrunk_ops)) => {
            println!(
                "shrinking proof: initial failing sequence of {initial_len} ops shrunk to {} ops: {shrunk_ops:?}",
                shrunk_ops.len()
            );
            assert!(
                !shrunk_ops.is_empty() && shrunk_ops.len() <= 4,
                "expected shrunk minimal reproducer <= 4 ops, got {} ops: {shrunk_ops:?}",
                shrunk_ops.len()
            );
            // Confirm the minimal reproducer still triggers the injected fault AND passes the real production merge!
            let fault_fails = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                apply_circle_ops(&shrunk_ops, DEFAULT_CIRCLE_ID, false, true);
            }))
            .is_err();
            assert!(fault_fails, "shrunk reproducer must trigger injected fault");
            apply_circle_ops(&shrunk_ops, DEFAULT_CIRCLE_ID, false, false);
        }
        other => panic!("expected TestError::Fail from shrinking proof, got {other:?}"),
    }
}
