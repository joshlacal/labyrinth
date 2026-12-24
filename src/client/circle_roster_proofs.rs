//! Kani proofs over the pure roster rules, for every possible input.

use super::*;

fn any_decision() -> RosterDecision {
    RosterDecision {
        seq: kani::any(),
        state: if kani::any() {
            RosterState::Approved
        } else {
            RosterState::Removed
        },
        history_from: kani::any(),
        settled: kani::any(),
    }
}

fn any_entry() -> Option<RosterDecision> {
    kani::any::<bool>().then(any_decision)
}

fn any_policy() -> Option<HistoryPolicy> {
    kani::any::<bool>().then(|| HistoryPolicy {
        new_members_see_history: kani::any(),
        seq: kani::any(),
    })
}

#[kani::proof]
fn kani_circle_owner_state_decision_merge_is_a_semilattice() {
    let (a, b, c) = (any_entry(), any_entry(), any_entry());
    let ab = merge_roster_decision(a, b);
    assert!(merge_roster_decision(a, a) == a);
    assert!(ab == merge_roster_decision(b, a));
    assert!(merge_roster_decision(ab, c) == merge_roster_decision(a, merge_roster_decision(b, c)));
}

#[kani::proof]
fn kani_circle_owner_state_removal_wins_unless_a_later_decision_approves() {
    let (a, b) = (any_decision(), any_decision());
    let merged = merge_roster_decision(Some(a), Some(b)).unwrap();
    if merged.state == RosterState::Approved {
        assert!(a.state == RosterState::Approved || b.seq > a.seq);
        assert!(b.state == RosterState::Approved || a.seq > b.seq);
    }
    if a.seq == b.seq && a.state == b.state {
        assert!(merged.history_from >= a.history_from && merged.history_from >= b.history_from);
    }
}

#[kani::proof]
fn kani_circle_owner_state_history_policy_merge_is_a_semilattice() {
    let (a, b, c) = (any_policy(), any_policy(), any_policy());
    let ab = merge_history_policy(a, b);
    assert!(merge_history_policy(a, a) == a);
    assert!(ab == merge_history_policy(b, a));
    assert!(merge_history_policy(ab, c) == merge_history_policy(a, merge_history_policy(b, c)));
    if let (Some(x), Some(y), Some(m)) = (a, b, ab) {
        if x.seq == y.seq && m.new_members_see_history {
            assert!(x.new_members_see_history && y.new_members_see_history);
        }
    }
}

#[kani::proof]
fn kani_circle_owner_state_key_needs_approval_from_that_version() {
    let entry = any_entry();
    let (version, current): (u64, u64) = (kani::any(), kani::any());
    let listed: bool = kani::any();
    if wrap_decision(entry, version, current, listed) == WrapDecision::Include {
        let d = entry.unwrap();
        assert!(d.state == RosterState::Approved && d.history_from <= version);
        assert!(listed || (!d.settled && version >= current));
    }
}

#[kani::proof]
fn kani_circle_owner_state_server_list_never_adds_a_recipient() {
    let entry = any_entry();
    let (version, current): (u64, u64) = (kani::any(), kani::any());
    let approved = entry.is_some_and(|d| d.state == RosterState::Approved);
    let listed = wrap_decision(entry, version, current, true);
    if !approved {
        assert!(listed != WrapDecision::Include);
        assert!(wrap_decision(entry, version, current, false) == WrapDecision::Absent);
        assert!(
            listed
                == WrapDecision::Unapproved {
                    previously_removed: entry.is_some()
                }
        );
    }
    if wrap_decision(entry, version, current, false) == WrapDecision::Include {
        assert!(listed == WrapDecision::Include);
    }
}
