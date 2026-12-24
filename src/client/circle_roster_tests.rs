use super::*;
use crate::client::owner_state::from_legacy_space_uri;

const OWNER: &str = "did:plc:owner";
const A: &str = "did:plc:a";
const B: &str = "did:plc:b";
const C: &str = "did:plc:c";
const URI: &str = "at:space/did:plc:owner/blue.catbird.circle.encrypted/c1";
const T0: &str = "2026-12-24T10:00:00.000Z";
const T1: &str = "2026-12-24T10:00:01.000Z";

fn dids(list: &[&str]) -> BTreeSet<String> {
    list.iter().map(|d| (*d).to_owned()).collect()
}

fn answer(approved: &[&str], rejected: &[&str], listed: &[&str]) -> RosterConfirmation {
    RosterConfirmation {
        approved: dids(approved),
        rejected: dids(rejected),
        listed: dids(listed),
        ..RosterConfirmation::default()
    }
}

/// Confirmed with `A` and `B`, version 1 created, everyone listed.
fn circle() -> CircleOwnerState {
    let mut s = CircleOwnerState::without_roster("c1", URI, T0);
    s.confirm(OWNER, &answer(&[A, B], &[], &[A, B]), T0)
        .unwrap();
    assert!(s.record_key_version(1).unwrap());
    s.validate().unwrap();
    s
}

#[test]
fn a_new_circle_owes_version_one_and_grants_its_first_members_from_it() {
    let mut s = CircleOwnerState::without_roster("c1", URI, T0);
    assert!(!s.is_confirmed());
    s.confirm(OWNER, &answer(&[A], &[], &[]), T0).unwrap();
    assert!(s.is_confirmed() && s.needs_new_version());
    assert_eq!(s.next_key_version().unwrap(), 1);
    assert_eq!(s.roster[A].history_from, 1);
    assert!(!s.roster[A].settled);
    assert!(!s.new_members_see_history());
    // Not listed yet, but being granted right now.
    assert_eq!(s.wrap_decision(A, 1, false), WrapDecision::Include);
    assert!(s.record_key_version(1).unwrap());
    assert!(!s.needs_new_version());
    assert!(!s.record_key_version(1).unwrap());
}

#[test]
fn only_an_approved_account_is_ever_included() {
    let mut s = circle();
    assert_eq!(
        s.wrap_decision(C, 1, true),
        WrapDecision::Unapproved {
            previously_removed: false
        }
    );
    assert_eq!(s.wrap_decision(C, 1, false), WrapDecision::Absent);
    s.remove(OWNER, B, T1).unwrap();
    for version in 1..5 {
        assert_eq!(
            s.wrap_decision(B, version, true),
            WrapDecision::Unapproved {
                previously_removed: true
            }
        );
        assert_eq!(s.wrap_decision(B, version, false), WrapDecision::Absent);
    }
    assert_eq!(s.wrap_decision(A, 1, true), WrapDecision::Include);
    assert_eq!(s.wrap_decision(A, 1, false), WrapDecision::Missing);
}

#[test]
fn a_grant_in_flight_receives_the_newest_version_only_until_listed() {
    let mut s = circle();
    s.set_history_policy(true).unwrap();
    s.record_key_version(3).unwrap();
    s.approve(OWNER, C, false, T1).unwrap();
    assert_eq!(s.wrap_decision(C, 3, false), WrapDecision::Include);
    assert_eq!(s.wrap_decision(C, 2, false), WrapDecision::GrantInFlight);
    assert_eq!(s.wrap_decision(C, 2, true), WrapDecision::Include);
    let seq = s.roster[C].seq;
    assert!(s.settle(C, seq).unwrap());
    assert_eq!(s.wrap_decision(C, 3, false), WrapDecision::Missing);
}

#[test]
fn history_choice_sets_where_a_new_member_starts() {
    let mut off = circle();
    let (changed, plan) = off.approve(OWNER, C, false, T1).unwrap();
    assert!(changed);
    assert_eq!((plan.history_from, plan.key_version), (2, 2));
    assert!(plan.needs_new_version && !plan.previously_removed);
    assert_eq!(
        off.wrap_decision(C, 1, true),
        WrapDecision::LaterVersionOnly
    );

    let mut on = circle();
    assert!(on.set_history_policy(true).unwrap());
    assert!(!on.set_history_policy(true).unwrap());
    let (_, plan) = on.approve(OWNER, C, false, T1).unwrap();
    assert_eq!((plan.history_from, plan.key_version), (1, 1));
    assert!(!plan.needs_new_version);

    // Turning the choice off again touches nobody already in.
    on.set_history_policy(false).unwrap();
    assert_eq!(on.roster[C].history_from, 1);
}

#[test]
fn adding_someone_back_skips_what_they_missed_unless_asked() {
    for see_history in [false, true] {
        let mut s = circle();
        s.set_history_policy(see_history).unwrap();
        s.remove(OWNER, B, T1).unwrap();
        s.record_key_version(2).unwrap();

        let mut default = s.clone();
        let (_, plan) = default.approve(OWNER, B, false, T1).unwrap();
        assert!(plan.previously_removed && plan.needs_new_version);
        assert_eq!(plan.history_from, 3);
        assert_eq!(
            default.wrap_decision(B, 2, true),
            WrapDecision::LaterVersionOnly
        );

        let (_, plan) = s.approve(OWNER, B, true, T1).unwrap();
        assert!(!plan.needs_new_version);
        assert_eq!(plan.history_from, 1);
        assert_eq!(s.wrap_decision(B, 2, true), WrapDecision::Include);
    }
}

#[test]
fn approving_twice_changes_nothing() {
    let mut s = circle();
    let (_, first) = s.approve(OWNER, C, false, T1).unwrap();
    let before = s.clone();
    let (changed, second) = s.approve(OWNER, C, true, T1).unwrap();
    assert!(!changed);
    assert_eq!(first, second);
    assert_eq!(s, before);
}

#[test]
fn removal_owes_a_version_no_device_can_already_have_created() {
    let mut s = circle();
    assert!(s.remove(OWNER, A, T1).unwrap());
    assert_eq!(s.next_key_version().unwrap(), 2);
    // Another device creates version 2 while B is still in, then B is removed,
    // and only then is version 2 recorded.
    assert!(s.remove(OWNER, B, T1).unwrap());
    s.record_key_version(2).unwrap();
    assert!(s.needs_new_version());
    assert_eq!(s.next_key_version().unwrap(), 3);
}

#[test]
fn removal_is_idempotent_and_restarts_after_a_relisting() {
    let mut s = circle();
    s.remove(OWNER, B, T1).unwrap();
    let before = s.clone();
    assert!(!s.remove(OWNER, B, T1).unwrap());
    assert_eq!(s, before);

    let seq = s.roster[B].seq;
    assert!(!s.settle(B, seq - 1).unwrap());
    assert!(s.settle(B, seq).unwrap());
    assert!(!s.settle(B, seq).unwrap());
    let required = s.required_key_version;
    assert!(s.remove(OWNER, B, T1).unwrap());
    assert!(!s.roster[B].settled && s.roster[B].seq > seq);
    // The account had no key to take away.
    assert_eq!(s.required_key_version, required);

    assert!(s.remove(OWNER, C, T1).unwrap());
    assert_eq!(s.required_key_version, required);
    assert!(!s.settle("did:plc:none", 1).unwrap());
}

#[test]
fn confirming_replaces_the_roster_and_always_owes_a_new_version() {
    let mut s = circle();
    let old_seq = s.roster_seq;
    let mut again = answer(&[A, C], &["did:plc:x"], &[A, B, "did:plc:x"]);
    again.highest_key_version = 7;
    s.confirm(OWNER, &again, T1).unwrap();
    s.validate().unwrap();
    assert_eq!((s.current_key_version, s.required_key_version), (7, 8));
    assert_eq!(s.roster_confirmed.as_ref().unwrap().seq, old_seq + 1);
    let view = |did: &str| (s.roster[did].state, s.roster[did].settled);
    assert_eq!(view(A), (RosterState::Approved, true));
    assert_eq!(view(C), (RosterState::Approved, false));
    assert_eq!(view(B), (RosterState::Removed, false));
    assert_eq!(view("did:plc:x"), (RosterState::Removed, false));
    assert_eq!(s.roster[A].history_from, 8);

    s.record_key_version(8).unwrap();
    s.confirm(OWNER, &answer(&[A, C], &[], &[A, C]), T1)
        .unwrap();
    assert!(s.needs_new_version());
}

#[test]
fn invalid_answers_are_refused() {
    let s = circle();
    let refused = |a: RosterConfirmation| s.clone().confirm(OWNER, &a, T1).is_err();
    assert!(refused(answer(&[A], &[A], &[])));
    assert!(refused(answer(&[OWNER], &[], &[])));
    assert!(refused(answer(&[], &[OWNER], &[])));
    assert!(refused(answer(&["alice.example"], &[], &[])));
    for (length, valid) in [(5, false), (6, true), (2048, true), (2049, false)] {
        let did = format!("did:{}", "x".repeat(length - 4));
        assert_eq!(refused(answer(&[&did], &[], &[])), !valid, "{length}");
    }
    let mut absurd = answer(&[A], &[], &[]);
    absurd.highest_key_version = MAX_CLAIMED_KEY_VERSION;
    assert!(!refused(absurd.clone()));
    absurd.highest_key_version += 1;
    assert!(refused(absurd));
    assert!(s.clone().approve(OWNER, OWNER, false, T1).is_err());
    assert!(s.clone().remove(OWNER, OWNER, T1).is_err());
}

#[test]
fn nothing_can_be_decided_before_the_list_is_confirmed() {
    let mut s = CircleOwnerState::without_roster("c1", URI, T0);
    let refused = Error::RosterUnconfirmed;
    assert_eq!(s.approve(OWNER, A, false, T1).unwrap_err(), refused);
    assert_eq!(s.remove(OWNER, A, T1).unwrap_err(), refused);
    assert_eq!(s.settle(A, 1).unwrap_err(), refused);
    assert_eq!(s.set_history_policy(true).unwrap_err(), refused);
    assert_eq!(s.record_key_version(1).unwrap_err(), refused);
    assert_eq!(s.require_new_version(0).unwrap_err(), refused);
    assert_eq!(s, CircleOwnerState::without_roster("c1", URI, T0));
}

#[test]
fn counters_never_wrap() {
    let mut s = circle();
    s.roster_seq = u64::MAX;
    assert!(s.approve(OWNER, C, false, T1).is_err());
    let mut s = circle();
    s.current_key_version = u64::MAX;
    assert!(s.require_new_version(0).is_err());
    assert!(s.next_key_version().is_err());
}

#[test]
fn a_payload_without_a_version_reads_as_no_roster() {
    let old = serde_json::json!({
        "circleId": "c1",
        "spaceUri": "at://did:plc:owner/space/blue.catbird.circle.encrypted/c1",
        "currentKeyVersion": 4,
        "joinedAtVersionByDid": { A: 1 },
        "pendingOps": { "k": "v" },
        "updatedAt": T0,
    });
    let read = CircleOwnerState::from_payload(old.to_string().as_bytes()).unwrap();
    read.validate().unwrap();
    assert!(!read.is_confirmed() && read.roster.is_empty());
    assert_eq!(read.current_key_version, 4);
    assert_eq!(read.space_uri, URI);
}

#[test]
fn payload_round_trips_and_unknown_versions_or_fields_are_refused() {
    let s = circle();
    let mut json = serde_json::to_value(&s).unwrap();
    let decode = |v: &serde_json::Value| CircleOwnerState::from_payload(v.to_string().as_bytes());
    assert_eq!(decode(&json).unwrap(), s);
    assert_eq!(json["payloadVersion"], 2);
    assert_eq!(json["roster"][A]["state"], "approved");
    json["extra"] = 1.into();
    assert!(decode(&json).is_err());
    json.as_object_mut().unwrap().remove("extra");
    for version in [0, 1, 3] {
        json["payloadVersion"] = version.into();
        assert!(decode(&json).is_err());
    }
    assert!(CircleOwnerState::from_payload(b"{").is_err());
}

#[test]
fn validation_rejects_inconsistent_states() {
    let ok = circle();
    let bad = |edit: fn(&mut CircleOwnerState)| {
        let mut s = ok.clone();
        edit(&mut s);
        assert!(s.validate().is_err());
        assert!(ok.merge(&s).is_err());
        assert!(s.merge(&ok).is_err());
    };
    bad(|s| s.payload_version = 3);
    bad(|s| s.circle_id.clear());
    bad(|s| s.circle_id = "c".repeat(257));
    bad(|s| s.space_uri.clear());
    bad(|s| s.space_uri = "u".repeat(513));
    bad(|s| s.updated_at = "yesterday".into());
    bad(|s| s.roster_confirmed = None);
    bad(|s| s.roster_confirmed.as_mut().unwrap().seq = 0);
    bad(|s| s.roster_confirmed.as_mut().unwrap().seq = 9);
    bad(|s| s.roster_confirmed.as_mut().unwrap().at = "x".into());
    bad(|s| s.history_policy.as_mut().unwrap().seq = 0);
    bad(|s| s.history_policy.as_mut().unwrap().seq = 9);
    bad(|s| s.roster.get_mut(A).unwrap().seq = 0);
    bad(|s| s.roster.get_mut(A).unwrap().seq = 9);
    bad(|s| s.roster.get_mut(A).unwrap().history_from = 0);
    bad(|s| s.roster.get_mut(A).unwrap().decided_at = "x".into());
    bad(|s| {
        let e = s.roster[A].clone();
        s.roster.insert("not-a-did".into(), e);
    });
    let mut longest = ok.clone();
    longest.circle_id = "c".repeat(256);
    longest.space_uri = "u".repeat(512);
    longest.validate().unwrap();

    let mut other = ok.clone();
    other.circle_id = "c2".into();
    assert!(ok.merge(&other).is_err());
    let mut other = ok.clone();
    other.space_uri.push('x');
    assert!(ok.merge(&other).is_err());
}

fn every_decision() -> Vec<Option<RosterDecision>> {
    let mut out = vec![None];
    for seq in 1..3 {
        for state in [RosterState::Approved, RosterState::Removed] {
            for history_from in 1..3 {
                for settled in [false, true] {
                    out.push(Some(RosterDecision {
                        seq,
                        state,
                        history_from,
                        settled,
                    }));
                }
            }
        }
    }
    out
}

#[test]
fn decision_merge_is_a_semilattice_and_ties_give_less_access() {
    let all = every_decision();
    for &a in &all {
        assert_eq!(merge_roster_decision(a, a), a);
        for &b in &all {
            let ab = merge_roster_decision(a, b);
            assert_eq!(ab, merge_roster_decision(b, a));
            if let (Some(x), Some(y)) = (a, b) {
                let m = ab.unwrap();
                assert_eq!(m.seq, x.seq.max(y.seq));
                if x.seq == y.seq {
                    let removed = [x, y].iter().any(|d| d.state == RosterState::Removed);
                    assert_eq!(m.state == RosterState::Removed, removed);
                    if x.state == y.state {
                        assert_eq!(m.history_from, x.history_from.max(y.history_from));
                    }
                }
            }
            for &c in &all {
                assert_eq!(
                    merge_roster_decision(ab, c),
                    merge_roster_decision(a, merge_roster_decision(b, c))
                );
            }
        }
    }
}

#[test]
fn history_policy_merge_prefers_the_later_choice_and_off_on_a_tie() {
    let p = |on, seq| {
        Some(HistoryPolicy {
            new_members_see_history: on,
            seq,
        })
    };
    assert_eq!(merge_history_policy(p(true, 2), p(false, 1)), p(true, 2));
    assert_eq!(merge_history_policy(p(false, 1), p(true, 2)), p(true, 2));
    assert_eq!(merge_history_policy(p(true, 1), p(false, 1)), p(false, 1));
    assert_eq!(merge_history_policy(p(false, 1), p(true, 1)), p(false, 1));
    assert_eq!(merge_history_policy(None, p(true, 1)), p(true, 1));
    assert_eq!(merge_history_policy(p(true, 1), None), p(true, 1));
    assert_eq!(merge_history_policy(None, None), None);
}

#[test]
fn a_state_covers_its_own_past_but_not_a_parallel_change() {
    let base = circle();
    let mut left = base.clone();
    left.remove(OWNER, B, T1).unwrap();
    let mut right = base.clone();
    right.approve(OWNER, C, false, T1).unwrap();
    assert!(base.covers(&base));
    assert!(left.covers(&base) && right.covers(&base));
    assert!(!base.covers(&left));
    assert!(!left.covers(&right) && !right.covers(&left));
    let joined = left.merge(&right).unwrap();
    assert!(joined.covers(&left) && joined.covers(&right));
    assert!(!joined.is_approved(B) && joined.is_approved(C));
}

#[test]
fn merge_keeps_the_later_timestamps() {
    let a = circle();
    let mut b = a.clone();
    b.updated_at = T1.into();
    b.roster.get_mut(A).unwrap().decided_at = T1.into();
    for m in [a.merge(&b).unwrap(), b.merge(&a).unwrap()] {
        assert_eq!(m, b);
    }
}

#[test]
fn replacing_an_unrecorded_version_owes_one_above_it() {
    let mut s = circle();
    s.record_key_version(2).unwrap();
    s.require_new_version(9).unwrap();
    assert_eq!((s.current_key_version, s.required_key_version), (9, 10));
    // An older claim never moves the Circle back.
    s.require_new_version(3).unwrap();
    assert_eq!((s.current_key_version, s.required_key_version), (9, 11));
    let before = s.clone();
    assert!(s.require_new_version(MAX_CLAIMED_KEY_VERSION + 1).is_err());
    assert_eq!(s, before);
}

#[test]
fn confirming_again_keeps_the_record_of_an_earlier_removal() {
    let mut s = circle();
    s.remove(OWNER, B, T0).unwrap();
    let removed = s.roster[B].clone();
    s.confirm(OWNER, &answer(&[A], &[], &[A]), T1).unwrap();
    assert_eq!(s.roster[B], removed);
    assert_eq!(s.roster[A].decided_at, T1);
}

#[test]
fn an_old_form_space_uri_needs_both_a_did_and_a_space() {
    assert_eq!(
        from_legacy_space_uri("at://did:plc:a/space/x/y").as_deref(),
        Some("at:space/did:plc:a/x/y")
    );
    assert_eq!(from_legacy_space_uri("at://handle.test/space/x/y"), None);
    assert_eq!(from_legacy_space_uri("at://did:plc:a/space/"), None);
}
