//! The owner-approved member list of an encrypted Circle.
//!
//! [`CircleOwnerState`] is the decrypted payload of
//! `blue.catbird.partridge.circleOwnerState` (`rkey = circleId`). It is the
//! only authority on who may receive a Circle key: a member list served by any
//! server is untrusted input that can narrow the recipients, never widen them.
//!
//! Everything here is pure. Reading, sealing and compare-and-swap writing live
//! in [`super::circle_ops`] and [`super::owner_state`].

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use super::owner_state::{newer_datetime, normalize_space_uri};
use crate::records::ms_from_datetime;
use crate::{Error, Result};

/// `payloadVersion` this build reads and writes.
pub const CIRCLE_OWNER_STATE_PAYLOAD_VERSION: u32 = 2;

/// Largest key version accepted from outside the owner state.
const MAX_CLAIMED_KEY_VERSION: u64 = 1 << 52;

/// What the owner last decided about an account. The order matters: at equal
/// `seq` the greater value wins a merge, so a removal beats an approval.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum RosterState {
    Approved,
    Removed,
}

/// The part of a [`RosterEntry`] that decides access, without its timestamp.
///
/// The derived order is the merge order: field by field, greatest wins, and
/// every tie resolves toward less access.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct RosterDecision {
    /// Which owner decision this is (`rosterSeq` when it was made).
    pub seq: u64,
    pub state: RosterState,
    /// Earliest key version the account may receive.
    pub history_from: u64,
    /// The matching server-side membership change has completed. Until then an
    /// approval is a grant in flight and a removal still has to be retried.
    pub settled: bool,
}

/// One account's entry in [`CircleOwnerState::roster`]. A removed account
/// keeps its entry: that is what stops a later re-listing from working.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RosterEntry {
    pub state: RosterState,
    pub seq: u64,
    pub history_from: u64,
    pub settled: bool,
    pub decided_at: String,
}

impl RosterEntry {
    pub fn decision(&self) -> RosterDecision {
        RosterDecision {
            seq: self.seq,
            state: self.state,
            history_from: self.history_from,
            settled: self.settled,
        }
    }
}

/// Whether new members may read posts from before they were added.
/// An absent policy means no.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HistoryPolicy {
    pub new_members_see_history: bool,
    pub seq: u64,
}

/// The owner confirmed the member list. Absent: no key may be wrapped.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RosterConfirmed {
    pub seq: u64,
    pub at: String,
}

/// Decrypted payload of `blue.catbird.partridge.circleOwnerState`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CircleOwnerState {
    pub payload_version: u32,
    pub circle_id: String,
    pub space_uri: String,
    /// Newest key version recorded as created. 0: none yet.
    pub current_key_version: u64,
    /// Key version the owner's decisions call for. While it is above
    /// `current_key_version`, a new key version is owed.
    pub required_key_version: u64,
    /// Count of owner decisions so far; only ever rises.
    pub roster_seq: u64,
    pub roster: BTreeMap<String, RosterEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub history_policy: Option<HistoryPolicy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub roster_confirmed: Option<RosterConfirmed>,
    pub updated_at: String,
}

/// The fields of the previous payload that still mean something: enough to
/// know the Circle exists and which key versions it used.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RosterlessPayload {
    payload_version: Option<u32>,
    circle_id: String,
    space_uri: String,
    current_key_version: u64,
    updated_at: String,
}

/// Merge order for one account: the later decision wins, and at equal `seq`
/// removal, later history start and settled win.
pub fn merge_roster_decision(
    a: Option<RosterDecision>,
    b: Option<RosterDecision>,
) -> Option<RosterDecision> {
    match (a, b) {
        (Some(x), Some(y)) => Some(if y > x { y } else { x }),
        (Some(x), None) | (None, Some(x)) => Some(x),
        (None, None) => None,
    }
}

/// Merge order for the history choice: the later one wins, "off" wins a tie.
pub fn merge_history_policy(
    a: Option<HistoryPolicy>,
    b: Option<HistoryPolicy>,
) -> Option<HistoryPolicy> {
    match (a, b) {
        (Some(x), Some(y)) => {
            let off_wins_tie = y.seq == x.seq && !y.new_members_see_history;
            Some(if y.seq > x.seq || off_wins_tie { y } else { x })
        }
        (Some(x), None) | (None, Some(x)) => Some(x),
        (None, None) => None,
    }
}

/// What to do with one account when wrapping one key version.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WrapDecision {
    /// Approved for this version, and listed or being granted right now.
    Include,
    /// Approved, but only from a later key version.
    LaterVersionOnly,
    /// Approved, not listed yet, and this is not the newest key version.
    GrantInFlight,
    /// Approved, but the server no longer lists the account.
    Missing,
    /// Listed by the server without the owner's approval.
    Unapproved { previously_removed: bool },
    /// Neither approved nor listed.
    Absent,
}

/// The wrap rule for one account. `listed` is the server's claim; it can only
/// take access away.
pub fn wrap_decision(
    entry: Option<RosterDecision>,
    key_version: u64,
    current_key_version: u64,
    listed: bool,
) -> WrapDecision {
    let approved = match entry {
        Some(d) if d.state == RosterState::Approved => d,
        other if listed => {
            return WrapDecision::Unapproved {
                previously_removed: other.is_some(),
            };
        }
        _ => return WrapDecision::Absent,
    };
    if !listed && approved.settled {
        return WrapDecision::Missing;
    }
    if approved.history_from > key_version {
        return WrapDecision::LaterVersionOnly;
    }
    if !listed && key_version < current_key_version {
        return WrapDecision::GrantInFlight;
    }
    WrapDecision::Include
}

/// The outcome of adding a member: what the caller must do next.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ApprovalPlan {
    /// Earliest key version the member may receive.
    pub history_from: u64,
    /// A new key version must be created before the member can read.
    pub needs_new_version: bool,
    /// The version to create when `needs_new_version`, else the current one.
    pub key_version: u64,
    /// Identifies this decision when reporting it settled.
    pub seq: u64,
    pub previously_removed: bool,
}

/// The owner's answer to "who is in this Circle?".
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RosterConfirmation {
    pub approved: BTreeSet<String>,
    pub rejected: BTreeSet<String>,
    /// Accounts the server lists now. Only used to tell which membership
    /// changes are still to be made there.
    pub listed: BTreeSet<String>,
    pub new_members_see_history: bool,
    /// Newest key version known to exist, recorded or not.
    pub highest_key_version: u64,
}

fn check_did(did: &str) -> Result<()> {
    if did.len() > 2048 || !did.starts_with("did:") || did.len() < 6 {
        return Err(Error::Malformed("circleOwnerState member DID"));
    }
    Ok(())
}

fn next(value: u64) -> Result<u64> {
    value
        .checked_add(1)
        .ok_or(Error::Malformed("circleOwnerState counter overflow"))
}

impl CircleOwnerState {
    /// A state with no roster: nobody but the owner may receive a key.
    pub fn without_roster(circle_id: &str, space_uri: &str, now: &str) -> Self {
        Self {
            payload_version: CIRCLE_OWNER_STATE_PAYLOAD_VERSION,
            circle_id: circle_id.to_owned(),
            space_uri: space_uri.to_owned(),
            current_key_version: 0,
            required_key_version: 0,
            roster_seq: 0,
            roster: BTreeMap::new(),
            history_policy: None,
            roster_confirmed: None,
            updated_at: now.to_owned(),
        }
    }

    /// Decode a decrypted payload. A record without `payloadVersion` predates
    /// the roster and reads as a state without one: none of its member data is
    /// taken over. A version this build does not know is refused.
    pub(super) fn from_payload(json: &[u8]) -> Result<Self> {
        const DECODE: Error = Error::Malformed("owner state JSON decode");
        let probe: RosterlessPayload = serde_json::from_slice(json).map_err(|_| DECODE)?;
        match probe.payload_version {
            Some(CIRCLE_OWNER_STATE_PAYLOAD_VERSION) => {
                serde_json::from_slice(json).map_err(|_| DECODE)
            }
            Some(_) => Err(Error::Malformed("circleOwnerState payload version")),
            None => Ok(Self {
                current_key_version: probe.current_key_version,
                ..Self::without_roster(
                    &probe.circle_id,
                    &normalize_space_uri(&probe.space_uri),
                    &probe.updated_at,
                )
            }),
        }
    }

    /// Validate structural invariants.
    pub fn validate(&self) -> Result<()> {
        if self.payload_version != CIRCLE_OWNER_STATE_PAYLOAD_VERSION {
            return Err(Error::Malformed("circleOwnerState payload version"));
        }
        if self.circle_id.is_empty() || self.circle_id.len() > 256 {
            return Err(Error::Malformed("circleOwnerState circleId length"));
        }
        if self.space_uri.is_empty() || self.space_uri.len() > 512 {
            return Err(Error::Malformed("circleOwnerState spaceUri length"));
        }
        for (did, entry) in &self.roster {
            check_did(did)?;
            if entry.seq == 0 || entry.seq > self.roster_seq || entry.history_from == 0 {
                return Err(Error::Malformed("circleOwnerState roster entry"));
            }
            ms_from_datetime(&entry.decided_at)?;
        }
        if let Some(policy) = &self.history_policy
            && (policy.seq == 0 || policy.seq > self.roster_seq)
        {
            return Err(Error::Malformed("circleOwnerState history policy"));
        }
        match &self.roster_confirmed {
            Some(c) => {
                if c.seq == 0 || c.seq > self.roster_seq {
                    return Err(Error::Malformed("circleOwnerState confirmation"));
                }
                ms_from_datetime(&c.at)?;
            }
            None if self.roster_seq > 0 => {
                return Err(Error::Malformed("circleOwnerState decided but unconfirmed"));
            }
            None => {}
        }
        ms_from_datetime(&self.updated_at)?;
        Ok(())
    }

    /// Join two copies of the same Circle's state. Commutative, associative
    /// and idempotent: every field takes the maximum of a total order.
    pub fn merge(&self, other: &Self) -> Result<Self> {
        self.validate()?;
        other.validate()?;
        if self.circle_id != other.circle_id {
            return Err(Error::Malformed("circleOwnerState circleId mismatch"));
        }
        if self.space_uri != other.space_uri {
            return Err(Error::Malformed("circleOwnerState spaceUri mismatch"));
        }
        let mut roster = self.roster.clone();
        for (did, theirs) in &other.roster {
            let keep_ours = roster.get(did).is_some_and(|ours| {
                let ours_wins =
                    merge_roster_decision(Some(ours.decision()), Some(theirs.decision()))
                        == Some(ours.decision());
                ours_wins
                    && (ours.decision() != theirs.decision()
                        || ours.decided_at >= theirs.decided_at)
            });
            if !keep_ours {
                roster.insert(did.clone(), theirs.clone());
            }
        }
        Ok(Self {
            payload_version: self.payload_version,
            circle_id: self.circle_id.clone(),
            space_uri: self.space_uri.clone(),
            current_key_version: self.current_key_version.max(other.current_key_version),
            required_key_version: self.required_key_version.max(other.required_key_version),
            roster_seq: self.roster_seq.max(other.roster_seq),
            roster,
            history_policy: merge_history_policy(self.history_policy, other.history_policy),
            roster_confirmed: self
                .roster_confirmed
                .clone()
                .max(other.roster_confirmed.clone()),
            updated_at: newer_datetime(&self.updated_at, &other.updated_at)?,
        })
    }

    /// Whether this state already contains every decision in `earlier`.
    /// A copy that does not is not a successor of it, whatever its version.
    pub fn covers(&self, earlier: &Self) -> bool {
        self.merge(earlier).is_ok_and(|mut joined| {
            joined.updated_at.clone_from(&self.updated_at);
            joined == *self
        })
    }

    pub fn is_confirmed(&self) -> bool {
        self.roster_confirmed.is_some()
    }

    /// The owner's choice; absent means no.
    pub fn new_members_see_history(&self) -> bool {
        self.history_policy
            .is_some_and(|p| p.new_members_see_history)
    }

    pub fn needs_new_version(&self) -> bool {
        self.required_key_version > self.current_key_version
    }

    pub fn is_approved(&self, did: &str) -> bool {
        self.roster
            .get(did)
            .is_some_and(|e| e.state == RosterState::Approved)
    }

    /// The version the next created key must have.
    pub fn next_key_version(&self) -> Result<u64> {
        Ok(next(self.current_key_version)?.max(self.required_key_version))
    }

    /// Owe a version nobody can have created yet. The version already owed is
    /// not enough: another device may have created it for the members of a
    /// moment ago without having recorded that so far.
    fn owe_unused_version(&mut self) -> Result<u64> {
        self.required_key_version = next(self.current_key_version.max(self.required_key_version))?;
        Ok(self.required_key_version)
    }

    /// Step past every key version said to exist, so that the next one is
    /// unused. The claim comes from a server. Without a bound, one absurd
    /// answer would use up every version this Circle could ever have.
    fn pass_claimed_version(&mut self, highest: u64) -> Result<()> {
        if highest > MAX_CLAIMED_KEY_VERSION {
            return Err(Error::Malformed("circle key version out of range"));
        }
        self.current_key_version = self.current_key_version.max(highest);
        Ok(())
    }

    /// [`wrap_decision`] for `did` in this state.
    pub fn wrap_decision(&self, did: &str, key_version: u64, listed: bool) -> WrapDecision {
        wrap_decision(
            self.roster.get(did).map(RosterEntry::decision),
            key_version,
            self.current_key_version,
            listed,
        )
    }

    fn require_confirmed(&self) -> Result<()> {
        if self.is_confirmed() {
            Ok(())
        } else {
            Err(Error::RosterUnconfirmed)
        }
    }

    fn require_member(owner: &str, did: &str) -> Result<()> {
        check_did(did)?;
        if did == owner {
            return Err(Error::Malformed("the owner is not a roster member"));
        }
        Ok(())
    }

    /// Record who is in the Circle, replacing whatever the roster said. Every
    /// account not approved here ends up removed, and a new key version is
    /// always owed: an account listed during an earlier wrap may hold the
    /// current key without being on today's list.
    pub(super) fn confirm(
        &mut self,
        owner: &str,
        answer: &RosterConfirmation,
        now: &str,
    ) -> Result<()> {
        for did in answer.approved.iter().chain(&answer.rejected) {
            Self::require_member(owner, did)?;
        }
        if !answer.approved.is_disjoint(&answer.rejected) {
            return Err(Error::Malformed("account both approved and rejected"));
        }
        let seq = next(self.roster_seq)?;
        self.pass_claimed_version(answer.highest_key_version)?;
        let version = self.owe_unused_version()?;

        let dropped: Vec<String> = self
            .roster
            .iter()
            .filter(|(did, e)| e.state == RosterState::Approved && !answer.approved.contains(*did))
            .map(|(did, _)| did.clone())
            .collect();
        for did in dropped.iter().chain(&answer.rejected) {
            self.decide(did, RosterState::Removed, seq, version, now);
        }
        for did in &answer.approved {
            self.decide(did, RosterState::Approved, seq, version, now);
        }
        for (did, entry) in &mut self.roster {
            if entry.seq == seq {
                let listed = answer.listed.contains(did);
                entry.settled = listed == (entry.state == RosterState::Approved);
            }
        }
        self.history_policy = Some(HistoryPolicy {
            new_members_see_history: answer.new_members_see_history,
            seq,
        });
        self.roster_confirmed = Some(RosterConfirmed {
            seq,
            at: now.to_owned(),
        });
        self.roster_seq = seq;
        Ok(())
    }

    fn decide(&mut self, did: &str, state: RosterState, seq: u64, history_from: u64, now: &str) {
        self.roster.insert(
            did.to_owned(),
            RosterEntry {
                state,
                seq,
                history_from,
                settled: false,
                decided_at: now.to_owned(),
            },
        );
    }

    /// Approve `did`. Someone who was removed before does not get the posts
    /// made while they were out unless `include_missed_posts`. Approving an
    /// approved member changes nothing.
    pub(super) fn approve(
        &mut self,
        owner: &str,
        did: &str,
        include_missed_posts: bool,
        now: &str,
    ) -> Result<(bool, ApprovalPlan)> {
        self.require_confirmed()?;
        Self::require_member(owner, did)?;
        let prior = self.roster.get(did).map(RosterEntry::decision);
        let previously_removed = prior.is_some_and(|d| d.state == RosterState::Removed);
        let changed = !self.is_approved(did);
        if changed {
            let seq = next(self.roster_seq)?;
            let history_from = match prior {
                Some(_) if !include_missed_posts => self.owe_unused_version()?,
                _ if self.new_members_see_history() => 1,
                Some(d) => d.history_from,
                None => self.owe_unused_version()?,
            };
            self.decide(did, RosterState::Approved, seq, history_from, now);
            self.roster_seq = seq;
        }
        let entry = &self.roster[did];
        Ok((
            changed,
            ApprovalPlan {
                history_from: entry.history_from,
                needs_new_version: self.needs_new_version(),
                key_version: self.required_key_version.max(self.current_key_version),
                seq: entry.seq,
                previously_removed,
            },
        ))
    }

    /// Remove `did` for good: only a later [`approve`](Self::approve) restores
    /// access. A new key version is owed if the account was approved. Removing
    /// an account the server re-listed starts its server-side removal again.
    pub(super) fn remove(&mut self, owner: &str, did: &str, now: &str) -> Result<bool> {
        self.require_confirmed()?;
        Self::require_member(owner, did)?;
        let history_from = match self.roster.get(did).map(RosterEntry::decision) {
            Some(d) if d.state == RosterState::Removed && !d.settled => return Ok(false),
            Some(d) => {
                if d.state == RosterState::Approved {
                    self.owe_unused_version()?;
                }
                d.history_from
            }
            None => self.next_key_version()?,
        };
        let seq = next(self.roster_seq)?;
        self.decide(did, RosterState::Removed, seq, history_from, now);
        self.roster_seq = seq;
        Ok(true)
    }

    /// The server-side change for decision `seq` about `did` completed. A
    /// report about an older decision changes nothing.
    pub(super) fn settle(&mut self, did: &str, seq: u64) -> Result<bool> {
        self.require_confirmed()?;
        match self.roster.get_mut(did) {
            Some(e) if e.seq == seq && !e.settled => {
                e.settled = true;
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    pub(super) fn set_history_policy(&mut self, new_members_see_history: bool) -> Result<bool> {
        self.require_confirmed()?;
        if self.new_members_see_history() == new_members_see_history {
            return Ok(false);
        }
        self.roster_seq = next(self.roster_seq)?;
        self.history_policy = Some(HistoryPolicy {
            new_members_see_history,
            seq: self.roster_seq,
        });
        Ok(true)
    }

    /// Record that key version `version` was written and read back.
    pub(super) fn record_key_version(&mut self, version: u64) -> Result<bool> {
        self.require_confirmed()?;
        if version <= self.current_key_version {
            return Ok(false);
        }
        self.current_key_version = version;
        Ok(true)
    }

    /// Owe a new key version above `highest` without a membership change.
    pub(super) fn require_new_version(&mut self, highest: u64) -> Result<bool> {
        self.require_confirmed()?;
        self.pass_claimed_version(highest)?;
        self.owe_unused_version()?;
        Ok(true)
    }
}

#[cfg(test)]
#[path = "circle_roster_tests.rs"]
mod tests;

#[cfg(kani)]
#[path = "circle_roster_proofs.rs"]
mod proofs;
