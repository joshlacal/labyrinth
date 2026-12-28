//! Compare-and-swap operations on a Circle's owner state.
//!
//! Every operation starts from a fresh read, checks that the copy it was given
//! may be acted on ([`RosterStanding`]), applies one owner decision and writes
//! the result back. `accepted` is always the newest copy the caller has already
//! verified for this Circle on this device, or `None` if it has none.

use std::collections::BTreeSet;

use super::Labyrinth;
use super::circle_roster::{ApprovalPlan, CircleOwnerState, RosterConfirmation};
use super::members::{Audit, AuditSnapshot, audit_epoch_with_snapshot};
use super::owner_state::{CAS_MAX_ATTEMPTS, conflict_backoff_jitter};
use crate::epoch::verify_public;
use crate::{Error, Result};

/// A decrypted owner state and where it came from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedOwnerState {
    pub state: CircleOwnerState,
    pub cid: Option<String>,
    pub cas_version: u64,
    /// The mailbox epoch whose secret sealed it.
    pub epoch: u64,
}

/// Whether a copy of the owner state may authorize a key wrap.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RosterStanding {
    /// Confirmed, current, and a successor of what this device last accepted.
    Current,
    /// The owner has never confirmed a member list for this Circle.
    NoRoster,
    /// Sealed under a mailbox secret that a since removed device still holds,
    /// and not the copy this device already verified. That device could have
    /// written it.
    RetiredSecret,
    /// Lacks decisions this device has already seen.
    Diverged,
}

/// Judge `offered` against the newest copy this device accepted. Anything but
/// [`RosterStanding::Current`] needs the owner to confirm the list again.
/// `secret_retired`: some device that could read `offered.epoch` has lost
/// access to the mailbox since.
fn roster_standing(
    offered: &VerifiedOwnerState,
    secret_retired: bool,
    accepted: Option<&CircleOwnerState>,
) -> RosterStanding {
    if !offered.state.is_confirmed() {
        return RosterStanding::NoRoster;
    }
    if secret_retired && accepted != Some(&offered.state) {
        return RosterStanding::RetiredSecret;
    }
    if accepted.is_some_and(|a| !offered.state.covers(a)) {
        return RosterStanding::Diverged;
    }
    RosterStanding::Current
}

/// What happened to one Circle when its owner state was saved again under a
/// new mailbox secret.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ResealOutcome {
    /// Saved under the current secret, with the given copy now in place.
    Resealed(Box<VerifiedOwnerState>),
    /// Another device already saved it under the current secret.
    AlreadyCurrent,
    /// The stored copy is not the one verified before the secret changed. It
    /// was left alone; the owner must confirm the list again.
    Superseded,
}

impl Labyrinth {
    /// Ids of the Circles the store holds an owner state for. Nothing is
    /// decrypted, so one unreadable record does not hide the others.
    pub async fn list_circle_ids(&mut self) -> Result<Vec<String>> {
        let stored = self.b.mailbox.list_circle_owner_states_versioned().await?;
        Ok(stored.into_iter().map(|(id, ..)| id).collect())
    }

    /// Read, authenticate and judge the owner state of `circle_id`.
    /// `Ok(None)` only if this device has never seen one.
    pub async fn read_circle_roster(
        &mut self,
        circle_id: &str,
        accepted: Option<&CircleOwnerState>,
    ) -> Result<Option<(VerifiedOwnerState, RosterStanding)>> {
        // Learn of a replaced mailbox secret before judging the record.
        self.sync_epochs_for_archive().await?;
        let Some(read) = self.read_circle_owner_state(circle_id).await? else {
            return if accepted.is_some() {
                Err(Error::Malformed("owner state version rollback"))
            } else {
                Ok(None)
            };
        };
        let retired = accepted != Some(&read.state) && self.access_lost_since(read.epoch).await;
        let standing = roster_standing(&read, retired, accepted);
        Ok(Some((read, standing)))
    }

    /// Whether any member of mailbox epochs `epoch..latest` is not a member of
    /// the latest one. Every member of an epoch can derive the secrets of the
    /// epochs before it. Linking another device also starts a new epoch, but
    /// takes access from nobody. Membership that cannot be verified counts as
    /// lost access.
    async fn access_lost_since(&mut self, epoch: u64) -> bool {
        if epoch >= self.latest {
            return false;
        }
        let Ok(snapshot) = AuditSnapshot::load(
            self.b.mailbox.as_ref(),
            self.b.directory.as_ref(),
            &self.did,
            epoch,
            self.latest,
        )
        .await
        else {
            return true;
        };
        let Ok(current) = self
            .verified_epoch_with_snapshot(self.latest, &snapshot)
            .await
        else {
            return true;
        };
        let remaining: BTreeSet<[u8; 32]> = current
            .valid
            .iter()
            .filter(|m| !m.revoked)
            .map(|m| m.record.device_key_pub.0)
            .collect();
        for seq in epoch..self.latest {
            let Ok(audit) = self.verified_epoch_with_snapshot(seq, &snapshot).await else {
                return true;
            };
            // The epoch's own signed member set, including devices that no
            // longer pass today's checks.
            let initial = audit.initial_publics.iter().map(|p| p.device_key_pub.0);
            let added = audit.valid.iter().map(|m| m.record.device_key_pub.0);
            if initial.chain(added).any(|key| !remaining.contains(&key)) {
                return true;
            }
        }
        false
    }

    async fn verified_epoch_with_snapshot(
        &mut self,
        seq: u64,
        snapshot: &AuditSnapshot,
    ) -> Result<Audit> {
        let secret = self.epoch_secret(seq).await?;
        let (_, record) = self.epoch_record(seq).await?;
        verify_public(&secret, &record.public)?;
        record.verify_revocations(&self.did)?;
        let all_revoked = self.all_revoked_keys();
        let audit = audit_epoch_with_snapshot(
            self.b.mailbox.as_ref(),
            &self.did,
            &secret,
            &record,
            record.public.is_genesis(),
            &all_revoked,
            snapshot,
        )
        .await?;
        audit.verify_members_hash(seq, &record.public)?;
        Ok(audit)
    }

    async fn update_circle_roster<T>(
        &mut self,
        circle_id: &str,
        accepted: Option<&CircleOwnerState>,
        apply: impl Fn(&mut CircleOwnerState, &str) -> Result<(bool, T)>,
    ) -> Result<(VerifiedOwnerState, T)> {
        for attempt in 0..CAS_MAX_ATTEMPTS {
            let (mut read, standing) = self
                .read_circle_roster(circle_id, accepted)
                .await?
                .ok_or(Error::RosterUnconfirmed)?;
            if standing != RosterStanding::Current {
                return Err(Error::RosterUnconfirmed);
            }
            let now = self.now();
            let (changed, out) = apply(&mut read.state, &now)?;
            if !changed {
                return Ok((read, out));
            }
            read.state.updated_at = now;
            let expected = read.cid.take();
            match self
                .write_circle_owner_state(&read.state, expected.as_deref())
                .await
            {
                Ok(written) => return Ok((written, out)),
                Err(Error::Conflict) if attempt + 1 < CAS_MAX_ATTEMPTS => {
                    conflict_backoff_jitter();
                }
                Err(err) => return Err(err),
            }
        }
        Err(Error::Conflict)
    }

    /// Record the owner's answer to "who is in this Circle?". This is the one
    /// operation that works without a usable roster, and it always owes a new
    /// key version. Creating a Circle is a confirmation with nothing listed.
    pub async fn confirm_circle_roster(
        &mut self,
        circle_id: &str,
        space_uri: &str,
        answer: &RosterConfirmation,
    ) -> Result<VerifiedOwnerState> {
        let owner = self.did.clone();
        for attempt in 0..CAS_MAX_ATTEMPTS {
            self.sync_epochs_for_archive().await?;
            let read = self.read_circle_owner_state(circle_id).await?;
            let now = self.now();
            let (mut state, cid) = match read {
                Some(read) => (read.state, read.cid),
                None => (
                    CircleOwnerState::without_roster(circle_id, space_uri, &now),
                    None,
                ),
            };
            if state.space_uri != space_uri {
                return Err(Error::Malformed("circleOwnerState spaceUri mismatch"));
            }
            state.confirm(&owner, answer, &now)?;
            state.updated_at = now;
            match self.write_circle_owner_state(&state, cid.as_deref()).await {
                Err(Error::Conflict) if attempt + 1 < CAS_MAX_ATTEMPTS => {
                    conflict_backoff_jitter();
                }
                done => return done,
            }
        }
        Err(Error::Conflict)
    }

    /// Approve `did`; see [`ApprovalPlan`] for what has to happen next.
    pub async fn approve_circle_member(
        &mut self,
        circle_id: &str,
        accepted: Option<&CircleOwnerState>,
        did: &str,
        include_missed_posts: bool,
    ) -> Result<(VerifiedOwnerState, ApprovalPlan)> {
        let owner = self.did.clone();
        self.update_circle_roster(circle_id, accepted, |state, now| {
            state.approve(&owner, did, include_missed_posts, now)
        })
        .await
    }

    /// Remove `did`. Call this before any network call about the Circle.
    pub async fn remove_circle_member(
        &mut self,
        circle_id: &str,
        accepted: Option<&CircleOwnerState>,
        did: &str,
    ) -> Result<VerifiedOwnerState> {
        let owner = self.did.clone();
        self.update_circle_roster(circle_id, accepted, |state, now| {
            Ok((state.remove(&owner, did, now)?, ()))
        })
        .await
        .map(|(read, ())| read)
    }

    /// Record that the server-side change for decision `seq` completed.
    pub async fn settle_circle_member(
        &mut self,
        circle_id: &str,
        accepted: Option<&CircleOwnerState>,
        did: &str,
        seq: u64,
    ) -> Result<VerifiedOwnerState> {
        self.update_circle_roster(circle_id, accepted, |state, _| {
            Ok((state.settle(did, seq)?, ()))
        })
        .await
        .map(|(read, ())| read)
    }

    /// Set whether members added from now on see earlier posts.
    pub async fn set_circle_history_policy(
        &mut self,
        circle_id: &str,
        accepted: Option<&CircleOwnerState>,
        new_members_see_history: bool,
    ) -> Result<VerifiedOwnerState> {
        self.update_circle_roster(circle_id, accepted, |state, _| {
            Ok((state.set_history_policy(new_members_see_history)?, ()))
        })
        .await
        .map(|(read, ())| read)
    }

    /// Record a key version whose record was written and read back.
    pub async fn record_circle_key_version(
        &mut self,
        circle_id: &str,
        accepted: Option<&CircleOwnerState>,
        key_version: u64,
    ) -> Result<VerifiedOwnerState> {
        self.update_circle_roster(circle_id, accepted, |state, _| {
            Ok((state.record_key_version(key_version)?, ()))
        })
        .await
        .map(|(read, ())| read)
    }

    /// Owe a new key version without a membership change, for example after
    /// one of the owner's devices was revoked. `highest_key_version` is the
    /// newest version known to exist, recorded or not: the owner answers a
    /// version nobody recorded by having it replaced.
    pub async fn require_circle_key_version(
        &mut self,
        circle_id: &str,
        accepted: Option<&CircleOwnerState>,
        highest_key_version: u64,
    ) -> Result<VerifiedOwnerState> {
        self.update_circle_roster(circle_id, accepted, |state, _| {
            Ok((state.require_new_version(highest_key_version)?, ()))
        })
        .await
        .map(|(read, ())| read)
    }

    /// Save `verified` again after the mailbox secret changed, so that nothing
    /// sealed under the old secret is accepted for this Circle any more.
    ///
    /// `verified` must have been read before the change. What is written is
    /// always that copy, never what the server holds now.
    pub async fn reseal_circle_owner_state(
        &mut self,
        verified: &VerifiedOwnerState,
    ) -> Result<ResealOutcome> {
        self.sync_epochs_for_archive().await?;
        let circle_id = verified.state.circle_id.clone();
        for attempt in 0..CAS_MAX_ATTEMPTS {
            let Some((epoch, cid, cas_version)) =
                self.stored_circle_owner_state(&circle_id).await?
            else {
                return Err(Error::Malformed("owner state version rollback"));
            };
            if epoch >= self.latest {
                // Only counts once it authenticates under the current secret.
                self.read_circle_owner_state(&circle_id).await?;
                return Ok(ResealOutcome::AlreadyCurrent);
            }
            if cas_version != verified.cas_version || cid != verified.cid {
                return Ok(ResealOutcome::Superseded);
            }
            match self
                .write_circle_owner_state(&verified.state, cid.as_deref())
                .await
            {
                Ok(written) => return Ok(ResealOutcome::Resealed(Box::new(written))),
                Err(Error::Conflict) if attempt + 1 < CAS_MAX_ATTEMPTS => {
                    conflict_backoff_jitter();
                }
                Err(err) => return Err(err),
            }
        }
        Err(Error::Conflict)
    }
}
