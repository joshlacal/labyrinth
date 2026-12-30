//! Deleting history ([CB-38]; see [`crate::deletion`] for the model).

use std::collections::BTreeSet;

use super::Labyrinth;
use crate::deletion::Redaction;
use crate::epoch::EpochKeys as _;
use crate::message::seal_owner_tombstone;
use crate::recovery_share::ShareStore;
use crate::store::{KeyPublisher, MailboxStore, TimeRange};
use crate::{Error, Result};

/// What [`Labyrinth::purge_account`] did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PurgeReport {
    /// Threads this account had history in.
    pub threads: usize,
    /// Authored items redacted.
    pub redacted: usize,
    /// Threads whose space refused this account (left a Space): their
    /// authored items could not be redacted by the client.
    pub unreachable_threads: Vec<String>,
    /// Extra key publishers that cannot retract yet
    /// ([`Error::NotSupported`]); their published epochs remain.
    pub publishers_not_retracted: usize,
    /// Version-3 recovery shares whose deletion from [`ShareStore`] failed,
    /// recorded as `(vdevice_id, error)`.
    ///
    /// Preserved on every return path of [`Labyrinth::purge_account`],
    /// including when mailbox or thread cleanup also fails. Whenever this
    /// list is non-empty, [`Self::remote_pending`] is also set so callers
    /// that key retries on `remote_pending.is_some()` always schedule a retry.
    ///
    /// Because the mailbox may already have been purged (removing the virtual
    /// device records), consumers that configure V3 recovery shares MUST
    /// durably persist [`Self::pending_share_deletions`] alongside
    /// `remote_pending` and replay them via
    /// [`delete_account_remote_with_shares`] (or
    /// [`Self::retry_failed_share_deletions`] / [`retry_delete_v3_shares`]
    /// when only shares remain).
    pub shares_not_deleted: Vec<([u8; 16], Error)>,
    /// The server did the redaction and purge (mls-ds
    /// `deleteAccountData`); `threads` and `redacted` are then unknown and
    /// left at zero.
    pub server_side: bool,
    /// The remote half failed with this error (including when mailbox
    /// deletion succeeded but one or more version-3 recovery shares in
    /// [`Self::shares_not_deleted`] failed to delete). Local state was still
    /// cleared: the caller deletes its saved state anyway and retries the
    /// remote half later with [`delete_account_remote_with_shares`] (passing
    /// any persisted [`Self::pending_share_deletions`]), or
    /// [`delete_account_remote`] only when no [`ShareStore`] is configured,
    /// so a user can always delete their account on this device.
    pub remote_pending: Option<Error>,
}

impl PurgeReport {
    /// Virtual device IDs of version-3 recovery shares whose deletion failed
    /// during [`Labyrinth::purge_account`].
    pub fn pending_share_deletions(&self) -> Vec<[u8; 16]> {
        self.shares_not_deleted
            .iter()
            .map(|(vid, _)| *vid)
            .collect()
    }

    /// Retries deleting every version-3 recovery share currently listed in
    /// [`Self::shares_not_deleted`] directly against `shares`, without
    /// querying the mailbox (which may already have been purged).
    ///
    /// Updates [`Self::shares_not_deleted`] in place with any shares that
    /// still failed, returning `Ok(())` when all pending share deletions
    /// succeeded or the first remaining error otherwise. Idempotent.
    pub async fn retry_failed_share_deletions(&mut self, shares: &dyn ShareStore) -> Result<()> {
        let vids = self.pending_share_deletions();
        self.shares_not_deleted = delete_v3_shares(shares, &vids).await;
        if let Some((_, err)) = self.shares_not_deleted.first() {
            return Err(err.clone());
        }
        Ok(())
    }
}

/// Collects every 16-byte virtual device ID currently stored in `mailbox`.
///
/// Must be called before `delete_account_data` or `purge_mailbox` removes the
/// virtual device records from the mailbox.
async fn collect_virtual_device_ids(mailbox: &dyn MailboxStore) -> Result<Vec<[u8; 16]>> {
    let bundles = mailbox.list_virtual_devices().await?;
    Ok(bundles
        .into_iter()
        .filter_map(|bundle| <[u8; 16]>::try_from(bundle.vdevice_id.0.as_slice()).ok())
        .collect())
}

/// Deletes every version-3 recovery share in `vids` from `shares`, returning
/// any `(vdevice_id, error)` pairs that failed instead of ignoring them.
async fn delete_v3_shares(shares: &dyn ShareStore, vids: &[[u8; 16]]) -> Vec<([u8; 16], Error)> {
    let mut failed = Vec::new();
    for vid in vids {
        if let Err(err) = shares.delete_share(vid).await {
            failed.push((*vid, err));
        }
    }
    failed
}

/// Retries deleting version-3 recovery shares for `vdevice_ids` directly
/// against `shares`, returning any `(vdevice_id, error)` pairs that still
/// failed.
///
/// Unlike [`delete_account_remote_with_shares`], this does not read virtual
/// device IDs from the mailbox, so it can complete share cleanup after a
/// [`Labyrinth::purge_account`] call whose mailbox purge already succeeded
/// while share deletion failed (using IDs from
/// [`PurgeReport::pending_share_deletions`]). Idempotent.
pub async fn retry_delete_v3_shares(
    shares: &dyn ShareStore,
    vdevice_ids: &[[u8; 16]],
) -> Vec<([u8; 16], Error)> {
    delete_v3_shares(shares, vdevice_ids).await
}

/// The remote half of an account deletion, without any client state (a
/// retry after [`Labyrinth::purge_account`] reported
/// [`PurgeReport::remote_pending`]): retract every publisher, then call
/// server-side `deleteAccountData` (falling back to `purgeMailbox`).
/// Idempotent.
///
/// **Legacy compatibility wrapper only:** this function does **not** delete
/// version-3 recovery shares (neither from the mailbox nor from persisted
/// [`PurgeReport::pending_share_deletions`]). Calling it on an account with
/// V3 recovery shares after a failed share deletion will return `Ok(())` once
/// the mailbox is empty without deleting the orphaned shares. Consumers that
/// configure a [`ShareStore`] MUST persist
/// [`PurgeReport::pending_share_deletions`] alongside `remote_pending` and
/// call [`delete_account_remote_with_shares`] instead.
pub async fn delete_account_remote(
    mailbox: &dyn MailboxStore,
    publishers: &[&dyn KeyPublisher],
) -> Result<()> {
    delete_account_remote_with_shares(mailbox, publishers, None, &[]).await
}

/// Share-aware remote half of an account deletion, without any client state (a
/// retry after [`Labyrinth::purge_account`] reported
/// [`PurgeReport::remote_pending`] or [`PurgeReport::shares_not_deleted`]):
/// retract every publisher, delete every version-3 recovery share discovered
/// from `mailbox` unioned with `pending_share_ids` (before wiping the
/// mailbox), then call server-side `deleteAccountData` (falling back to
/// `purgeMailbox`). Idempotent.
///
/// Passing persisted `pending_share_ids` from
/// [`PurgeReport::pending_share_deletions`] allows a single retry path to
/// finish cleanup after both simultaneous mailbox+share failures and process
/// restarts where the mailbox records were already purged. Persisted
/// `pending_share_ids` are retried independently of mailbox virtual-device
/// discovery:
/// - If `mailbox.list_virtual_devices()` returns `Err(Error::NotFound("space"))`
///   (confirmed absence of the mailbox Space), `pending_share_ids` are still
///   deleted against `shares`, and `delete_account_data` / `purge_mailbox`
///   still executes (propagating any error rather than treating a missing
///   Space alone as proof that every remote operation completed).
/// - If `mailbox.list_virtual_devices()` fails with any other (transient)
///   error, `pending_share_ids` are still retried against `shares`, and the
///   function returns an error without wiping the mailbox so undiscovered
///   virtual devices and pending work are preserved for the next retry.
/// - Returns [`Error::RecoveryShareUnavailable`] if `shares` is `None` while
///   `pending_share_ids` is non-empty, preventing silent loss of pending share
///   deletions.
///
/// # Consumer rollout checklist
///
/// Before enabling version-3 recovery shares, consumers (such as `catbird-mls`)
/// should update their account-deletion retry flow to:
/// 1. Persist both `report.remote_pending.is_some()` and
///    `report.pending_share_deletions()` (`Vec<[u8; 16]>`) durably when
///    [`Labyrinth::purge_account`] returns.
/// 2. Replay pending purges (including across restarts) with
///    `delete_account_remote_with_shares(&mailbox, &publishers, shares.as_deref(), &pending_share_ids)`
///    instead of [`delete_account_remote`].
/// 3. Clear the persisted pending-purge flag and `pending_share_ids` only
///    after `delete_account_remote_with_shares` returns `Ok(())`.
pub async fn delete_account_remote_with_shares(
    mailbox: &dyn MailboxStore,
    publishers: &[&dyn KeyPublisher],
    shares: Option<&dyn ShareStore>,
    pending_share_ids: &[[u8; 16]],
) -> Result<()> {
    for p in publishers {
        match p.retract().await {
            Ok(()) | Err(Error::NotSupported(_)) => {}
            Err(e) => return Err(e),
        }
    }
    if let Some(shares) = shares {
        let (discovered, listing_err) = match collect_virtual_device_ids(mailbox).await {
            Ok(ids) => (ids, None),
            Err(Error::NotFound("space")) => (Vec::new(), None),
            Err(err) => (Vec::new(), Some(err)),
        };
        let mut vids: BTreeSet<[u8; 16]> = discovered.into_iter().collect();
        vids.extend(pending_share_ids.iter().copied());
        let vids: Vec<[u8; 16]> = vids.into_iter().collect();
        let failed = delete_v3_shares(shares, &vids).await;
        if let Some((_, err)) = failed.into_iter().next() {
            return Err(err);
        }
        if let Some(err) = listing_err {
            return Err(err);
        }
    } else if !pending_share_ids.is_empty() {
        return Err(Error::RecoveryShareUnavailable);
    }
    match mailbox.delete_account_data().await {
        Ok(()) => Ok(()),
        Err(Error::NotSupported(_)) => mailbox.purge_mailbox().await,
        Err(e) => Err(e),
    }
}

impl Labyrinth {
    /// Delete for me: hide `message_id` (sent at `timestamp`) of
    /// `thread_id` on every device of this account, through an encrypted
    /// owner-mode tombstone.
    ///
    /// Writes an owner tombstone only and does not delete any media or
    /// attachment blobs. `blob_ids` is ignored and retained only for source
    /// compatibility; prefer [`Self::delete_for_me_tombstone`].
    pub async fn delete_for_me(
        &mut self,
        thread_id: &str,
        message_id: &str,
        timestamp: u64,
        author: Option<&str>,
        blob_ids: &[&str],
    ) -> Result<()> {
        let _ = blob_ids;
        self.delete_for_me_tombstone(thread_id, message_id, timestamp, author)
            .await
    }

    /// Delete for me: hide `message_id` (sent at `timestamp`) of
    /// `thread_id` on every device of this account, through an encrypted
    /// owner-mode tombstone.
    ///
    /// Writes an owner tombstone only and does not delete any media or
    /// attachment blobs.
    pub async fn delete_for_me_tombstone(
        &mut self,
        thread_id: &str,
        message_id: &str,
        timestamp: u64,
        author: Option<&str>,
    ) -> Result<()> {
        self.sync_epochs_for_archive().await?;
        let e = self.epoch_secret(self.latest).await?;
        let t = seal_owner_tombstone(e.root(), e.seq, thread_id, message_id, timestamp, author)?;
        self.queue_owner(thread_id, t).await?;
        self.flush_owner(thread_id).await?;
        Ok(())
    }

    /// Unsend: durably publish an author-signed redaction, then remove any
    /// matching unflushed ciphertext from the local sender queue.
    pub async fn unsend(&mut self, thread_id: &str, message_id: &str) -> Result<usize> {
        let pending: Vec<_> = self
            .outbox
            .get(thread_id)
            .into_iter()
            .flatten()
            .filter(|m| m.message_id == message_id)
            .cloned()
            .collect();
        let mut redaction =
            Redaction::sign(&self.did, thread_id, message_id, self.transport.as_ref());
        redaction.redacted_at = Some(self.now());

        let stored = self
            .b
            .threads
            .redact_item(thread_id, message_id, &redaction)
            .await?;

        if !pending.is_empty()
            && let Some(q) = self.outbox.get_mut(thread_id)
        {
            q.retain(|m| m.message_id != message_id);
            if q.is_empty() {
                self.outbox_rosters.remove(thread_id);
            }
        }
        Ok(stored + pending.len())
    }

    /// Account deletion, client-orchestrated.
    ///
    /// Clears local state unconditionally and returns a [`PurgeReport`] that
    /// preserves [`PurgeReport::shares_not_deleted`] on every return path and
    /// sets [`PurgeReport::remote_pending`] whenever any remote step
    /// (publisher retraction, V3 share deletion, thread redaction, or mailbox
    /// deletion) failed.
    pub async fn purge_account(&mut self) -> Result<PurgeReport> {
        self.outbox.clear();
        self.outbox_rosters.clear();
        self.owner_outbox.clear();
        let report = self.purge_remote().await;
        self.meks.clear();
        self.pending_mek_checkpoint = false;
        self.pins.clear();
        Ok(report)
    }

    /// Lists virtual device IDs before mailbox deletion and deletes each
    /// version-3 recovery share from `self.shares`, returning any failures.
    async fn purge_v3_shares(&self) -> Result<Vec<([u8; 16], Error)>> {
        let Some(shares) = &self.shares else {
            return Ok(Vec::new());
        };
        let vids = collect_virtual_device_ids(self.b.mailbox.as_ref()).await?;
        Ok(delete_v3_shares(shares.store.as_ref(), &vids).await)
    }

    async fn purge_remote(&mut self) -> PurgeReport {
        let mut report = PurgeReport::default();

        match self.retract_publishers().await {
            Ok(not_retracted) => report.publishers_not_retracted = not_retracted,
            Err(e) => {
                report.remote_pending = Some(e);
                return report;
            }
        }

        match self.purge_v3_shares().await {
            Ok(shares_not_deleted) => report.shares_not_deleted = shares_not_deleted,
            Err(e) => {
                report.remote_pending = Some(e);
                return report;
            }
        }

        match self.b.mailbox.delete_account_data().await {
            Ok(()) => {
                report.server_side = true;
                if let Some((_, err)) = report.shares_not_deleted.first() {
                    report.remote_pending = Some(err.clone());
                }
                return report;
            }
            Err(Error::NotSupported(_)) => {}
            Err(e) => {
                report.remote_pending = Some(e);
                return report;
            }
        }

        let threads = match self.b.threads.list_threads().await {
            Ok(threads) => threads,
            Err(e) => {
                report.remote_pending = Some(e);
                return report;
            }
        };
        report.threads = threads.len();

        for t in &threads {
            let mine = match self
                .b
                .threads
                .list_batches(t, Some(&self.did), TimeRange::ALL)
                .await
            {
                Ok(b) => b,
                Err(Error::Forbidden) => {
                    report.unreachable_threads.push(t.clone());
                    continue;
                }
                Err(e) => {
                    report.remote_pending = Some(e);
                    return report;
                }
            };
            let ids: BTreeSet<String> = mine
                .iter()
                .flat_map(|b| b.value.items.iter())
                .filter(|i| i.redaction.is_none())
                .map(|i| i.message_id.clone())
                .collect();
            for id in ids {
                let r = Redaction::sign(&self.did, t, &id, self.transport.as_ref());
                match self.b.threads.redact_item(t, &id, &r).await {
                    Ok(n) => report.redacted += n,
                    Err(e) => {
                        report.remote_pending = Some(e);
                        return report;
                    }
                }
            }
        }

        if let Err(e) = self.b.mailbox.purge_mailbox().await {
            report.remote_pending = Some(e);
            return report;
        }
        if let Some((_, err)) = report.shares_not_deleted.first() {
            report.remote_pending = Some(err.clone());
        }
        report
    }

    /// Retracts every extra publisher; returns how many cannot.
    async fn retract_publishers(&self) -> Result<usize> {
        let mut not_retracted = 0;
        for p in &self.b.publishers {
            match p.retract().await {
                Ok(()) => {}
                Err(Error::NotSupported(_)) => not_retracted += 1,
                Err(e) => return Err(e),
            }
        }
        Ok(not_retracted)
    }
}
