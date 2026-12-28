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
    /// Because the mailbox may already have been purged (removing the virtual
    /// device records), callers should retry these deletions via
    /// [`Self::retry_failed_share_deletions`] or [`retry_delete_v3_shares`]
    /// using the IDs recorded here.
    pub shares_not_deleted: Vec<([u8; 16], Error)>,
    /// The server did the redaction and purge (mls-ds
    /// `deleteAccountData`); `threads` and `redacted` are then unknown and
    /// left at zero.
    pub server_side: bool,
    /// The remote half failed with this error. Local state was still
    /// cleared: the caller deletes its saved state anyway and retries the
    /// remote half later with [`delete_account_remote_with_shares`] (or
    /// [`delete_account_remote`]), so a user can always delete their account
    /// on this device.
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
/// Preserved for source compatibility with callers that do not pass a
/// [`ShareStore`]; callers that configure version-3 recovery shares should
/// use [`delete_account_remote_with_shares`].
pub async fn delete_account_remote(
    mailbox: &dyn MailboxStore,
    publishers: &[&dyn KeyPublisher],
) -> Result<()> {
    delete_account_remote_with_shares(mailbox, publishers, None).await
}

/// Share-aware remote half of an account deletion, without any client state (a
/// retry after [`Labyrinth::purge_account`] reported
/// [`PurgeReport::remote_pending`]): retract every publisher, delete any
/// version-3 recovery shares when `shares` is supplied (listing virtual device
/// IDs before wiping the mailbox), then call server-side `deleteAccountData`
/// (falling back to `purgeMailbox`). Idempotent.
pub async fn delete_account_remote_with_shares(
    mailbox: &dyn MailboxStore,
    publishers: &[&dyn KeyPublisher],
    shares: Option<&dyn ShareStore>,
) -> Result<()> {
    for p in publishers {
        match p.retract().await {
            Ok(()) | Err(Error::NotSupported(_)) => {}
            Err(e) => return Err(e),
        }
    }
    if let Some(shares) = shares {
        let vids = collect_virtual_device_ids(mailbox).await?;
        let failed = delete_v3_shares(shares, &vids).await;
        if let Some((_, err)) = failed.into_iter().next() {
            return Err(err);
        }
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
    pub async fn purge_account(&mut self) -> Result<PurgeReport> {
        self.outbox.clear();
        self.outbox_rosters.clear();
        self.owner_outbox.clear();
        let out = self.purge_remote().await;
        self.meks.clear();
        self.pins.clear();
        Ok(out.unwrap_or_else(|e| PurgeReport {
            remote_pending: Some(e),
            ..PurgeReport::default()
        }))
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

    async fn purge_remote(&mut self) -> Result<PurgeReport> {
        let not_retracted = self.retract_publishers().await?;
        let shares_not_deleted = self.purge_v3_shares().await?;
        match self.b.mailbox.delete_account_data().await {
            Ok(()) => {
                return Ok(PurgeReport {
                    publishers_not_retracted: not_retracted,
                    shares_not_deleted,
                    server_side: true,
                    ..PurgeReport::default()
                });
            }
            Err(Error::NotSupported(_)) => {}
            Err(e) => return Err(e),
        }
        let threads = self.b.threads.list_threads().await?;
        let mut report = PurgeReport {
            threads: threads.len(),
            ..PurgeReport::default()
        };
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
                Err(e) => return Err(e),
            };
            let ids: BTreeSet<String> = mine
                .iter()
                .flat_map(|b| b.value.items.iter())
                .filter(|i| i.redaction.is_none())
                .map(|i| i.message_id.clone())
                .collect();
            for id in ids {
                let r = Redaction::sign(&self.did, t, &id, self.transport.as_ref());
                report.redacted += self.b.threads.redact_item(t, &id, &r).await?;
            }
        }
        report.publishers_not_retracted = not_retracted;
        report.shares_not_deleted = shares_not_deleted;
        self.b.mailbox.purge_mailbox().await?;
        Ok(report)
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
