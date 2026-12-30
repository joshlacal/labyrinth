//! Owner-mode archiving into this account's mailbox (SPEC §7.1, [CB-22],
//! [CB-37]).

use std::collections::{BTreeMap, HashMap, HashSet};

use zeroize::Zeroizing;

use super::Labyrinth;
use super::read::{
    DecodedOwnerBatch, DecodedSenderBatch, OwnerReadMode, ReadDirectoryCache, ThreadHistory, finish,
};
use crate::message::{
    ArchivedReceipt, ControlSeqMarker, OwnerMessage, seal_owner, seal_owner_attributed,
    seal_owner_committed, seal_owner_control_marker, seal_owner_control_marker_unchecked_for_test,
    seal_owner_tombstone,
};
use crate::padding::padme_len;
use crate::records::{BATCH_BYTE_BUDGET, MAX_BATCH_ITEMS};
use crate::store::{LeaveArchiveReport, TimeRange};
use crate::vault_key_table::{VaultKeyTable, seal_owner_ggm_committed_item, seal_owner_ggm_item};
use crate::{Error, Result};

/// Validated, unsealed owner-mode item buffered until [`Labyrinth::flush_owner`]
/// seals it under the latest synced epoch key.
pub(super) struct PendingOwnerItem {
    message_id: String,
    timestamp: u64,
    payload: PendingOwnerPayload,
}

enum PendingOwnerPayload {
    Plain {
        frame: Zeroizing<Vec<u8>>,
    },
    Attributed {
        sender_did: String,
        frame: Zeroizing<Vec<u8>>,
    },
    Committed {
        frame_nonce: Zeroizing<[u8; 32]>,
        frame: Zeroizing<Vec<u8>>,
        receipt: Box<ArchivedReceipt>,
    },
    ControlMarker {
        marker: Box<ControlSeqMarker>,
        verify: bool,
    },
    Tombstone {
        author: Option<String>,
    },
}

impl PendingOwnerItem {
    pub(super) fn plain(message_id: String, timestamp: u64, frame: &[u8]) -> Self {
        Self {
            message_id,
            timestamp,
            payload: PendingOwnerPayload::Plain {
                frame: Zeroizing::new(frame.to_vec()),
            },
        }
    }

    pub(super) fn attributed(
        message_id: String,
        timestamp: u64,
        sender_did: String,
        frame: &[u8],
    ) -> Self {
        Self {
            message_id,
            timestamp,
            payload: PendingOwnerPayload::Attributed {
                sender_did,
                frame: Zeroizing::new(frame.to_vec()),
            },
        }
    }

    pub(super) fn committed(
        message_id: String,
        timestamp: u64,
        frame_nonce: &[u8; 32],
        frame: &[u8],
        receipt: ArchivedReceipt,
    ) -> Self {
        Self {
            message_id,
            timestamp,
            payload: PendingOwnerPayload::Committed {
                frame_nonce: Zeroizing::new(*frame_nonce),
                frame: Zeroizing::new(frame.to_vec()),
                receipt: Box::new(receipt),
            },
        }
    }

    pub(super) fn control_marker(marker: ControlSeqMarker, verify: bool) -> Self {
        Self {
            message_id: marker.canonical_message_id(),
            timestamp: marker.timestamp_ms(),
            payload: PendingOwnerPayload::ControlMarker {
                marker: Box::new(marker),
                verify,
            },
        }
    }

    pub(super) fn tombstone(message_id: String, timestamp: u64, author: Option<String>) -> Self {
        Self {
            message_id,
            timestamp,
            payload: PendingOwnerPayload::Tombstone { author },
        }
    }

    /// Conservative pre-sealing JSON size estimate for [`BATCH_BYTE_BUDGET`].
    pub(super) fn estimated_json_len(&self) -> usize {
        let (raw_inner, receipt_overhead) = match &self.payload {
            PendingOwnerPayload::Plain { frame } => (1 + frame.len(), 0),
            PendingOwnerPayload::Attributed { sender_did, frame } => {
                (1 + 4 + sender_did.len() + frame.len(), 0)
            }
            PendingOwnerPayload::Committed { frame, .. } => (1 + 32 + frame.len(), 550),
            PendingOwnerPayload::ControlMarker { .. } => (160, 0),
            PendingOwnerPayload::Tombstone { author } => {
                (1 + 4 + author.as_deref().map_or(0, str::len), 0)
            }
        };
        let padded = 4 + padme_len(raw_inner);
        let encrypted_len = padded + 64;
        encrypted_len.div_ceil(3) * 4 + 200 + receipt_overhead
    }

    pub(super) fn seal(
        &self,
        epoch_root: &[u8; 32],
        epoch_seq: u64,
        thread_id: &str,
    ) -> Result<OwnerMessage> {
        match &self.payload {
            PendingOwnerPayload::Plain { frame } => seal_owner(
                epoch_root,
                epoch_seq,
                thread_id,
                &self.message_id,
                self.timestamp,
                frame,
            ),
            PendingOwnerPayload::Attributed { sender_did, frame } => seal_owner_attributed(
                epoch_root,
                epoch_seq,
                thread_id,
                &self.message_id,
                self.timestamp,
                sender_did,
                frame,
            ),
            PendingOwnerPayload::Committed {
                frame_nonce,
                frame,
                receipt,
            } => seal_owner_committed(
                epoch_root,
                epoch_seq,
                thread_id,
                &self.message_id,
                self.timestamp,
                frame_nonce,
                frame,
                receipt,
            ),
            PendingOwnerPayload::ControlMarker {
                marker,
                verify: true,
            } => seal_owner_control_marker(epoch_root, epoch_seq, thread_id, marker),
            PendingOwnerPayload::ControlMarker {
                marker,
                verify: false,
            } => seal_owner_control_marker_unchecked_for_test(
                epoch_root, epoch_seq, thread_id, marker,
            ),
            PendingOwnerPayload::Tombstone { author } => seal_owner_tombstone(
                epoch_root,
                epoch_seq,
                thread_id,
                &self.message_id,
                self.timestamp,
                author.as_deref(),
            ),
        }
    }
}

impl Labyrinth {
    /// Archive a message into my own mailbox in owner mode (cipher version
    /// 5, [CB-37]) under my latest epoch. Buffered like sender batches.
    pub async fn archive_owner(
        &mut self,
        thread_id: &str,
        message_id: &str,
        timestamp: u64,
        frame: &[u8],
    ) -> Result<Option<super::FlushedBatch>> {
        if self.receipt_required(thread_id).await? {
            return Err(Error::ReceiptCommitmentMismatch);
        }
        self.sync_epochs_for_archive().await?;
        self.archive_owner_synced(thread_id, message_id, timestamp, frame)
            .await
    }

    /// Archive a message into my own mailbox in owner mode (`v5`, `[CB-37]`)
    /// with authenticated `sender_did` preserved inside ciphertext (`[CB-22]`
    /// involuntary kick / outbox fallback and local history rescue).
    pub async fn archive_owner_attributed(
        &mut self,
        thread_id: &str,
        message_id: &str,
        timestamp: u64,
        sender_did: &str,
        frame: &[u8],
    ) -> Result<Option<super::FlushedBatch>> {
        if self.receipt_required(thread_id).await? {
            return Err(Error::ReceiptCommitmentMismatch);
        }
        self.sync_epochs_for_archive().await?;
        let item = PendingOwnerItem::attributed(
            message_id.to_owned(),
            timestamp,
            sender_did.to_owned(),
            frame,
        );
        self.queue_owner(thread_id, item).await
    }

    /// Archive an `I13` receipt-committed message into my own mailbox in owner
    /// mode (`v5`, `[CB-37]`), preserving `frame_nonce` inside ciphertext and
    /// attaching `receipt` (`[CB-22]` involuntary kick fallback).
    #[allow(clippy::too_many_arguments)]
    pub async fn archive_owner_committed(
        &mut self,
        thread_id: &str,
        message_id: &str,
        timestamp: u64,
        frame_nonce: &[u8; 32],
        frame: &[u8],
        receipt: &ArchivedReceipt,
    ) -> Result<Option<super::FlushedBatch>> {
        if receipt.signed.payload.conversation_id != thread_id {
            return Err(Error::Malformed("receipt conversation_id mismatch"));
        }
        let (sender_did, sender_device_id) = receipt
            .signed
            .payload
            .split_sender_device()
            .map_err(|_| Error::Malformed("invalid senderDevice in receipt"))?;
        if receipt.original_sender_attestation.sender_did != sender_did
            || receipt.original_sender_attestation.sender_device_id != sender_device_id
        {
            return Err(Error::BadSignature);
        }
        receipt.original_sender_attestation.verify(
            thread_id,
            message_id,
            &receipt.signed.payload.archive_commitment,
        )?;
        labyrinth_protocol::verify_archived_item_commitment(&receipt.signed, frame_nonce, frame)
            .map_err(|_| Error::ReceiptCommitmentMismatch)?;
        self.verify_and_remember_receipt(thread_id, &receipt.signed)
            .await?;
        self.sync_epochs_for_archive().await?;
        let item = PendingOwnerItem::committed(
            message_id.to_owned(),
            timestamp,
            frame_nonce,
            frame,
            receipt.clone(),
        );
        self.queue_owner(thread_id, item).await
    }

    /// Archive a message into my own mailbox in GGM-puncturable owner mode
    /// (`Workstream D §2`), keyed by `(thread_id, bucket_id, slot_index)` inside
    /// `table` so surviving items remain decryptable after a Hard Shred
    /// Compaction Cut while punctured slots become cryptographically uncomputable.
    ///
    /// Flushes immediately so GGM slot commitments cannot become stale across
    /// later epoch rotations or Hard Shred punctures.
    #[allow(clippy::too_many_arguments)]
    pub async fn archive_owner_ggm(
        &mut self,
        thread_id: &str,
        message_id: &str,
        timestamp: u64,
        frame: &[u8],
        bucket_id: u32,
        slot_index: u16,
        table: &VaultKeyTable,
    ) -> Result<Option<super::FlushedBatch>> {
        if self.receipt_required(thread_id).await? {
            return Err(Error::ReceiptCommitmentMismatch);
        }
        self.sync_epochs_for_archive().await?;
        let m = seal_owner_ggm_item(
            table,
            self.latest,
            thread_id,
            bucket_id,
            slot_index,
            message_id,
            timestamp,
            frame,
        )?;
        self.write_owner_batch(thread_id, &[m]).await.map(Some)
    }

    /// Archive an `I13` receipt-committed message into my own mailbox in
    /// GGM-puncturable owner mode (`Workstream D §2`).
    ///
    /// Flushes immediately so GGM slot commitments cannot become stale across
    /// later epoch rotations or Hard Shred punctures.
    #[allow(clippy::too_many_arguments)]
    pub async fn archive_owner_ggm_committed(
        &mut self,
        thread_id: &str,
        message_id: &str,
        timestamp: u64,
        frame_nonce: &[u8; 32],
        frame: &[u8],
        receipt: &ArchivedReceipt,
        bucket_id: u32,
        slot_index: u16,
        table: &VaultKeyTable,
    ) -> Result<Option<super::FlushedBatch>> {
        if receipt.signed.payload.conversation_id != thread_id {
            return Err(Error::Malformed("receipt conversation_id mismatch"));
        }
        let (sender_did, sender_device_id) = receipt
            .signed
            .payload
            .split_sender_device()
            .map_err(|_| Error::Malformed("invalid senderDevice in receipt"))?;
        if receipt.original_sender_attestation.sender_did != sender_did
            || receipt.original_sender_attestation.sender_device_id != sender_device_id
        {
            return Err(Error::BadSignature);
        }
        receipt.original_sender_attestation.verify(
            thread_id,
            message_id,
            &receipt.signed.payload.archive_commitment,
        )?;
        labyrinth_protocol::verify_archived_item_commitment(&receipt.signed, frame_nonce, frame)
            .map_err(|_| Error::ReceiptCommitmentMismatch)?;
        self.verify_and_remember_receipt(thread_id, &receipt.signed)
            .await?;
        self.sync_epochs_for_archive().await?;
        let m = seal_owner_ggm_committed_item(
            table,
            self.latest,
            thread_id,
            bucket_id,
            slot_index,
            message_id,
            timestamp,
            frame_nonce,
            frame,
            receipt,
        )?;
        self.write_owner_batch(thread_id, &[m]).await.map(Some)
    }

    /// Archive one encrypted `I13` control-entry sequence marker (`P2-6`) into
    /// this account's personal mailbox (`ownerBatch`, v5 `KIND_CONTROL_MARKER = 0x04`).
    ///
    /// Validates the marker and verifies its ES256 sequencer receipt before buffering.
    pub async fn archive_owner_control_marker(
        &mut self,
        thread_id: &str,
        marker: &ControlSeqMarker,
    ) -> Result<Option<super::FlushedBatch>> {
        marker.validate(thread_id)?;
        self.verify_and_remember_receipt(thread_id, &marker.sequencer_receipt)
            .await?;
        self.sync_epochs_for_archive().await?;
        let item = PendingOwnerItem::control_marker(marker.clone(), true);
        self.queue_owner(thread_id, item).await
    }

    /// Test-only helper for `P2-6` adversarial owner control-marker tests.
    #[doc(hidden)]
    pub async fn archive_owner_control_marker_unchecked_for_test(
        &mut self,
        thread_id: &str,
        marker: &ControlSeqMarker,
    ) -> Result<Option<super::FlushedBatch>> {
        self.sync_epochs_for_archive().await?;
        let item = PendingOwnerItem::control_marker(marker.clone(), false);
        self.queue_owner(thread_id, item).await
    }

    /// Owner-mode archive after the caller has completed the epoch/revocation
    /// safety check. Kept private so public callers cannot skip it.
    async fn archive_owner_synced(
        &mut self,
        thread_id: &str,
        message_id: &str,
        timestamp: u64,
        frame: &[u8],
    ) -> Result<Option<super::FlushedBatch>> {
        let item = PendingOwnerItem::plain(message_id.to_owned(), timestamp, frame);
        self.queue_owner(thread_id, item).await
    }

    /// Buffers one unsealed owner record, flushing at the batch limits.
    pub(super) async fn queue_owner(
        &mut self,
        thread_id: &str,
        item: PendingOwnerItem,
    ) -> Result<Option<super::FlushedBatch>> {
        let mut flushed = None;
        let pending: usize = self.owner_outbox.get(thread_id).map_or(0, |v| {
            v.iter().map(PendingOwnerItem::estimated_json_len).sum()
        });
        if pending > 0 && pending + item.estimated_json_len() > BATCH_BYTE_BUDGET {
            flushed = self.flush_owner(thread_id).await?;
        }
        let queue = self.owner_outbox.entry(thread_id.to_owned()).or_default();
        queue.push(item);
        if queue.len() >= MAX_BATCH_ITEMS {
            flushed = self.flush_owner(thread_id).await?;
        }
        Ok(flushed)
    }

    /// [CB-22]: before leaving a conversation (and losing read access to
    /// its space), copy every message I can read that is not already in my
    /// owner archive into my mailbox. Returns how many were archived.
    pub async fn rearchive_thread_before_leave(&mut self, thread_id: &str) -> Result<usize> {
        self.rearchive_messages_before_leave_inner(thread_id).await
    }

    /// Periodic / epoch-boundary rollup checkpoint (`CB-45`): archive verified
    /// loaded messages from `thread_id` into `ownerBatch` records in the
    /// personal mailbox Space, idempotent on already-checkpointed `message_id`s.
    /// Returns how many new messages were archived.
    pub async fn checkpoint_thread_to_owner_mailbox(&mut self, thread_id: &str) -> Result<usize> {
        self.sync_epochs_for_archive().await?;

        let mut h = ThreadHistory {
            space_readable: true,
            ..ThreadHistory::default()
        };
        self.seed_store_writer_floors();
        let batches = self.readable_quarantined(
            &mut h,
            self.b
                .threads
                .list_batches_quarantined(thread_id, None, TimeRange::ALL)
                .await,
        )?;
        let owner_batches = self
            .b
            .mailbox
            .list_owner_batches(thread_id, TimeRange::ALL)
            .await?;
        self.sync_store_writer_floors()?;
        let mut decoded_batches: Vec<DecodedSenderBatch> = batches
            .into_iter()
            .map(DecodedSenderBatch::from_stored)
            .collect();
        let mut decoded_owner: Vec<DecodedOwnerBatch> = owner_batches
            .into_iter()
            .map(DecodedOwnerBatch::from_stored)
            .collect();
        let mut dir_cache =
            ReadDirectoryCache::for_thread(self.member_device_bindings.get(thread_id));
        let mut roster_membership = HashMap::new();
        let receipts_required = self
            .compute_receipts_required(
                thread_id,
                &mut decoded_batches,
                &mut decoded_owner,
                &mut dir_cache,
                &mut roster_membership,
            )
            .await?;
        self.open_batches(
            thread_id,
            decoded_batches,
            &|_, _| true,
            None,
            &mut h,
            false,
            receipts_required,
            &mut dir_cache,
            &mut roster_membership,
        )
        .await?;
        let mut owner = ThreadHistory::default();
        let tombstones = self
            .open_owner_batches(
                thread_id,
                decoded_owner,
                &|_, _| true,
                None,
                &mut owner,
                receipts_required,
                &mut dir_cache,
                OwnerReadMode::Full,
            )
            .await?;

        let mut unsent: BTreeMap<(String, String), u64> = BTreeMap::new();
        for m in &owner.messages {
            let Some(sender) = m.sender.as_deref() else {
                continue;
            };
            let redacted = h
                .redacted
                .iter()
                .any(|r| r.message_id == m.message_id && r.sender == sender);
            let tombstoned = tombstones.iter().any(|(id, author)| {
                *id == m.message_id && author.as_deref().is_none_or(|a| a == sender)
            });
            if redacted && !tombstoned {
                unsent
                    .entry((m.message_id.clone(), sender.to_owned()))
                    .or_insert(m.timestamp);
            }
        }
        let mut checkpointed_ids: HashSet<String> = owner
            .messages
            .iter()
            .map(|m| m.message_id.clone())
            .collect();
        let mut checkpointed_control_seqs: HashSet<u64> =
            owner.control_markers.iter().map(|c| c.marker.seq).collect();
        h.messages.append(&mut owner.messages);
        h.control_markers.append(&mut owner.control_markers);
        finish(&mut h, &tombstones);

        for ((message_id, sender), timestamp) in &unsent {
            let tombstone =
                PendingOwnerItem::tombstone(message_id.clone(), *timestamp, Some(sender.clone()));
            self.queue_owner(thread_id, tombstone).await?;
        }
        let mut n = 0;
        for m in h.messages {
            if !checkpointed_ids.insert(m.message_id.clone()) {
                continue;
            }
            let pending = match (&m.archived_receipt, &m.frame_nonce, m.sender.as_deref()) {
                (Some(receipt), Some(frame_nonce), _) => PendingOwnerItem::committed(
                    m.message_id,
                    m.timestamp,
                    frame_nonce,
                    &m.frame,
                    receipt.clone(),
                ),
                (_, _, Some(author)) if author.starts_with("did:") => PendingOwnerItem::attributed(
                    m.message_id,
                    m.timestamp,
                    author.to_owned(),
                    &m.frame,
                ),
                _ => PendingOwnerItem::plain(m.message_id, m.timestamp, &m.frame),
            };
            self.queue_owner(thread_id, pending).await?;
            n += 1;
        }
        for cm in h.control_markers {
            if !checkpointed_control_seqs.insert(cm.marker.seq) {
                continue;
            }
            let pending = PendingOwnerItem::control_marker(cm.marker, true);
            self.queue_owner(thread_id, pending).await?;
        }
        self.flush_owner(thread_id).await?;
        Ok(n)
    }

    /// `Gate 5`: before leaving a conversation Space, flush pending writes,
    /// re-archive all readable messages (preserving `I13` committed frames
    /// and sequencer receipts) and own encrypted attachments into the
    /// personal mailbox Space. Nothing in the conversation Space is deleted:
    /// my batches, MEKs and attachment manifests may be the only copy the
    /// remaining members can restore from (a witness flush may never have
    /// run).
    pub async fn rearchive_before_leave(&mut self, thread_id: &str) -> Result<LeaveArchiveReport> {
        self.flush_thread(thread_id).await?;
        let messages_archived = self
            .rearchive_messages_before_leave_inner(thread_id)
            .await?;

        let mut attachments_archived = 0;
        let mut rearchived_blob_cids = Vec::new();
        let own_manifests = self
            .b
            .threads
            .list_own_attachment_manifests(thread_id)
            .await?;
        for (rkey, manifest) in own_manifests {
            let (_, meta) = manifest.to_meta()?;
            let ciphertext = self
                .b
                .threads
                .get_attachment_verified(thread_id, &self.did, &rkey)
                .await?;
            let new_cid = self
                .b
                .mailbox
                .upload_and_commit_owner_attachment(&rkey, &ciphertext, &meta, &manifest.created_at)
                .await?;
            rearchived_blob_cids.push(new_cid);
            attachments_archived += 1;
        }

        Ok(LeaveArchiveReport {
            messages_archived,
            attachments_archived,
            rearchived_blob_cids,
        })
    }

    async fn rearchive_messages_before_leave_inner(&mut self, thread_id: &str) -> Result<usize> {
        self.sync_epochs_for_archive().await?;

        // The same acceptance as reading: redactions, tombstones and ruling 3
        // decide what survives; only those copies are re-archived.
        let mut h = ThreadHistory {
            space_readable: true,
            ..ThreadHistory::default()
        };
        self.seed_store_writer_floors();
        let batches = self.readable_quarantined(
            &mut h,
            self.b
                .threads
                .list_batches_quarantined(thread_id, None, TimeRange::ALL)
                .await,
        )?;
        let owner_batches = self
            .b
            .mailbox
            .list_owner_batches(thread_id, TimeRange::ALL)
            .await?;
        self.sync_store_writer_floors()?;
        let mut decoded_batches: Vec<DecodedSenderBatch> = batches
            .into_iter()
            .map(DecodedSenderBatch::from_stored)
            .collect();
        let mut decoded_owner: Vec<DecodedOwnerBatch> = owner_batches
            .into_iter()
            .map(DecodedOwnerBatch::from_stored)
            .collect();
        let mut dir_cache =
            ReadDirectoryCache::for_thread(self.member_device_bindings.get(thread_id));
        let mut roster_membership = HashMap::new();
        let receipts_required = self
            .compute_receipts_required(
                thread_id,
                &mut decoded_batches,
                &mut decoded_owner,
                &mut dir_cache,
                &mut roster_membership,
            )
            .await?;
        self.open_batches(
            thread_id,
            decoded_batches,
            &|_, _| true,
            None,
            &mut h,
            false,
            receipts_required,
            &mut dir_cache,
            &mut roster_membership,
        )
        .await?;
        let mut owner = ThreadHistory::default();
        let tombstones = self
            .open_owner_batches(
                thread_id,
                decoded_owner,
                &|_, _| true,
                None,
                &mut owner,
                receipts_required,
                &mut dir_cache,
                OwnerReadMode::Full,
            )
            .await?;
        // A verified author redaction in the Space hides my earlier owner
        // copies only while I can read the Space. After leaving, only my
        // mailbox remains, so those copies need their own tombstones.
        let mut unsent: BTreeMap<(String, String), u64> = BTreeMap::new();
        for m in &owner.messages {
            let Some(sender) = m.sender.as_deref() else {
                continue;
            };
            let redacted = h
                .redacted
                .iter()
                .any(|r| r.message_id == m.message_id && r.sender == sender);
            let tombstoned = tombstones.iter().any(|(id, author)| {
                *id == m.message_id && author.as_deref().is_none_or(|a| a == sender)
            });
            if redacted && !tombstoned {
                unsent
                    .entry((m.message_id.clone(), sender.to_owned()))
                    .or_insert(m.timestamp);
            }
        }
        type CopyIdentity = (
            String,
            Vec<u8>,
            Option<String>,
            Option<[u8; 32]>,
            Option<crate::message::ArchivedReceipt>,
        );
        let copy_identity = |m: &super::read::LoadedMessage| -> CopyIdentity {
            (
                m.message_id.clone(),
                m.frame.clone(),
                m.sender.clone(),
                m.frame_nonce,
                m.archived_receipt.clone(),
            )
        };
        let mut archived: HashSet<CopyIdentity> =
            owner.messages.iter().map(copy_identity).collect();
        let mut archived_control_seqs: HashSet<u64> =
            owner.control_markers.iter().map(|c| c.marker.seq).collect();
        h.messages.append(&mut owner.messages);
        h.control_markers.append(&mut owner.control_markers);
        finish(&mut h, &tombstones);

        for ((message_id, sender), timestamp) in &unsent {
            let tombstone =
                PendingOwnerItem::tombstone(message_id.clone(), *timestamp, Some(sender.clone()));
            self.queue_owner(thread_id, tombstone).await?;
        }
        let mut n = 0;
        for m in h.messages {
            let key = copy_identity(&m);
            if archived.contains(&key) {
                continue;
            }
            let pending = match (&m.archived_receipt, &m.frame_nonce, m.sender.as_deref()) {
                (Some(receipt), Some(frame_nonce), _) => PendingOwnerItem::committed(
                    m.message_id,
                    m.timestamp,
                    frame_nonce,
                    &m.frame,
                    receipt.clone(),
                ),
                (_, _, Some(author)) if author.starts_with("did:") => PendingOwnerItem::attributed(
                    m.message_id,
                    m.timestamp,
                    author.to_owned(),
                    &m.frame,
                ),
                _ => PendingOwnerItem::plain(m.message_id, m.timestamp, &m.frame),
            };
            self.queue_owner(thread_id, pending).await?;
            archived.insert(key);
            n += 1;
        }
        for cm in h.control_markers {
            if !archived_control_seqs.insert(cm.marker.seq) {
                continue;
            }
            let pending = PendingOwnerItem::control_marker(cm.marker, true);
            self.queue_owner(thread_id, pending).await?;
        }
        self.flush_owner(thread_id).await?;
        Ok(n)
    }
}
