//! Sender path: MEK reuse or minting, sealing, batching (SPEC §7.2–7.3,
//! [CB-15], [CB-16], [CB-20]).

use std::collections::{BTreeSet, HashMap, HashSet};

use super::Labyrinth;
use crate::async_util::{DEFAULT_CONCURRENCY, join2, map_bounded_all};
use crate::mailbox::EpochPublic;
use crate::mek::{self, Mek, MekRecord};
use crate::message::{
    ArchivedReceipt, ControlSeqMarker, MlsTranscriptBinding, seal_sender, seal_sender_committed,
    seal_sender_control_marker, seal_sender_control_marker_unchecked_for_test,
    seal_sender_mls_bound,
};
use crate::records::defs::SealedMessageDef;
use crate::records::{BATCH_BYTE_BUDGET, Batch, MAX_BATCH_ITEMS, MekDistribution, OwnerBatch};
use crate::store::{ChatDeviceKey, MailboxDirectory};
use crate::{Error, Result};

/// Maximum lifetime of cached peer directory lookups within a single batching
/// session before requiring a fresh directory check.
const FLUSH_DIRECTORY_CACHE_TTL_MS: u64 = 30_000;

/// Maximum attempts for batch and MEK writes on transient multi-device Space
/// repository write contention (`409 ConcurrentWrite` → [`Error::Conflict`]).
const FLUSH_CONFLICT_MAX_ATTEMPTS: usize = 4;

/// Bounded per-batch directory cache so queuing `M` messages for `N` peers
/// performs `O(N)` directory checks rather than `O(M * N)`, while `flush`
/// always re-validates once per peer against the live directory.
#[derive(Clone, Debug, Default)]
pub(super) struct FlushDirectoryCache {
    created_at_ms: Option<u64>,
    own_epoch_seq: Option<u64>,
    peers: HashMap<String, EpochPublic>,
}

impl FlushDirectoryCache {
    pub(super) fn clear(&mut self) {
        self.created_at_ms = None;
        self.own_epoch_seq = None;
        self.peers.clear();
    }

    fn is_fresh(&self, now_ms: u64, own_seq: u64) -> bool {
        self.own_epoch_seq == Some(own_seq)
            && self.created_at_ms.is_some_and(|created| {
                now_ms >= created && now_ms - created <= FLUSH_DIRECTORY_CACHE_TTL_MS
            })
    }

    fn has_fresh_own(&self, now_ms: u64, own_seq: u64) -> bool {
        self.is_fresh(now_ms, own_seq)
    }

    fn touch_own(&mut self, now_ms: u64, own_seq: u64) {
        if !self.is_fresh(now_ms, own_seq) {
            self.peers.clear();
            self.created_at_ms = Some(now_ms);
            self.own_epoch_seq = Some(own_seq);
        }
    }

    fn get_peer(&self, now_ms: u64, own_seq: u64, did: &str) -> Option<EpochPublic> {
        if self.is_fresh(now_ms, own_seq) {
            self.peers.get(did).cloned()
        } else {
            None
        }
    }

    fn insert_peer(&mut self, now_ms: u64, own_seq: u64, did: String, epoch: EpochPublic) {
        self.touch_own(now_ms, own_seq);
        self.peers.insert(did, epoch);
    }
}

struct FetchedPeer {
    did: String,
    epoch_res: Result<Option<EpochPublic>>,
    keys_res: Result<Vec<ChatDeviceKey>>,
}

async fn fetch_peers_bounded(
    dir: &dyn MailboxDirectory,
    dids: Vec<String>,
    concurrency: usize,
) -> Vec<FetchedPeer> {
    map_bounded_all(dids, concurrency, |did| async move {
        let (epoch_res, keys_res) = join2(dir.latest(&did), dir.device_transport_keys(&did)).await;
        FetchedPeer {
            did,
            epoch_res,
            keys_res,
        }
    })
    .await
}

/// A batch record written to a store.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FlushedBatch {
    pub thread_id: String,
    pub rkey: String,
    pub count: usize,
    /// True for an `ownerBatch` in the personal mailbox, false for a
    /// sender `batch` in the conversation space.
    pub owner: bool,
}

/// Which outbox lane a flush result or failure belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum OutboxLane {
    /// Conversation Space sender batch (`outbox`).
    Sender,
    /// Personal mailbox owner batch (`owner_outbox`).
    Owner,
}

/// Classification of a per-thread flush failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FlushFailureKind {
    /// Cryptographic, attestation, pinning, or integrity verification failure
    /// (such as [`Error::Unattested`], [`Error::BadSignature`],
    /// [`Error::EpochRollback`], [`Error::DirectoryFork`],
    /// [`Error::WriterRollback`], [`Error::WrongEpoch`], or
    /// [`Error::RosterMismatch`]). Callers must surface or quarantine these
    /// rather than blindly retrying them as transient transport errors.
    Verification,
    /// Persistent operational, quota, or policy failure (such as
    /// [`Error::RecoveryShareLimitReached`],
    /// [`Error::RecoveryTombstoneLimitReached`],
    /// [`Error::StorageLimitExceeded`], [`Error::HostStorageFull`],
    /// [`Error::Forbidden`], or [`Error::NotSupported`]) that will not
    /// self-heal on an automatic timed retry and requires caller or operator
    /// intervention.
    NonRetryable,
    /// Transient or operational failure (such as [`Error::Backend`],
    /// [`Error::Conflict`], [`Error::DirectoryIncomplete`], or
    /// [`Error::RecoveryShareRateLimited`]) that may succeed on a subsequent
    /// timed flush attempt.
    Retryable,
}

/// A single per-thread, per-lane flush failure recorded in [`FlushReport`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ThreadFlushFailure {
    pub thread_id: String,
    pub lane: OutboxLane,
    pub kind: FlushFailureKind,
    pub error: Error,
}

/// Structured, deterministic outcome of [`Labyrinth::flush_report`] or
/// [`Labyrinth::flush_thread_report`].
///
/// Preserves every [`FlushedBatch`] receipt that succeeded even when other
/// threads fail, records results in deterministic sorted `(lane, thread_id)`
/// order (sender batches in sorted `thread_id` order, then owner batches in
/// sorted `thread_id` order), and separates [`Self::verification_errors`],
/// [`Self::non_retryable_errors`], and [`Self::retryable_errors`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FlushReport {
    /// Every batch that was durably written, in deterministic sorted
    /// `(lane, thread_id)` order.
    pub flushed: Vec<FlushedBatch>,
    /// Verification/trust failures, in deterministic sorted
    /// `(lane, thread_id)` order.
    pub verification_errors: Vec<ThreadFlushFailure>,
    /// Persistent non-retryable operational, quota, or policy failures, in
    /// deterministic sorted `(lane, thread_id)` order. Callers must not treat
    /// these as automatic timed retries.
    pub non_retryable_errors: Vec<ThreadFlushFailure>,
    /// Transient retryable failures, in deterministic sorted
    /// `(lane, thread_id)` order.
    pub retryable_errors: Vec<ThreadFlushFailure>,
}

impl FlushReport {
    /// True if every attempted thread/lane flushed without error.
    pub fn is_ok(&self) -> bool {
        self.verification_errors.is_empty()
            && self.non_retryable_errors.is_empty()
            && self.retryable_errors.is_empty()
    }

    /// True if at least one verification/trust failure occurred.
    pub fn has_verification_errors(&self) -> bool {
        !self.verification_errors.is_empty()
    }

    /// True if at least one persistent non-retryable failure occurred.
    pub fn has_non_retryable_errors(&self) -> bool {
        !self.non_retryable_errors.is_empty()
    }

    /// True if at least one transient retryable failure occurred.
    pub fn has_retryable_errors(&self) -> bool {
        !self.retryable_errors.is_empty()
    }

    /// Collapses this report into a single [`Result`], deterministically
    /// preferring the first verification error, then the first persistent
    /// non-retryable error, then the first retryable error regardless of
    /// thread ordering.
    ///
    /// Callers that need the completed [`FlushedBatch`] receipts alongside
    /// per-thread failures should inspect [`FlushReport`] directly via
    /// [`Labyrinth::flush_report`] or [`Labyrinth::flush_thread_report`].
    pub fn into_result(self) -> Result<Vec<FlushedBatch>> {
        if let Some(failure) = self.verification_errors.into_iter().next() {
            return Err(failure.error);
        }
        if let Some(failure) = self.non_retryable_errors.into_iter().next() {
            return Err(failure.error);
        }
        if let Some(failure) = self.retryable_errors.into_iter().next() {
            return Err(failure.error);
        }
        Ok(self.flushed)
    }

    fn record_failure(&mut self, thread_id: &str, lane: OutboxLane, error: Error) {
        let kind = classify_flush_error(&error);
        let failure = ThreadFlushFailure {
            thread_id: thread_id.to_owned(),
            lane,
            kind,
            error,
        };
        match kind {
            FlushFailureKind::Verification => self.verification_errors.push(failure),
            FlushFailureKind::NonRetryable => self.non_retryable_errors.push(failure),
            FlushFailureKind::Retryable => self.retryable_errors.push(failure),
        }
    }
}

fn classify_flush_error(error: &Error) -> FlushFailureKind {
    match error {
        Error::Decrypt
        | Error::BadSignature
        | Error::BadPublicKey
        | Error::Malformed(_)
        | Error::NotEpochMember
        | Error::BadRecoveryCode
        | Error::DeviceTampered
        | Error::Unsupported(_)
        | Error::EpochTruncated { .. }
        | Error::EpochRollback { .. }
        | Error::DirectoryFork { .. }
        | Error::Unattested
        | Error::NotRecipient
        | Error::RosterMismatch
        | Error::WrongEpoch
        | Error::MekMismatch
        | Error::EpochSquatted { .. }
        | Error::MemberTampered { .. }
        | Error::ReceiptCommitmentMismatch
        | Error::WriterRollback { .. }
        | Error::Unauthenticated(_)
        | Error::WriterWithheld { .. }
        | Error::UnsupportedCodeVersion
        | Error::RosterUnconfirmed
        | Error::Shredded
        | Error::RecoveryCodeWrongLength { .. }
        | Error::RecoveryCodeTooManyInvalidChars { .. }
        | Error::RecoveryCodeUncorrectable
        | Error::OtcInvalidFormat
        | Error::OtcCodeMismatch
        | Error::OtcAttemptsExhausted => FlushFailureKind::Verification,
        Error::PendingWrites
        | Error::Forbidden
        | Error::RecoveryRekeyRequired
        | Error::NotSupported(_)
        | Error::RecoveryShareLimitReached
        | Error::RecoveryTombstoneLimitReached
        | Error::StorageLimitExceeded(_)
        | Error::HostStorageFull(_) => FlushFailureKind::NonRetryable,
        Error::Conflict
        | Error::Backend(_)
        | Error::DirectoryIncomplete { .. }
        | Error::NotFound(_)
        | Error::Rng
        | Error::EpochUnanchored { .. }
        | Error::RecoveryShareUnavailable
        | Error::RecoveryShareRateLimited { .. } => FlushFailureKind::Retryable,
    }
}

/// What [`Labyrinth::archive_outgoing`] wrote.
#[derive(Clone, Debug, Default)]
pub struct ArchiveOutcome {
    /// The MEK distribution written because no cached MEK was reusable.
    pub mek_written: Option<MekRecord>,
    /// A batch flushed because it reached the size limits.
    pub flushed: Option<FlushedBatch>,
}

/// A conversation member left out of a roster, loudly: it gets no MEK
/// for the messages archived under this roster, so it cannot read them
/// from history.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RosterExclusion {
    pub did: String,
    /// Why: [`Error::EpochRollback`] (the peer's chain was reset or is
    /// being replayed; see [`Labyrinth::propose_repin`]),
    /// [`Error::Unattested`], [`Error::DirectoryFork`], or a record that
    /// does not verify.
    pub error: Error,
}

/// [`Labyrinth::resolve_roster_report`]: the roster plus the members left
/// out of it.
#[derive(Clone, Debug, Default)]
pub struct ResolvedRoster {
    pub roster: Vec<(String, EpochPublic)>,
    pub excluded: Vec<RosterExclusion>,
}

enum OutgoingPayload<'a> {
    Plain(&'a [u8]),
    Committed {
        frame_nonce: &'a [u8; 32],
        payload_bytes: &'a [u8],
        receipt: &'a ArchivedReceipt,
        binding: Option<&'a MlsTranscriptBinding>,
        verify_commitment: bool,
    },
    ControlMarker {
        marker: &'a ControlSeqMarker,
        verify_marker: bool,
    },
}

/// Only cryptographic/trust failures attributable to a peer's published
/// epoch may exclude that peer. Operational, authorization, missing-history
/// and version-skew errors abort the whole roster so backend failure cannot
/// silently turn an MLS member into a history omission.
fn is_roster_exclusion(e: &Error) -> bool {
    matches!(
        e,
        Error::BadSignature
            | Error::BadPublicKey
            | Error::Unsupported(_)
            | Error::EpochRollback { .. }
            | Error::DirectoryFork { .. }
            | Error::Unattested
    )
}

impl Labyrinth {
    async fn accept_fetched_peer(
        &mut self,
        fetched: FetchedPeer,
    ) -> Result<Option<(String, EpochPublic)>> {
        let Some(epoch) = fetched.epoch_res? else {
            return Ok(None);
        };
        let keys = match fetched.keys_res {
            Ok(k) => k,
            Err(err) => {
                // Preserve check_attested error precedence: epoch verification
                // runs before device_transport_keys errors surface.
                epoch.verify(&fetched.did, None)?;
                return Err(err);
            }
        };
        self.accept_for_addressing_with_keys(&fetched.did, &epoch, &keys)
            .await?;
        Ok(Some((fetched.did, epoch)))
    }

    /// Like [`resolve_roster`](Self::resolve_roster), but a member whose
    /// epoch fails a trust check ([CB-18], [CB-28], [CB-29], or a record
    /// that does not verify) is excluded and reported instead of failing
    /// the whole roster.
    pub async fn resolve_roster_report(&mut self, member_dids: &[&str]) -> Result<ResolvedRoster> {
        self.flush_cache.clear();
        let mut out = ResolvedRoster::default();
        let me = self.did.clone();
        let own = self.own_latest_for_archive().await?;
        let now_ms = self.b.clock.now_ms();
        self.flush_cache.touch_own(now_ms, self.latest);
        let mut unique_peer_dids = Vec::new();
        let mut seen_peers = HashSet::new();
        for &did in member_dids.iter().filter(|d| **d != me) {
            if seen_peers.insert(did) {
                unique_peer_dids.push(did.to_owned());
            }
        }
        let fetched = fetch_peers_bounded(
            self.b.directory.as_ref(),
            unique_peer_dids,
            DEFAULT_CONCURRENCY,
        )
        .await;
        let mut fetched_map: HashMap<String, FetchedPeer> = fetched
            .into_iter()
            .map(|item| (item.did.clone(), item))
            .collect();
        let mut resolved_in_call: HashMap<String, Option<EpochPublic>> = HashMap::new();
        let mut excluded_in_call: HashMap<String, Error> = HashMap::new();
        for &did in member_dids.iter().filter(|d| **d != me) {
            if let Some(entry) = resolved_in_call.get(did) {
                if let Some(epoch) = entry {
                    out.roster.push((did.to_owned(), epoch.clone()));
                }
                continue;
            }
            if let Some(error) = excluded_in_call.get(did) {
                out.excluded.push(RosterExclusion {
                    did: did.to_owned(),
                    error: error.clone(),
                });
                continue;
            }
            let item = fetched_map
                .remove(did)
                .expect("unique peer was fetched in bounded batch");
            match self.accept_fetched_peer(item).await {
                Ok(Some((did, epoch))) => {
                    self.flush_cache
                        .insert_peer(now_ms, self.latest, did.clone(), epoch.clone());
                    resolved_in_call.insert(did.clone(), Some(epoch.clone()));
                    out.roster.push((did, epoch));
                }
                Ok(None) => {
                    resolved_in_call.insert(did.to_owned(), None);
                }
                Err(error) if is_roster_exclusion(&error) => {
                    excluded_in_call.insert(did.to_owned(), error.clone());
                    out.excluded.push(RosterExclusion {
                        did: did.to_owned(),
                        error,
                    });
                }
                Err(error) => return Err(error),
            }
        }
        out.roster.push((self.did.clone(), own));
        self.checkpoint_state()?;
        Ok(out)
    }

    /// The roster ([CB-16]) for a conversation whose MLS members are
    /// `member_dids`: each enrolled member's latest published epoch,
    /// verified and attested by one of its current chat devices ([CB-18]),
    /// plus this account's own latest epoch.
    pub async fn resolve_roster(
        &mut self,
        member_dids: &[&str],
    ) -> Result<Vec<(String, EpochPublic)>> {
        self.flush_cache.clear();
        let mut roster = Vec::with_capacity(member_dids.len() + 1);
        let me = self.did.clone();
        let own = self.own_latest_for_archive().await?;
        let now_ms = self.b.clock.now_ms();
        self.flush_cache.touch_own(now_ms, self.latest);
        let mut unique_peer_dids = Vec::new();
        let mut seen_peers = HashSet::new();
        for &did in member_dids.iter().filter(|d| **d != me) {
            if seen_peers.insert(did) {
                unique_peer_dids.push(did.to_owned());
            }
        }
        let fetched = fetch_peers_bounded(
            self.b.directory.as_ref(),
            unique_peer_dids,
            DEFAULT_CONCURRENCY,
        )
        .await;
        let mut fetched_map: HashMap<String, FetchedPeer> = fetched
            .into_iter()
            .map(|item| (item.did.clone(), item))
            .collect();
        let mut resolved_in_call: HashMap<String, Option<EpochPublic>> = HashMap::new();
        for &did in member_dids.iter().filter(|d| **d != me) {
            if let Some(entry) = resolved_in_call.get(did) {
                if let Some(epoch) = entry {
                    roster.push((did.to_owned(), epoch.clone()));
                }
                continue;
            }
            let item = fetched_map
                .remove(did)
                .expect("unique peer was fetched in bounded batch");
            if let Some((did, epoch)) = self.accept_fetched_peer(item).await? {
                self.flush_cache
                    .insert_peer(now_ms, self.latest, did.clone(), epoch.clone());
                resolved_in_call.insert(did.clone(), Some(epoch.clone()));
                roster.push((did, epoch));
            } else {
                resolved_in_call.insert(did.to_owned(), None);
            }
        }
        roster.push((self.did.clone(), own));
        self.checkpoint_state()?;
        Ok(roster)
    }

    /// Archive one outgoing MLS application frame for `thread_id`.
    pub async fn archive_outgoing(
        &mut self,
        thread_id: &str,
        roster: &[(String, EpochPublic)],
        message_id: &str,
        timestamp: u64,
        frame: &[u8],
    ) -> Result<ArchiveOutcome> {
        self.archive_outgoing_inner(
            thread_id,
            roster,
            message_id,
            timestamp,
            OutgoingPayload::Plain(frame),
        )
        .await
    }

    /// Archive one outgoing MLS application frame bound to an `I13` sequencer
    /// receipt (`Gate 1`). `frame_nonce` is sealed strictly inside the MEK
    /// AEAD ciphertext and never appears in cleartext Space records.
    #[allow(clippy::too_many_arguments)]
    pub async fn archive_outgoing_committed(
        &mut self,
        thread_id: &str,
        roster: &[(String, EpochPublic)],
        message_id: &str,
        timestamp: u64,
        frame_nonce: &[u8; 32],
        payload_bytes: &[u8],
        receipt: &ArchivedReceipt,
    ) -> Result<ArchiveOutcome> {
        self.archive_outgoing_inner(
            thread_id,
            roster,
            message_id,
            timestamp,
            OutgoingPayload::Committed {
                frame_nonce,
                payload_bytes,
                receipt,
                binding: None,
                verify_commitment: true,
            },
        )
        .await
    }

    /// Archive one outgoing MLS application frame bound to both an `I13`
    /// sequencer receipt and a version-6 [`MlsTranscriptBinding`]
    /// (`CIPHER_VERSION_SENDER_MLS_BOUND = 6`, Workstream D §1b).
    #[allow(clippy::too_many_arguments)]
    pub async fn archive_outgoing_mls_bound(
        &mut self,
        thread_id: &str,
        roster: &[(String, EpochPublic)],
        message_id: &str,
        timestamp: u64,
        frame_nonce: &[u8; 32],
        payload_bytes: &[u8],
        receipt: &ArchivedReceipt,
        binding: &MlsTranscriptBinding,
    ) -> Result<ArchiveOutcome> {
        self.archive_outgoing_inner(
            thread_id,
            roster,
            message_id,
            timestamp,
            OutgoingPayload::Committed {
                frame_nonce,
                payload_bytes,
                receipt,
                binding: Some(binding),
                verify_commitment: true,
            },
        )
        .await
    }

    /// Alias for [`archive_outgoing_mls_bound`](Self::archive_outgoing_mls_bound).
    #[allow(clippy::too_many_arguments)]
    pub async fn send_mls_bound(
        &mut self,
        thread_id: &str,
        roster: &[(String, EpochPublic)],
        message_id: &str,
        timestamp: u64,
        frame_nonce: &[u8; 32],
        payload_bytes: &[u8],
        receipt: &ArchivedReceipt,
        binding: &MlsTranscriptBinding,
    ) -> Result<ArchiveOutcome> {
        self.archive_outgoing_mls_bound(
            thread_id,
            roster,
            message_id,
            timestamp,
            frame_nonce,
            payload_bytes,
            receipt,
            binding,
        )
        .await
    }

    /// Archive one encrypted `I13` control-entry sequence marker (`P2-6`) into
    /// the conversation Space's sender batch buffer.
    ///
    /// Validates the marker's non-application `entry_kind` and coordinates and
    /// cryptographically verifies its `SignedSequencerReceipt` under the thread's
    /// `#mls-receipt-N` authority before sealing under the conversation MEK.
    pub async fn archive_control_marker(
        &mut self,
        thread_id: &str,
        roster: &[(String, EpochPublic)],
        marker: &ControlSeqMarker,
    ) -> Result<ArchiveOutcome> {
        let message_id = marker.canonical_message_id();
        let timestamp = marker.timestamp_ms();
        self.archive_outgoing_inner(
            thread_id,
            roster,
            &message_id,
            timestamp,
            OutgoingPayload::ControlMarker {
                marker,
                verify_marker: true,
            },
        )
        .await
    }

    /// Test-only helper for `P2-6` adversarial control-marker tests: seals an
    /// unvalidated control marker (e.g. bad signature, application `entry_kind`,
    /// or foreign `conversation_id`) so reader-side rejection can be verified.
    #[doc(hidden)]
    pub async fn archive_control_marker_unchecked_for_test(
        &mut self,
        thread_id: &str,
        roster: &[(String, EpochPublic)],
        marker: &ControlSeqMarker,
    ) -> Result<ArchiveOutcome> {
        let message_id = marker.canonical_message_id();
        let timestamp = marker.timestamp_ms();
        self.archive_outgoing_inner(
            thread_id,
            roster,
            &message_id,
            timestamp,
            OutgoingPayload::ControlMarker {
                marker,
                verify_marker: false,
            },
        )
        .await
    }

    /// Test-only helper for `Gate 1` adversarial substitution tests: seals an
    /// item with a mismatched `(frame_nonce, payload_bytes)` against `receipt`
    /// so reader-side commitment rejection can be verified end-to-end.
    #[doc(hidden)]
    #[allow(clippy::too_many_arguments)]
    pub async fn archive_outgoing_committed_unchecked_for_test(
        &mut self,
        thread_id: &str,
        roster: &[(String, EpochPublic)],
        message_id: &str,
        timestamp: u64,
        frame_nonce: &[u8; 32],
        payload_bytes: &[u8],
        receipt: &ArchivedReceipt,
    ) -> Result<ArchiveOutcome> {
        self.archive_outgoing_inner(
            thread_id,
            roster,
            message_id,
            timestamp,
            OutgoingPayload::Committed {
                frame_nonce,
                payload_bytes,
                receipt,
                binding: None,
                verify_commitment: false,
            },
        )
        .await
    }

    async fn archive_outgoing_inner(
        &mut self,
        thread_id: &str,
        roster: &[(String, EpochPublic)],
        message_id: &str,
        timestamp: u64,
        payload: OutgoingPayload<'_>,
    ) -> Result<ArchiveOutcome> {
        match &payload {
            OutgoingPayload::Committed {
                frame_nonce,
                payload_bytes,
                receipt,
                binding,
                verify_commitment,
            } => {
                if receipt.signed.payload.conversation_id != thread_id {
                    return Err(Error::Malformed("receipt conversation_id mismatch"));
                }
                let (sender_did, sender_device_id) =
                    receipt
                        .signed
                        .payload
                        .split_sender_device()
                        .map_err(|_| Error::Malformed("invalid senderDevice in receipt"))?;
                if receipt.original_sender_attestation.sender_did != sender_did
                    || receipt.original_sender_attestation.sender_device_id != sender_device_id
                {
                    return Err(Error::BadSignature);
                }
                if let Some(mls_binding) = binding {
                    let expected_space_uri = self.b.threads.thread_space_uri(thread_id);
                    mls_binding.verify_against_receipt(receipt, expected_space_uri.as_deref())?;
                }
                self.verify_original_sender_attestation(thread_id, message_id, receipt)
                    .await?;
                if *verify_commitment {
                    labyrinth_protocol::verify_archived_item_commitment(
                        &receipt.signed,
                        frame_nonce,
                        payload_bytes,
                    )
                    .map_err(|_| Error::ReceiptCommitmentMismatch)?;
                }
                self.verify_and_remember_receipt(thread_id, &receipt.signed)
                    .await?;
            }
            OutgoingPayload::ControlMarker {
                marker,
                verify_marker,
            } => {
                if *verify_marker {
                    marker.validate(thread_id)?;
                    self.verify_and_remember_receipt(thread_id, &marker.sequencer_receipt)
                        .await?;
                }
            }
            OutgoingPayload::Plain(_) => {
                if self.receipt_required(thread_id).await? {
                    return Err(Error::ReceiptCommitmentMismatch);
                }
            }
        }

        let now_ms = self.b.clock.now_ms();
        let me_public = if self.flush_cache.has_fresh_own(now_ms, self.latest)
            && self.own_attester_checked
            && let Ok(pub_own) = self.latest_public()
        {
            pub_own
        } else {
            let pub_own = self.own_latest_for_archive().await?;
            self.flush_cache.touch_own(now_ms, self.latest);
            pub_own
        };
        let mut full = Vec::with_capacity(roster.len() + 1);
        let me = self.did.clone();
        let mut pin_updated = false;
        let mut miss_dids = Vec::new();
        let mut seen_misses = HashSet::new();
        let mut cached_hits: HashMap<String, EpochPublic> = HashMap::new();
        for (did, epoch) in roster.iter().filter(|(d, _)| *d != me) {
            if let Some(cached) = self.flush_cache.get_peer(now_ms, self.latest, did)
                && cached.seq == epoch.seq
                && cached.head == epoch.head
            {
                cached_hits.insert(did.clone(), cached);
            } else if seen_misses.insert(did.clone()) {
                miss_dids.push(did.clone());
            }
        }
        let fetched_list =
            fetch_peers_bounded(self.b.directory.as_ref(), miss_dids, DEFAULT_CONCURRENCY).await;
        let mut fetched_map: HashMap<String, FetchedPeer> = fetched_list
            .into_iter()
            .map(|item| (item.did.clone(), item))
            .collect();
        let mut verified_in_call: HashMap<String, EpochPublic> = HashMap::new();
        for (did, epoch) in roster.iter().filter(|(d, _)| *d != me) {
            let current = if let Some(cached) = cached_hits.get(did)
                && cached.seq == epoch.seq
                && cached.head == epoch.head
            {
                cached.clone()
            } else if let Some(verified) = verified_in_call.get(did) {
                verified.clone()
            } else {
                let item = fetched_map
                    .remove(did)
                    .expect("cache miss was fetched in bounded batch");
                let (_, fetched) = self
                    .accept_fetched_peer(item)
                    .await?
                    .ok_or(Error::NotFound("recipient mailbox keys"))?;
                self.flush_cache
                    .insert_peer(now_ms, self.latest, did.clone(), fetched.clone());
                verified_in_call.insert(did.clone(), fetched.clone());
                pin_updated = true;
                fetched
            };
            if current.seq != epoch.seq || current.head != epoch.head {
                if pin_updated {
                    let _ = self.checkpoint_state();
                }
                return Err(Error::Malformed("roster epoch is not the directory head"));
            }
            full.push((did.clone(), current));
        }
        if pin_updated {
            self.checkpoint_state()?;
        }
        full.push((self.did.clone(), me_public.clone()));
        let heads: Vec<[u8; 32]> = full.iter().map(|(_, e)| e.head).collect();
        let mut pending_roster: Vec<(String, [u8; 32])> = full
            .iter()
            .map(|(did, epoch)| (did.clone(), epoch.head))
            .collect();
        pending_roster.sort_unstable();

        let mut out = ArchiveOutcome::default();
        let cached = self.meks.get(thread_id).and_then(|v| {
            v.iter()
                .rev()
                .find(|m| m.reusable_for(&me, &heads))
                .cloned()
        });
        if self.outbox.get(thread_id).is_some_and(|v| !v.is_empty()) {
            let roster_changed = self.outbox_rosters.get(thread_id) != Some(&pending_roster);
            let mek_changed = cached.as_ref().is_none_or(|c| {
                self.outbox
                    .get(thread_id)
                    .and_then(|v| v.last())
                    .is_some_and(|m| m.mek_id != *c.id())
            });
            if roster_changed || mek_changed {
                out.flushed = self.flush_sender(thread_id).await?;
            }
        }
        let mek = match cached {
            Some(m) => m,
            None => {
                let (_, keys) = self.my_keys(self.latest).await?;
                self.seed_store_writer_floors();
                let mut written = None;
                for attempt in 0..FLUSH_CONFLICT_MAX_ATTEMPTS {
                    let mut m = Mek::generate(&heads)?;
                    let rec = mek::distribute_labyrinth(
                        thread_id, &mut m, &self.did, &me_public, &keys, &full,
                    )?;
                    let wire = MekDistribution::from_record(&rec, Some(&me_public), self.now())?;
                    match self.b.threads.create_mek(&wire).await {
                        Ok(()) => {
                            written = Some((m, rec));
                            break;
                        }
                        Err(Error::Conflict) if attempt + 1 < FLUSH_CONFLICT_MAX_ATTEMPTS => {
                            super::owner_state::conflict_backoff_jitter();
                        }
                        Err(err) => {
                            self.replace_store_writer_floors();
                            return Err(err);
                        }
                    }
                }
                let Some((m, rec)) = written else {
                    self.replace_store_writer_floors();
                    return Err(Error::Conflict);
                };
                self.meks
                    .entry(thread_id.to_owned())
                    .or_default()
                    .push(m.clone());
                let prev_floors = self.writer_floors.clone();
                match self.merged_writer_floors() {
                    Ok(merged) => {
                        self.writer_floors = merged;
                        self.replace_store_writer_floors();
                    }
                    Err(err) => {
                        if let Some(v) = self.meks.get_mut(thread_id) {
                            v.pop();
                        }
                        self.replace_store_writer_floors();
                        return Err(err);
                    }
                }
                // [CB-30] Persist exported state immediately after publishing a new MEK,
                // before `flush_sender` / `flush` can fail or the app can be killed.
                if let Err(err) = self.checkpoint_state() {
                    if let Some(v) = self.meks.get_mut(thread_id) {
                        v.pop();
                    }
                    self.writer_floors = prev_floors;
                    self.replace_store_writer_floors();
                    return Err(err);
                }
                out.mek_written = Some(rec);
                m
            }
        };
        let sealed = match payload {
            OutgoingPayload::Plain(frame) => seal_sender(
                &mek,
                thread_id,
                message_id,
                timestamp,
                frame,
                self.transport.as_ref(),
            )?,
            OutgoingPayload::Committed {
                frame_nonce,
                payload_bytes,
                receipt,
                binding: Some(mls_binding),
                ..
            } => seal_sender_mls_bound(
                &mek,
                thread_id,
                message_id,
                timestamp,
                frame_nonce,
                payload_bytes,
                receipt,
                mls_binding,
                self.transport.as_ref(),
            )?,
            OutgoingPayload::Committed {
                frame_nonce,
                payload_bytes,
                receipt,
                binding: None,
                ..
            } => seal_sender_committed(
                &mek,
                thread_id,
                message_id,
                timestamp,
                frame_nonce,
                payload_bytes,
                receipt,
                self.transport.as_ref(),
            )?,
            OutgoingPayload::ControlMarker {
                marker,
                verify_marker: true,
            } => seal_sender_control_marker(&mek, thread_id, marker, self.transport.as_ref())?,
            OutgoingPayload::ControlMarker {
                marker,
                verify_marker: false,
            } => seal_sender_control_marker_unchecked_for_test(
                &mek,
                thread_id,
                marker,
                self.transport.as_ref(),
            )?,
        };

        let mek_changed = self
            .outbox
            .get(thread_id)
            .and_then(|v| v.last())
            .is_some_and(|m| m.mek_id != sealed.mek_id);
        if mek_changed {
            out.flushed = self.flush_sender(thread_id).await?;
        }
        let pending = self.outbox.get(thread_id).map_or(0, |v| {
            v.iter()
                .map(SealedMessageDef::approx_json_len)
                .sum::<usize>()
        });
        if pending > 0 && pending + SealedMessageDef::approx_json_len(&sealed) > BATCH_BYTE_BUDGET {
            out.flushed = self.flush_sender(thread_id).await?;
        }
        if self.outbox.get(thread_id).is_none_or(Vec::is_empty) {
            self.outbox_rosters
                .insert(thread_id.to_owned(), pending_roster);
        } else if self.outbox_rosters.get(thread_id) != Some(&pending_roster) {
            return Err(Error::RosterMismatch);
        }
        let queue = self.outbox.entry(thread_id.to_owned()).or_default();
        queue.push(sealed);
        if queue.len() >= MAX_BATCH_ITEMS {
            out.flushed = self.flush_sender(thread_id).await?;
        }
        Ok(out)
    }

    /// Write every buffered sender and owner batch, stopping at the first
    /// failing thread or lane.
    ///
    /// Preserves stop-on-error semantics so callers that discard or retry all
    /// supplied batches on `Err` do not silently commit later threads without
    /// receipts. Callers that want independent per-thread flush handling with
    /// preserved [`FlushedBatch`] receipts and separated error buckets should
    /// call [`Self::flush_report`].
    pub async fn flush(&mut self) -> Result<Vec<FlushedBatch>> {
        self.flush_cache.clear();
        let mut out = Vec::new();
        let threads: Vec<String> = self.outbox.keys().cloned().collect();
        for t in threads {
            if let Err(err) = self
                .flush_sender_with_cache(&t)
                .await
                .map(|b| out.extend(b))
            {
                self.flush_cache.clear();
                return Err(err);
            }
        }
        let threads: Vec<String> = self.owner_outbox.keys().cloned().collect();
        for t in threads {
            if let Err(err) = self.flush_owner(&t).await.map(|b| out.extend(b)) {
                self.flush_cache.clear();
                return Err(err);
            }
        }
        self.flush_cache.clear();
        Ok(out)
    }

    /// Write every buffered sender and owner batch in deterministic sorted
    /// `(lane, thread_id)` order (sender batches first, then owner batches),
    /// isolating per-thread failures and returning a [`FlushReport`] that
    /// preserves all completed [`FlushedBatch`] receipts and separates
    /// verification, non-retryable, and retryable errors.
    pub async fn flush_report(&mut self) -> FlushReport {
        self.flush_cache.clear();
        let mut report = FlushReport::default();
        let sender_threads: Vec<String> = self.outbox.keys().cloned().collect();
        for t in sender_threads {
            if self.outbox.get(&t).is_some_and(|v| !v.is_empty()) {
                match self.flush_sender_with_cache(&t).await {
                    Ok(batch) => report.flushed.extend(batch),
                    Err(err) => report.record_failure(&t, OutboxLane::Sender, err),
                }
            }
        }
        let owner_threads: Vec<String> = self.owner_outbox.keys().cloned().collect();
        for t in owner_threads {
            if self.owner_outbox.get(&t).is_some_and(|v| !v.is_empty()) {
                match self.flush_owner(&t).await {
                    Ok(batch) => report.flushed.extend(batch),
                    Err(err) => report.record_failure(&t, OutboxLane::Owner, err),
                }
            }
        }
        self.flush_cache.clear();
        report
    }

    /// Write the buffered sender and owner batches of `thread_id` only,
    /// stopping if the sender lane fails before attempting the owner lane.
    ///
    /// Callers that want independent sender/owner lane handling with preserved
    /// [`FlushedBatch`] receipts and separated error buckets should call
    /// [`Self::flush_thread_report`].
    pub async fn flush_thread(&mut self, thread_id: &str) -> Result<Vec<FlushedBatch>> {
        self.flush_cache.clear();
        let mut out = Vec::new();
        if let Err(err) = self
            .flush_sender_with_cache(thread_id)
            .await
            .map(|b| out.extend(b))
        {
            self.flush_cache.clear();
            return Err(err);
        }
        if let Err(err) = self.flush_owner(thread_id).await.map(|b| out.extend(b)) {
            self.flush_cache.clear();
            return Err(err);
        }
        self.flush_cache.clear();
        Ok(out)
    }

    /// Write the buffered sender and owner batches of `thread_id` only,
    /// returning a [`FlushReport`] that preserves any completed
    /// [`FlushedBatch`] receipt and separates verification, non-retryable, and
    /// retryable errors.
    pub async fn flush_thread_report(&mut self, thread_id: &str) -> FlushReport {
        self.flush_cache.clear();
        let mut report = FlushReport::default();
        if self.outbox.get(thread_id).is_some_and(|v| !v.is_empty()) {
            match self.flush_sender_with_cache(thread_id).await {
                Ok(batch) => report.flushed.extend(batch),
                Err(err) => report.record_failure(thread_id, OutboxLane::Sender, err),
            }
        }
        if self
            .owner_outbox
            .get(thread_id)
            .is_some_and(|v| !v.is_empty())
        {
            match self.flush_owner(thread_id).await {
                Ok(batch) => report.flushed.extend(batch),
                Err(err) => report.record_failure(thread_id, OutboxLane::Owner, err),
            }
        }
        self.flush_cache.clear();
        report
    }

    /// Drop every buffered, unwritten message of `thread_id`.
    pub fn discard_pending(&mut self, thread_id: &str) -> usize {
        self.flush_cache.clear();
        let sender = self.outbox.remove(thread_id).map_or(0, |v| v.len());
        self.outbox_rosters.remove(thread_id);
        sender + self.owner_outbox.remove(thread_id).map_or(0, |v| v.len())
    }

    /// Messages buffered for `thread_id` but not yet written.
    pub fn pending(&self, thread_id: &str) -> usize {
        self.outbox.get(thread_id).map_or(0, Vec::len)
            + self.owner_outbox.get(thread_id).map_or(0, Vec::len)
    }

    /// Thread IDs that currently have buffered, unwritten sender or owner
    /// messages, in deterministic sorted order.
    pub fn pending_threads(&self) -> Vec<String> {
        let mut threads: BTreeSet<&str> = BTreeSet::new();
        for (t, items) in &self.outbox {
            if !items.is_empty() {
                threads.insert(t.as_str());
            }
        }
        for (t, items) in &self.owner_outbox {
            if !items.is_empty() {
                threads.insert(t.as_str());
            }
        }
        threads.into_iter().map(str::to_owned).collect()
    }

    /// Writes the sender buffer of one thread, always performing a fresh
    /// per-member directory re-validation before committing the batch.
    pub(super) async fn flush_sender(&mut self, thread_id: &str) -> Result<Option<FlushedBatch>> {
        self.flush_cache.clear();
        let res = self.flush_sender_with_cache(thread_id).await;
        self.flush_cache.clear();
        res
    }

    /// Writes the sender buffer of one thread, reusing `flush_cache` across
    /// multiple threads inside a single [`flush`](Self::flush) pass; on error
    /// the buffer is kept.
    async fn flush_sender_with_cache(&mut self, thread_id: &str) -> Result<Option<FlushedBatch>> {
        let Some(mek_id) = self
            .outbox
            .get(thread_id)
            .and_then(|items| items.first())
            .map(|item| item.mek_id)
        else {
            return Ok(None);
        };
        let roster = self
            .outbox_rosters
            .get(thread_id)
            .cloned()
            .ok_or(Error::Malformed("pending sender roster missing"))?;
        let now_ms = self.b.clock.now_ms();
        let own = if self.flush_cache.has_fresh_own(now_ms, self.latest)
            && self.own_attester_checked
            && let Ok(pub_own) = self.latest_public()
        {
            pub_own
        } else {
            let pub_own = self.own_latest_for_archive().await?;
            self.flush_cache.touch_own(now_ms, self.latest);
            pub_own
        };
        let me = self.did.clone();
        let mut miss_dids = Vec::new();
        let mut seen_misses = HashSet::new();
        let mut cached_hits: HashMap<String, EpochPublic> = HashMap::new();
        for (did, _) in &roster {
            if *did == me {
                continue;
            }
            if let Some(cached) = self.flush_cache.get_peer(now_ms, self.latest, did) {
                cached_hits.insert(did.clone(), cached);
            } else if seen_misses.insert(did.clone()) {
                miss_dids.push(did.clone());
            }
        }
        let fetched_list =
            fetch_peers_bounded(self.b.directory.as_ref(), miss_dids, DEFAULT_CONCURRENCY).await;
        let mut fetched_map: HashMap<String, FetchedPeer> = fetched_list
            .into_iter()
            .map(|item| (item.did.clone(), item))
            .collect();
        let mut verified_in_call: HashMap<String, EpochPublic> = HashMap::new();
        let mut pin_updated = false;
        let mut heads = Vec::with_capacity(roster.len());
        for (did, expected) in &roster {
            let current = if *did == me {
                own.clone()
            } else if let Some(cached) = cached_hits.get(did) {
                cached.clone()
            } else if let Some(verified) = verified_in_call.get(did) {
                verified.clone()
            } else {
                let item = fetched_map
                    .remove(did)
                    .expect("cache miss was fetched in bounded batch");
                let (_, current) = self
                    .accept_fetched_peer(item)
                    .await?
                    .ok_or(Error::NotFound("recipient mailbox keys"))?;
                self.flush_cache
                    .insert_peer(now_ms, self.latest, did.clone(), current.clone());
                verified_in_call.insert(did.clone(), current.clone());
                pin_updated = true;
                current
            };
            if current.head != *expected {
                if pin_updated {
                    let _ = self.checkpoint_state();
                }
                return Err(Error::RosterMismatch);
            }
            heads.push(current.head);
        }
        if pin_updated {
            self.checkpoint_state()?;
        }
        let valid_mek = self
            .meks
            .get(thread_id)
            .and_then(|meks| meks.iter().find(|mek| *mek.id() == mek_id))
            .is_some_and(|mek| mek.reusable_for(&self.did, &heads));
        if !valid_mek {
            return Err(Error::RosterMismatch);
        }
        let items = self
            .outbox
            .get(thread_id)
            .filter(|items| !items.is_empty())
            .expect("sender buffer checked above");
        if items.iter().any(|item| item.mek_id != mek_id) {
            return Err(Error::Malformed("pending sender batch mixes MEKs"));
        }
        self.seed_store_writer_floors();
        let mut flushed_rkey = None;
        for attempt in 0..FLUSH_CONFLICT_MAX_ATTEMPTS {
            let items = self
                .outbox
                .get(thread_id)
                .filter(|items| !items.is_empty())
                .expect("sender buffer checked above");
            let batch = Batch::from_messages(thread_id, items, self.now())?;
            match self.b.threads.append_batch(&batch).await {
                Ok(rkey) => {
                    flushed_rkey = Some(rkey);
                    break;
                }
                Err(Error::Conflict) if attempt + 1 < FLUSH_CONFLICT_MAX_ATTEMPTS => {
                    super::owner_state::conflict_backoff_jitter();
                }
                Err(err) => {
                    self.replace_store_writer_floors();
                    return Err(err);
                }
            }
        }
        let Some(rkey) = flushed_rkey else {
            self.replace_store_writer_floors();
            return Err(Error::Conflict);
        };
        self.sync_store_writer_floors()?;
        let count = self.outbox.remove(thread_id).map_or(0, |v| v.len());
        self.outbox_rosters.remove(thread_id);
        Ok(Some(FlushedBatch {
            thread_id: thread_id.to_owned(),
            rkey,
            count,
            owner: false,
        }))
    }

    /// Writes the owner buffer of one thread; on error the buffer is kept.
    pub async fn flush_owner(&mut self, thread_id: &str) -> Result<Option<FlushedBatch>> {
        if self.owner_outbox.get(thread_id).is_none_or(Vec::is_empty) {
            return Ok(None);
        }
        self.sync_epochs_for_archive().await?;
        let items = self
            .owner_outbox
            .get(thread_id)
            .filter(|items| !items.is_empty())
            .expect("owner buffer checked above");
        if items.iter().any(|item| item.epoch_seq != self.latest) {
            return Err(Error::WrongEpoch);
        }
        self.seed_store_writer_floors();
        let mut flushed_rkey = None;
        for attempt in 0..FLUSH_CONFLICT_MAX_ATTEMPTS {
            let items = self
                .owner_outbox
                .get(thread_id)
                .filter(|items| !items.is_empty())
                .expect("owner buffer checked above");
            let batch = OwnerBatch::from_messages(items, self.now())?;
            match self.b.mailbox.append_owner_batch(&batch).await {
                Ok(rkey) => {
                    flushed_rkey = Some(rkey);
                    break;
                }
                Err(Error::Conflict) if attempt + 1 < FLUSH_CONFLICT_MAX_ATTEMPTS => {
                    super::owner_state::conflict_backoff_jitter();
                }
                Err(err) => {
                    self.replace_store_writer_floors();
                    return Err(err);
                }
            }
        }
        let Some(rkey) = flushed_rkey else {
            self.replace_store_writer_floors();
            return Err(Error::Conflict);
        };
        self.sync_store_writer_floors()?;
        let count = self.owner_outbox.remove(thread_id).map_or(0, |v| v.len());
        Ok(Some(FlushedBatch {
            thread_id: thread_id.to_owned(),
            rkey,
            count,
            owner: true,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_flush_error_treats_persistent_quota_failures_as_non_retryable() {
        for err in [
            Error::RecoveryShareLimitReached,
            Error::RecoveryTombstoneLimitReached,
            Error::StorageLimitExceeded("account quota".into()),
            Error::HostStorageFull("host full".into()),
        ] {
            assert_eq!(
                classify_flush_error(&err),
                FlushFailureKind::NonRetryable,
                "expected {err:?} to be NonRetryable"
            );
        }
        assert_eq!(
            classify_flush_error(&Error::RecoveryShareRateLimited {
                retry_after_secs: 30,
            }),
            FlushFailureKind::Retryable
        );
        assert_eq!(
            classify_flush_error(&Error::Backend("transient".into())),
            FlushFailureKind::Retryable
        );
        assert_eq!(
            classify_flush_error(&Error::Unattested),
            FlushFailureKind::Verification
        );
    }

    #[test]
    fn flush_report_separates_non_retryable_quota_errors_from_retryable_and_verification() {
        let mut report = FlushReport::default();
        report.record_failure(
            "t-1-retry",
            OutboxLane::Sender,
            Error::Backend("outage".into()),
        );
        report.record_failure(
            "t-2-share-quota",
            OutboxLane::Sender,
            Error::RecoveryShareLimitReached,
        );
        report.record_failure(
            "t-3-tombstone-quota",
            OutboxLane::Owner,
            Error::RecoveryTombstoneLimitReached,
        );

        assert!(!report.is_ok());
        assert!(!report.has_verification_errors());
        assert!(report.has_non_retryable_errors());
        assert!(report.has_retryable_errors());
        assert_eq!(report.retryable_errors.len(), 1);
        assert_eq!(report.non_retryable_errors.len(), 2);
        assert_eq!(
            report.non_retryable_errors[0].error,
            Error::RecoveryShareLimitReached
        );
        assert_eq!(
            report.non_retryable_errors[1].error,
            Error::RecoveryTombstoneLimitReached
        );
        // Non-retryable quota error takes precedence over retryable error.
        assert_eq!(
            report.clone().into_result(),
            Err(Error::RecoveryShareLimitReached)
        );

        // Verification error takes precedence over both non-retryable and retryable errors.
        report.record_failure("t-4-trust", OutboxLane::Sender, Error::Unattested);
        assert!(report.has_verification_errors());
        assert_eq!(report.into_result(), Err(Error::Unattested));
    }
}
