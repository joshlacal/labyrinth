//! Sender path: MEK reuse or minting, sealing, batching (SPEC §7.2–7.3,
//! [CB-15], [CB-16], [CB-20]).

use std::collections::{HashMap, HashSet};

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

/// Default lifetime (15 seconds) of verified peer directory entries retained in
/// `FlushDirectoryCache` across consecutive flushes.
pub const DEFAULT_FLUSH_CACHE_TTL_MS: u64 = 15_000;

/// Default strict upper bound on cached peer entries in `FlushDirectoryCache`.
pub const DEFAULT_FLUSH_CACHE_MAX_ENTRIES: usize = 256;

/// Default bounded concurrency for parallel per-peer directory lookups.
pub const DEFAULT_PEER_RESOLVE_CONCURRENCY: usize = DEFAULT_CONCURRENCY;

/// Maximum attempts for batch and MEK writes on transient multi-device Space
/// repository write contention (`409 ConcurrentWrite` → [`Error::Conflict`]).
const FLUSH_CONFLICT_MAX_ATTEMPTS: usize = 4;

#[derive(Clone, Debug)]
struct CachedPeerEpoch {
    epoch: EpochPublic,
    cached_at_ms: u64,
    /// True once validated during a live `flush` pass; entries populated only by
    /// `resolve_roster` / `archive_outgoing` have `flush_validated = false` so the
    /// first flush still re-validates against the live directory, while consecutive
    /// flushes within the short TTL reuse verified entries without redundant RTTs.
    flush_validated: bool,
    last_used: u64,
}

/// Bounded short-TTL directory cache so queuing `M` messages for `N` peers
/// performs `O(N)` directory checks and consecutive flushes within the TTL
/// reuse verified peer epochs without repeating the directory waterfall.
#[derive(Clone, Debug)]
pub(super) struct FlushDirectoryCache {
    ttl_ms: u64,
    max_entries: usize,
    own_epoch_seq: Option<u64>,
    own_cached_at_ms: Option<u64>,
    own_flush_validated: bool,
    access_tick: u64,
    peers: HashMap<String, CachedPeerEpoch>,
}

impl Default for FlushDirectoryCache {
    fn default() -> Self {
        Self {
            ttl_ms: DEFAULT_FLUSH_CACHE_TTL_MS,
            max_entries: DEFAULT_FLUSH_CACHE_MAX_ENTRIES,
            own_epoch_seq: None,
            own_cached_at_ms: None,
            own_flush_validated: false,
            access_tick: 0,
            peers: HashMap::new(),
        }
    }
}

impl FlushDirectoryCache {
    pub(super) fn clear(&mut self) {
        self.own_epoch_seq = None;
        self.own_cached_at_ms = None;
        self.own_flush_validated = false;
        self.peers.clear();
    }

    pub(super) fn remove_peer(&mut self, did: &str) {
        self.peers.remove(did);
    }

    fn set_ttl_ms(&mut self, ttl_ms: u64) {
        self.ttl_ms = ttl_ms;
        if ttl_ms == 0 {
            self.clear();
        }
    }

    fn ttl_ms(&self) -> u64 {
        self.ttl_ms
    }

    fn set_max_entries(&mut self, max_entries: usize) {
        self.max_entries = max_entries;
        while self.peers.len() > self.max_entries {
            self.evict_lru();
        }
    }

    fn len(&self) -> usize {
        self.peers.len()
    }

    fn next_tick(&mut self) -> u64 {
        self.access_tick = self.access_tick.saturating_add(1);
        self.access_tick
    }

    fn is_within_ttl(&self, now_ms: u64, cached_at_ms: u64) -> bool {
        self.ttl_ms > 0 && now_ms >= cached_at_ms && now_ms - cached_at_ms <= self.ttl_ms
    }

    fn evict_lru(&mut self) {
        let victim = self
            .peers
            .iter()
            .min_by(|(did_a, a), (did_b, b)| a.last_used.cmp(&b.last_used).then(did_a.cmp(did_b)))
            .map(|(did, _)| did.clone());
        if let Some(did) = victim {
            self.peers.remove(&did);
        }
    }

    fn has_fresh_own(&self, now_ms: u64, own_seq: u64, require_flush_validated: bool) -> bool {
        self.own_epoch_seq == Some(own_seq)
            && (!require_flush_validated || self.own_flush_validated)
            && self
                .own_cached_at_ms
                .is_some_and(|cached_at| self.is_within_ttl(now_ms, cached_at))
    }

    fn touch_own(&mut self, now_ms: u64, own_seq: u64, flush_validated: bool) {
        if self.ttl_ms == 0 {
            self.clear();
            return;
        }
        if self.own_epoch_seq != Some(own_seq) {
            self.peers.clear();
            self.own_epoch_seq = Some(own_seq);
            self.own_cached_at_ms = Some(now_ms);
            self.own_flush_validated = flush_validated;
        } else {
            self.own_cached_at_ms = Some(now_ms);
            if flush_validated {
                self.own_flush_validated = true;
            }
        }
    }

    fn get_peer(
        &mut self,
        now_ms: u64,
        own_seq: u64,
        did: &str,
        require_flush_validated: bool,
    ) -> Option<EpochPublic> {
        if self.own_epoch_seq != Some(own_seq) {
            return None;
        }
        let is_valid = self.peers.get(did).is_some_and(|entry| {
            (!require_flush_validated || entry.flush_validated)
                && self.is_within_ttl(now_ms, entry.cached_at_ms)
        });
        if !is_valid {
            return None;
        }
        let tick = self.next_tick();
        let entry = self.peers.get_mut(did)?;
        entry.last_used = tick;
        Some(entry.epoch.clone())
    }

    fn insert_peer(
        &mut self,
        now_ms: u64,
        own_seq: u64,
        did: String,
        epoch: EpochPublic,
        flush_validated: bool,
    ) {
        if self.ttl_ms == 0 || self.max_entries == 0 {
            self.peers.clear();
            return;
        }
        if self.own_epoch_seq != Some(own_seq) {
            self.peers.clear();
            self.own_epoch_seq = Some(own_seq);
            self.own_cached_at_ms = Some(now_ms);
            self.own_flush_validated = flush_validated;
        }
        if !self.peers.contains_key(&did) && self.peers.len() >= self.max_entries {
            let ttl_ms = self.ttl_ms;
            self.peers
                .retain(|_, v| now_ms >= v.cached_at_ms && now_ms - v.cached_at_ms <= ttl_ms);
            while self.peers.len() >= self.max_entries {
                self.evict_lru();
            }
        }
        let tick = self.next_tick();
        let preserve_validated = flush_validated
            || self.peers.get(&did).is_some_and(|prev| {
                prev.flush_validated
                    && prev.epoch.seq == epoch.seq
                    && prev.epoch.head == epoch.head
                    && self.is_within_ttl(now_ms, prev.cached_at_ms)
            });
        self.peers.insert(
            did,
            CachedPeerEpoch {
                epoch,
                cached_at_ms: now_ms,
                flush_validated: preserve_validated,
                last_used: tick,
            },
        );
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
    /// Configure the short-TTL window (in milliseconds) for retaining verified
    /// peer directory entries across consecutive flushes (default:
    /// [`DEFAULT_FLUSH_CACHE_TTL_MS`]). Setting `0` disables cross-flush caching.
    pub fn set_flush_cache_ttl_ms(&mut self, ttl_ms: u64) {
        self.flush_cache.set_ttl_ms(ttl_ms);
    }

    /// Current short-TTL window (in milliseconds) of the flush directory cache.
    pub fn flush_cache_ttl_ms(&self) -> u64 {
        self.flush_cache.ttl_ms()
    }

    /// Configure the strict upper bound on cached peer entries in the flush
    /// directory cache (default: [`DEFAULT_FLUSH_CACHE_MAX_ENTRIES`]).
    pub fn set_flush_cache_max_entries(&mut self, max_entries: usize) {
        self.flush_cache.set_max_entries(max_entries);
    }

    /// Number of peer entries currently held in the flush directory cache.
    pub fn flush_cache_len(&self) -> usize {
        self.flush_cache.len()
    }

    /// Explicitly invalidate all entries in the flush directory cache.
    pub fn invalidate_flush_cache(&mut self) {
        self.flush_cache.clear();
    }

    /// Configure the maximum number of peers resolved concurrently during
    /// roster resolution, archiving, and flushing (default:
    /// [`DEFAULT_PEER_RESOLVE_CONCURRENCY`]).
    pub fn set_peer_resolve_concurrency(&mut self, concurrency: usize) {
        self.peer_resolve_concurrency = concurrency.max(1);
    }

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
        self.flush_cache.touch_own(now_ms, self.latest, false);
        let peer_dids: Vec<String> = member_dids
            .iter()
            .filter(|d| **d != me)
            .map(|d| (*d).to_owned())
            .collect();
        let fetched = fetch_peers_bounded(
            self.b.directory.as_ref(),
            peer_dids,
            self.peer_resolve_concurrency,
        )
        .await;
        for item in fetched {
            let did = item.did.clone();
            match self.accept_fetched_peer(item).await {
                Ok(Some((did, epoch))) => {
                    self.flush_cache.insert_peer(
                        now_ms,
                        self.latest,
                        did.clone(),
                        epoch.clone(),
                        false,
                    );
                    out.roster.push((did, epoch));
                }
                Ok(None) => {}
                Err(error) if is_roster_exclusion(&error) => {
                    out.excluded.push(RosterExclusion { did, error });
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
        self.flush_cache.touch_own(now_ms, self.latest, false);
        let peer_dids: Vec<String> = member_dids
            .iter()
            .filter(|d| **d != me)
            .map(|d| (*d).to_owned())
            .collect();
        let fetched = fetch_peers_bounded(
            self.b.directory.as_ref(),
            peer_dids,
            self.peer_resolve_concurrency,
        )
        .await;
        for item in fetched {
            if let Some((did, epoch)) = self.accept_fetched_peer(item).await? {
                self.flush_cache.insert_peer(
                    now_ms,
                    self.latest,
                    did.clone(),
                    epoch.clone(),
                    false,
                );
                roster.push((did, epoch));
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
        let me_public = if self.flush_cache.has_fresh_own(now_ms, self.latest, false)
            && self.own_attester_checked
            && let Ok(pub_own) = self.latest_public()
        {
            pub_own
        } else {
            let pub_own = self.own_latest_for_archive().await?;
            self.flush_cache.touch_own(now_ms, self.latest, false);
            pub_own
        };
        let mut full = Vec::with_capacity(roster.len() + 1);
        let me = self.did.clone();
        let mut pin_updated = false;
        let mut miss_dids = Vec::new();
        let mut seen_misses = HashSet::new();
        let mut cached_hits: HashMap<String, EpochPublic> = HashMap::new();
        for (did, epoch) in roster.iter().filter(|(d, _)| *d != me) {
            if let Some(cached) = self.flush_cache.get_peer(now_ms, self.latest, did, false)
                && cached.seq == epoch.seq
                && cached.head == epoch.head
            {
                cached_hits.insert(did.clone(), cached);
            } else if seen_misses.insert(did.clone()) {
                miss_dids.push(did.clone());
            }
        }
        let fetched_list = fetch_peers_bounded(
            self.b.directory.as_ref(),
            miss_dids,
            self.peer_resolve_concurrency,
        )
        .await;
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
                self.flush_cache.insert_peer(
                    now_ms,
                    self.latest,
                    did.clone(),
                    fetched.clone(),
                    false,
                );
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
            self.flush_cache.clear();
            return Err(Error::RosterMismatch);
        }
        let queue = self.outbox.entry(thread_id.to_owned()).or_default();
        queue.push(sealed);
        if queue.len() >= MAX_BATCH_ITEMS {
            out.flushed = self.flush_sender(thread_id).await?;
        }
        Ok(out)
    }

    /// Write every buffered sender and owner batch, reusing verified peer
    /// directory entries within the configured short-TTL cache window.
    pub async fn flush(&mut self) -> Result<Vec<FlushedBatch>> {
        let mut out = Vec::new();
        let threads: Vec<String> = self.outbox.keys().cloned().collect();
        for t in threads {
            out.extend(self.flush_sender_with_cache(&t).await?);
        }
        let threads: Vec<String> = self.owner_outbox.keys().cloned().collect();
        for t in threads {
            out.extend(self.flush_owner(&t).await?);
        }
        Ok(out)
    }

    /// Write every buffered sender and owner batch after forcing a live
    /// directory refresh for all members (zero-staleness validation).
    pub async fn flush_live(&mut self) -> Result<Vec<FlushedBatch>> {
        self.flush_cache.clear();
        self.flush().await
    }

    /// Write the buffered sender and owner batches of `thread_id` only,
    /// reusing verified peer directory entries within the short-TTL cache.
    pub async fn flush_thread(&mut self, thread_id: &str) -> Result<Vec<FlushedBatch>> {
        let mut out = Vec::new();
        out.extend(self.flush_sender_with_cache(thread_id).await?);
        out.extend(self.flush_owner(thread_id).await?);
        Ok(out)
    }

    /// Write the buffered sender and owner batches of `thread_id` after
    /// forcing a live directory refresh (zero-staleness validation).
    pub async fn flush_thread_live(&mut self, thread_id: &str) -> Result<Vec<FlushedBatch>> {
        self.flush_cache.clear();
        self.flush_thread(thread_id).await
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

    /// Writes the sender buffer of one thread, reusing `flush_cache` within
    /// its short-TTL window.
    pub(super) async fn flush_sender(&mut self, thread_id: &str) -> Result<Option<FlushedBatch>> {
        self.flush_sender_with_cache(thread_id).await
    }

    /// Writes the sender buffer of one thread, reusing flush-validated
    /// `flush_cache` entries within the configured short TTL; on error the
    /// buffer is kept and [`Error::RosterMismatch`] invalidates the cache.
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
        let own = if self.flush_cache.has_fresh_own(now_ms, self.latest, true)
            && self.own_attester_checked
            && let Ok(pub_own) = self.latest_public()
        {
            pub_own
        } else {
            let pub_own = self.own_latest_for_archive().await?;
            self.flush_cache.touch_own(now_ms, self.latest, true);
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
            if let Some(cached) = self.flush_cache.get_peer(now_ms, self.latest, did, true) {
                cached_hits.insert(did.clone(), cached);
            } else if seen_misses.insert(did.clone()) {
                miss_dids.push(did.clone());
            }
        }
        let fetched_list = fetch_peers_bounded(
            self.b.directory.as_ref(),
            miss_dids,
            self.peer_resolve_concurrency,
        )
        .await;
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
                self.flush_cache.insert_peer(
                    now_ms,
                    self.latest,
                    did.clone(),
                    current.clone(),
                    true,
                );
                verified_in_call.insert(did.clone(), current.clone());
                pin_updated = true;
                current
            };
            if current.head != *expected {
                if pin_updated {
                    let _ = self.checkpoint_state();
                }
                self.flush_cache.clear();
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
            self.flush_cache.clear();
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
