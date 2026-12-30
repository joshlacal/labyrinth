//! Sender path: MEK reuse or minting, sealing, batching (SPEC §7.2–7.3,
//! [CB-15], [CB-16], [CB-20]).

use std::collections::{BTreeSet, HashMap, HashSet};

use zeroize::Zeroizing;

use super::Labyrinth;
use crate::async_util::{DEFAULT_CONCURRENCY, join2, map_bounded_all};
use crate::epoch::EpochKeys as _;
use crate::mailbox::EpochPublic;
use crate::mek::{self, Mek, MekRecord};
use crate::message::{
    ArchivedReceipt, ControlSeqMarker, MlsTranscriptBinding, OwnerMessage, SealedMessage,
    seal_sender, seal_sender_committed, seal_sender_control_marker,
    seal_sender_control_marker_unchecked_for_test, seal_sender_mls_bound,
};
use crate::padding::padme_len;
use crate::records::{BATCH_BYTE_BUDGET, Batch, MAX_BATCH_ITEMS, MekDistribution, OwnerBatch};
use crate::sign::TransportSigner;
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

/// Validated, unsealed sender-mode item buffered until [`Labyrinth::flush`]
/// resolves current directory heads, selects/mints a valid MEK, and seals it.
pub(super) struct PendingSenderItem {
    pub(super) message_id: String,
    timestamp: u64,
    payload: PendingOutgoingPayload,
}

enum PendingOutgoingPayload {
    Plain {
        frame: Zeroizing<Vec<u8>>,
    },
    Committed {
        frame_nonce: Zeroizing<[u8; 32]>,
        payload_bytes: Zeroizing<Vec<u8>>,
        receipt: Box<ArchivedReceipt>,
        binding: Option<Box<MlsTranscriptBinding>>,
    },
    ControlMarker {
        marker: Box<ControlSeqMarker>,
        verify_marker: bool,
    },
}

impl PendingSenderItem {
    fn from_outgoing(message_id: &str, timestamp: u64, payload: OutgoingPayload<'_>) -> Self {
        let payload = match payload {
            OutgoingPayload::Plain(frame) => PendingOutgoingPayload::Plain {
                frame: Zeroizing::new(frame.to_vec()),
            },
            OutgoingPayload::Committed {
                frame_nonce,
                payload_bytes,
                receipt,
                binding,
                ..
            } => PendingOutgoingPayload::Committed {
                frame_nonce: Zeroizing::new(*frame_nonce),
                payload_bytes: Zeroizing::new(payload_bytes.to_vec()),
                receipt: Box::new(receipt.clone()),
                binding: binding.cloned().map(Box::new),
            },
            OutgoingPayload::ControlMarker {
                marker,
                verify_marker,
            } => PendingOutgoingPayload::ControlMarker {
                marker: Box::new(marker.clone()),
                verify_marker,
            },
        };
        Self {
            message_id: message_id.to_owned(),
            timestamp,
            payload,
        }
    }

    /// Conservative pre-sealing JSON size estimate for [`BATCH_BYTE_BUDGET`].
    fn estimated_json_len(&self) -> usize {
        let (raw_inner, receipt_overhead) = match &self.payload {
            PendingOutgoingPayload::Plain { frame } => (1 + frame.len(), 0),
            PendingOutgoingPayload::Committed { payload_bytes, .. } => {
                (1 + 32 + payload_bytes.len(), 550)
            }
            PendingOutgoingPayload::ControlMarker { .. } => (160, 0),
        };
        let padded = 4 + padme_len(raw_inner);
        let signed_enc_len = padded + 128;
        signed_enc_len.div_ceil(3) * 4 + self.message_id.len() + 200 + receipt_overhead
    }

    fn seal(
        &self,
        mek: &Mek,
        thread_id: &str,
        transport: &dyn TransportSigner,
    ) -> Result<SealedMessage> {
        match &self.payload {
            PendingOutgoingPayload::Plain { frame } => seal_sender(
                mek,
                thread_id,
                &self.message_id,
                self.timestamp,
                frame,
                transport,
            ),
            PendingOutgoingPayload::Committed {
                frame_nonce,
                payload_bytes,
                receipt,
                binding: Some(mls_binding),
            } => seal_sender_mls_bound(
                mek,
                thread_id,
                &self.message_id,
                self.timestamp,
                frame_nonce,
                payload_bytes,
                receipt,
                mls_binding,
                transport,
            ),
            PendingOutgoingPayload::Committed {
                frame_nonce,
                payload_bytes,
                receipt,
                binding: None,
            } => seal_sender_committed(
                mek,
                thread_id,
                &self.message_id,
                self.timestamp,
                frame_nonce,
                payload_bytes,
                receipt,
                transport,
            ),
            PendingOutgoingPayload::ControlMarker {
                marker,
                verify_marker: true,
            } => seal_sender_control_marker(mek, thread_id, marker, transport),
            PendingOutgoingPayload::ControlMarker {
                marker,
                verify_marker: false,
            } => seal_sender_control_marker_unchecked_for_test(mek, thread_id, marker, transport),
        }
    }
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
        let mut pending_members: Vec<String> = full.iter().map(|(did, _)| did.clone()).collect();
        pending_members.sort_unstable();
        pending_members.dedup();

        let pending_item = PendingSenderItem::from_outgoing(message_id, timestamp, payload);
        let item_size = pending_item.estimated_json_len();

        let mut out = ArchiveOutcome::default();
        if self.outbox.get(thread_id).is_some_and(|v| !v.is_empty()) {
            let members_changed = self.outbox_members.get(thread_id) != Some(&pending_members);
            let pending_bytes: usize = self.outbox.get(thread_id).map_or(0, |v| {
                v.iter().map(PendingSenderItem::estimated_json_len).sum()
            });
            if members_changed
                || (pending_bytes > 0 && pending_bytes + item_size > BATCH_BYTE_BUDGET)
            {
                out.flushed = self.flush_sender(thread_id).await?;
            }
        }
        let (_, mek_written) = self
            .ensure_mek_for_roster(thread_id, &me_public, &full)
            .await?;
        out.mek_written = mek_written;

        if self.outbox.get(thread_id).is_none_or(Vec::is_empty) {
            self.outbox_members
                .insert(thread_id.to_owned(), pending_members);
        }
        let queue = self.outbox.entry(thread_id.to_owned()).or_default();
        queue.push(pending_item);
        if queue.len() >= MAX_BATCH_ITEMS {
            out.flushed = self.flush_sender(thread_id).await?;
        }
        Ok(out)
    }

    async fn ensure_mek_for_roster(
        &mut self,
        thread_id: &str,
        me_public: &EpochPublic,
        full: &[(String, EpochPublic)],
    ) -> Result<(Mek, Option<MekRecord>)> {
        let heads: Vec<[u8; 32]> = full.iter().map(|(_, e)| e.head).collect();
        if let Some(cached) = self.meks.get(thread_id).and_then(|v| {
            v.iter()
                .rev()
                .find(|m| m.reusable_for(&self.did, &heads))
                .cloned()
        }) {
            return Ok((cached, None));
        }
        let (_, keys) = self.my_keys(self.latest).await?;
        self.seed_store_writer_floors();
        let mut written = None;
        for attempt in 0..FLUSH_CONFLICT_MAX_ATTEMPTS {
            let mut m = Mek::generate(&heads)?;
            let rec =
                mek::distribute_labyrinth(thread_id, &mut m, &self.did, me_public, &keys, full)?;
            let wire = MekDistribution::from_record(&rec, Some(me_public), self.now())?;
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
        Ok((m, Some(rec)))
    }

    /// Write every buffered sender and owner batch, isolating per-thread
    /// failures so healthy threads still flush even if one thread fails.
    pub async fn flush(&mut self) -> Result<Vec<FlushedBatch>> {
        self.flush_cache.clear();
        let mut out = Vec::new();
        let mut first_err: Option<Error> = None;
        let threads: Vec<String> = self.outbox.keys().cloned().collect();
        for t in threads {
            match self.flush_sender_with_cache(&t).await {
                Ok(batch) => out.extend(batch),
                Err(err) => {
                    if first_err.is_none() {
                        first_err = Some(err);
                    }
                }
            }
        }
        let threads: Vec<String> = self.owner_outbox.keys().cloned().collect();
        for t in threads {
            match self.flush_owner(&t).await {
                Ok(batch) => out.extend(batch),
                Err(err) => {
                    if first_err.is_none() {
                        first_err = Some(err);
                    }
                }
            }
        }
        self.flush_cache.clear();
        if let Some(err) = first_err {
            return Err(err);
        }
        Ok(out)
    }

    /// Write the buffered sender and owner batches of `thread_id` only.
    pub async fn flush_thread(&mut self, thread_id: &str) -> Result<Vec<FlushedBatch>> {
        self.flush_cache.clear();
        let mut out = Vec::new();
        let mut first_err: Option<Error> = None;
        match self.flush_sender_with_cache(thread_id).await {
            Ok(batch) => out.extend(batch),
            Err(err) => first_err = Some(err),
        }
        match self.flush_owner(thread_id).await {
            Ok(batch) => out.extend(batch),
            Err(err) => {
                if first_err.is_none() {
                    first_err = Some(err);
                }
            }
        }
        self.flush_cache.clear();
        if let Some(err) = first_err {
            return Err(err);
        }
        Ok(out)
    }

    /// Drop and zeroize every buffered, unwritten message of `thread_id`.
    pub fn discard_pending(&mut self, thread_id: &str) -> usize {
        self.flush_cache.clear();
        let sender = self.outbox.remove(thread_id).map_or(0, |v| v.len());
        self.outbox_members.remove(thread_id);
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
    /// per-member directory resolution before selecting/minting a MEK and
    /// sealing the batch.
    pub(super) async fn flush_sender(&mut self, thread_id: &str) -> Result<Option<FlushedBatch>> {
        self.flush_cache.clear();
        let res = self.flush_sender_with_cache(thread_id).await;
        self.flush_cache.clear();
        res
    }

    /// Writes the sender buffer of one thread, reusing `flush_cache` across
    /// multiple threads inside a single [`flush`](Self::flush) pass; on error
    /// the unsealed buffer is kept.
    async fn flush_sender_with_cache(&mut self, thread_id: &str) -> Result<Option<FlushedBatch>> {
        if self.outbox.get(thread_id).is_none_or(Vec::is_empty) {
            return Ok(None);
        }
        let member_dids = self
            .outbox_members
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
        for did in &member_dids {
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
        let mut full = Vec::with_capacity(member_dids.len());
        for did in &member_dids {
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
                let fetched = match self.accept_fetched_peer(item).await {
                    Ok(Some((_, current))) => current,
                    Ok(None) => {
                        if pin_updated {
                            let _ = self.checkpoint_state();
                        }
                        return Err(Error::NotFound("recipient mailbox keys"));
                    }
                    Err(err) => {
                        if pin_updated {
                            let _ = self.checkpoint_state();
                        }
                        return Err(err);
                    }
                };
                self.flush_cache
                    .insert_peer(now_ms, self.latest, did.clone(), fetched.clone());
                verified_in_call.insert(did.clone(), fetched.clone());
                pin_updated = true;
                fetched
            };
            full.push((did.clone(), current));
        }
        if pin_updated {
            self.checkpoint_state()?;
        }
        let (mek, _) = self.ensure_mek_for_roster(thread_id, &own, &full).await?;
        let sealed: Vec<SealedMessage> = {
            let items = self
                .outbox
                .get(thread_id)
                .filter(|items| !items.is_empty())
                .expect("sender buffer checked above");
            items
                .iter()
                .map(|item| item.seal(&mek, thread_id, self.transport.as_ref()))
                .collect::<Result<Vec<_>>>()?
        };
        self.seed_store_writer_floors();
        let mut flushed_rkey = None;
        for attempt in 0..FLUSH_CONFLICT_MAX_ATTEMPTS {
            let batch = Batch::from_messages(thread_id, &sealed, self.now())?;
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
        self.outbox_members.remove(thread_id);
        Ok(Some(FlushedBatch {
            thread_id: thread_id.to_owned(),
            rkey,
            count,
            owner: false,
        }))
    }

    /// Writes the owner buffer of one thread, syncing to the latest epoch and
    /// sealing buffered items immediately before writing; on error the
    /// unsealed buffer is kept.
    pub async fn flush_owner(&mut self, thread_id: &str) -> Result<Option<FlushedBatch>> {
        if self.owner_outbox.get(thread_id).is_none_or(Vec::is_empty) {
            return Ok(None);
        }
        self.sync_epochs_for_archive().await?;
        let epoch = self.epoch_secret(self.latest).await?;
        let sealed: Vec<OwnerMessage> = {
            let items = self
                .owner_outbox
                .get(thread_id)
                .filter(|items| !items.is_empty())
                .expect("owner buffer checked above");
            items
                .iter()
                .map(|item| item.seal(epoch.root(), epoch.seq, thread_id))
                .collect::<Result<Vec<_>>>()?
        };
        let batch = self.write_owner_batch(thread_id, &sealed).await?;
        self.owner_outbox.remove(thread_id);
        Ok(Some(batch))
    }

    pub(super) async fn write_owner_batch(
        &mut self,
        thread_id: &str,
        sealed: &[OwnerMessage],
    ) -> Result<FlushedBatch> {
        self.seed_store_writer_floors();
        let mut flushed_rkey = None;
        for attempt in 0..FLUSH_CONFLICT_MAX_ATTEMPTS {
            let batch = OwnerBatch::from_messages(sealed, self.now())?;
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
        Ok(FlushedBatch {
            thread_id: thread_id.to_owned(),
            rkey,
            count: sealed.len(),
            owner: true,
        })
    }
}
