//! Reader path: loading a thread's history, and owner-mode archiving
//! (SPEC §7.1, §7.4, [CB-22]).

use std::collections::{HashMap, HashSet};

use super::Labyrinth;
use crate::deletion::StoredRedaction;
use crate::epoch::EpochKeys as _;
use crate::mek::{self, Mek, MekSender};
use crate::message::{
    ArchivedReceipt, ControlSeqMarker, MlsTranscriptBinding, OwnerContent, OwnerMessage,
    SealedMessage, SenderContent, open_owner_content, open_sender_committed_with_binding,
    open_sender_content, verify_sender_device,
};
use crate::records::{Batch, BatchEntry, MekDistribution, OwnerBatch};
use crate::store::{
    AuthorQuarantine, QuarantineReason, ServerOrder, Stored, TimeRange, VouchAt, keys_valid_for,
    keys_valid_for_device, push_quarantine,
};
use crate::{Error, Result};

/// Maximum uncached `find_meks` misses tolerated from one batch author in a
/// single `load_thread` pass before quarantining further misses from that author.
const MAX_UNCACHED_MEK_MISSES_PER_AUTHOR: usize = 16;

/// Maximum distinct MEKs of one batch author that a single pass looks up and
/// finds sealed to other accounts only. A member who joined late meets one per
/// roster change before it joined, so this is far above ordinary use; it only
/// bounds the store lookups that one author's records can cause.
const MAX_UNADDRESSED_MEKS_PER_AUTHOR: usize = 1024;

/// Why a MEK id is known to be unavailable for the rest of a pass.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MekMiss {
    /// No MEK record carries this id.
    NotFound,
    /// Every record with this id is authentic and sealed to other accounts,
    /// as expected for history outside this account's membership interval.
    NotRecipient,
    /// Every record with this id was sealed to a pre-cut epoch whose root was
    /// intentionally erased by a Hard Shred Compaction Cut.
    Shredded,
}

impl MekMiss {
    fn error(self) -> Error {
        match self {
            Self::NotFound => Error::NotFound("mek"),
            Self::NotRecipient => Error::NotRecipient,
            Self::Shredded => Error::Shredded,
        }
    }
}

/// MEK lookups that failed during one pass, and what each author has used of
/// its lookup budgets.
#[derive(Default)]
struct MekLookups {
    unavailable: HashMap<[u8; 12], MekMiss>,
    misses: HashMap<String, usize>,
    unaddressed: HashMap<String, usize>,
}

impl MekLookups {
    /// The detail of the budget `author` has used up, if any.
    fn exhausted(&self, author: &str) -> Option<String> {
        let used = |budget: &HashMap<String, usize>| budget.get(author).copied().unwrap_or(0);
        if used(&self.misses) >= MAX_UNCACHED_MEK_MISSES_PER_AUTHOR {
            Some(format!(
                "exceeded {MAX_UNCACHED_MEK_MISSES_PER_AUTHOR} uncached MEK lookups"
            ))
        } else if used(&self.unaddressed) >= MAX_UNADDRESSED_MEKS_PER_AUTHOR {
            Some(format!(
                "exceeded {MAX_UNADDRESSED_MEKS_PER_AUTHOR} MEKs sealed to other accounts"
            ))
        } else {
            None
        }
    }
}

/// Where a loaded message came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MessageSource {
    /// The author's own sender `batch` in the conversation space (v1.1).
    Sender,
    /// A witness copy: another member's receipt-committed message, archived
    /// in the conversation space by a member that received it. Attributed to
    /// the receipt's sender, never to the witness.
    Witness,
    /// An `ownerBatch` in this account's mailbox (v1.0 / re-archive).
    Owner,
}

/// One decrypted message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoadedMessage {
    pub thread_id: String,
    pub message_id: String,
    pub timestamp: u64,
    /// Sender DID: the batch author, or the receipt's sender for a witness
    /// copy. Unattributed legacy owner records carry none.
    pub sender: Option<String>,
    pub frame: Vec<u8>,
    /// Sequencer receipt whose signature and frame commitment were verified.
    /// Absent for uncommitted legacy frames.
    pub archived_receipt: Option<ArchivedReceipt>,
    /// Blinding nonce authenticated together with `archived_receipt`.
    pub frame_nonce: Option<[u8; 32]>,
    /// Verified version-6 MLS transcript binding (`Workstream D §1b`), present
    /// when the item was sealed under `CIPHER_VERSION_SENDER_MLS_BOUND = 6`.
    pub mls_binding: Option<MlsTranscriptBinding>,
    pub source: MessageSource,
    /// True when another, different sender or owner copy with the same
    /// `message_id` was also loaded (from another author, or a differing
    /// owner copy). Both copies are returned; the caller decides which one
    /// MLS vouches for. A witness copy never sets it: one that contradicts
    /// an accepted copy is in [`ThreadHistory::rejected`] instead.
    pub conflict: bool,
}

/// A verified witness copy that was not accepted (ruling 3). The original
/// sender attestation authenticates its message id, but a conflicting copy
/// still never replaces, flags or re-attributes an accepted copy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RejectedCopy {
    pub message_id: String,
    pub timestamp: u64,
    /// The receipt's sender the copy names.
    pub sender: Option<String>,
    pub reason: Rejection,
}

/// Why a witness copy was rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rejection {
    /// An accepted copy with its message id has another frame, nonce,
    /// receipt or sender.
    Contradicts,
    /// An accepted copy with another message id holds its sequencer receipt.
    ReceiptReused,
}

/// A message this device could see but not open.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Undecryptable {
    pub message_id: String,
    pub timestamp: u64,
    pub sender: Option<String>,
    /// [`Error::NotRecipient`] when the MEK was never addressed to this
    /// account (e.g. sent before it joined or after it left).
    pub error: Error,
}

/// A message its author unsent ([CB-38]): its redaction is signed by one
/// of the author's chat devices. Render it as removed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RedactedMessage {
    pub message_id: String,
    pub timestamp: u64,
    pub sender: String,
}

/// An owner-archived message whose cryptographic key material was intentionally
/// erased (via a punctured GGM slot or a Hard Shred Compaction Cut boundary).
/// Contains no plaintext or key material.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShreddedMessage {
    pub message_id: String,
    pub timestamp: u64,
}

/// Per-writer shard read outcome reported on [`ThreadHistory`] (`CB-45`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShardReadStatus {
    pub writer_did: String,
    pub ok: bool,
    pub error: Option<String>,
}

/// A verified, decrypted `I13` control-entry sequence marker (`P2-6`).
///
/// Kept strictly separate from [`ThreadHistory::messages`] so UI layers and
/// message importers never mistake a Commit/Reset/control entry for a chat
/// message, while [`detect_receipt_seq_gaps`] accounts for its verified `seq`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoadedControlMarker {
    pub thread_id: String,
    pub message_id: String,
    pub timestamp: u64,
    pub marker: ControlSeqMarker,
    /// Writer DID of the batch that archived this marker (or own DID for owner batches).
    pub archived_by: Option<String>,
    pub source: MessageSource,
}

/// Result of [`Labyrinth::load_thread`], ordered by `(timestamp, messageId)`.
#[derive(Clone, Debug, Default)]
pub struct ThreadHistory {
    pub messages: Vec<LoadedMessage>,
    /// Verified non-application control-entry sequence markers (`P2-6`, `I13`).
    pub control_markers: Vec<LoadedControlMarker>,
    pub undecryptable: Vec<Undecryptable>,
    /// Owner-archived items whose cryptographic key material was intentionally
    /// erased (punctured GGM slot or pre-cut evicted epoch).
    pub shredded: Vec<ShreddedMessage>,
    /// Items unsent by their author ([CB-38]).
    pub redacted: Vec<RedactedMessage>,
    /// Message ids hidden by this account's delete-for-me tombstones
    /// ([CB-38]).
    pub deleted_for_me: Vec<String>,
    /// Witness copies that contradict an accepted copy (ruling 3).
    pub rejected: Vec<RejectedCopy>,
    /// Authors whose malformed records, unverifiable redactions, non-member
    /// batches, out-of-range timestamps, or excessive MEK misses were isolated
    /// during this read without aborting sibling authors' history.
    pub quarantined: Vec<AuthorQuarantine>,
    /// False if the conversation space refused reads ([`Error::Forbidden`]);
    /// only owner-archived messages are then included.
    pub space_readable: bool,
    /// Per-writer shard read statuses observed while loading this thread (`CB-45`).
    pub shard_statuses: Vec<ShardReadStatus>,
    /// Missing `I13` receipt sequence numbers detected as gaps between verified
    /// receipt sequences (`CB-45`, `P2-6`).
    pub missing_receipt_seqs: Vec<u64>,
}

/// A delete-for-me tombstone: `(messageId, only copies from this author)`.
pub(super) type Tombstone = (String, Option<String>);

#[derive(Default)]
pub(super) struct ReadDirectoryCache {
    archived: Vec<labyrinth_protocol::MemberDeviceKeyBinding>,
    leaves: HashMap<String, Option<Vec<crate::store::MemberDeviceKey>>>,
    transport_keys: HashMap<String, Vec<crate::store::ChatDeviceKey>>,
    /// Tracks DIDs already resolved from `archived` so a cache miss on a newly
    /// rotated device key can fall back to live `directory` once if online.
    leaves_from_archive: HashSet<String>,
    keys_from_archive: HashSet<String>,
    /// Tracks DIDs whose `transport_keys` entry was synthesized from `archived`
    /// and has not yet been replaced by a live `device_transport_keys` fetch.
    keys_archived_only: HashSet<String>,
    /// Own `EpochPublic` records cached by epoch sequence for this read pass.
    own_epochs: HashMap<u64, crate::mailbox::EpochPublic>,
}

impl ReadDirectoryCache {
    pub(super) fn for_thread(
        bindings: Option<&Vec<labyrinth_protocol::MemberDeviceKeyBinding>>,
    ) -> Self {
        Self {
            archived: bindings.cloned().unwrap_or_default(),
            ..Self::default()
        }
    }

    fn has_archived_for(&self, did: &str) -> bool {
        self.archived.iter().any(|b| b.account_did == did)
    }

    async fn member_leaves(
        &mut self,
        directory: &dyn crate::store::MailboxDirectory,
        thread_id: &str,
        did: &str,
    ) -> Result<Option<&[crate::store::MemberDeviceKey]>> {
        if !self.leaves.contains_key(did) {
            let archived_for_did: Vec<crate::store::MemberDeviceKey> = self
                .archived
                .iter()
                .filter(|b| b.account_did == did)
                .map(|b| crate::store::MemberDeviceKey {
                    key: b.signing_public_key,
                    joined_chat_seq: b.joined_seq,
                    removed_chat_seq: b.removed_seq,
                    device_id: Some(b.device_id.clone()),
                })
                .collect();
            if !archived_for_did.is_empty() {
                self.leaves.insert(did.to_owned(), Some(archived_for_did));
                self.leaves_from_archive.insert(did.to_owned());
            } else {
                let fetched = match directory.member_device_keys(thread_id, did).await {
                    Ok(v) => v,
                    Err(Error::Backend(_) | Error::NotSupported(_))
                        if !self.archived.is_empty() =>
                    {
                        Some(Vec::new())
                    }
                    Err(err) => return Err(err),
                };
                self.leaves.insert(did.to_owned(), fetched);
            }
        }
        Ok(self.leaves.get(did).and_then(|v| v.as_deref()))
    }

    async fn device_keys(
        &mut self,
        directory: &dyn crate::store::MailboxDirectory,
        did: &str,
    ) -> Result<&[crate::store::ChatDeviceKey]> {
        if !self.transport_keys.contains_key(did) {
            let archived_for_did: Vec<crate::store::ChatDeviceKey> = self
                .archived
                .iter()
                .filter(|b| b.account_did == did)
                .map(|b| crate::store::ChatDeviceKey {
                    key: b.signing_public_key,
                    removed_at: None,
                    device_id: Some(b.device_id.clone()),
                    status: crate::store::ChatDeviceStatus::Active,
                })
                .collect();
            if !archived_for_did.is_empty() {
                self.transport_keys.insert(did.to_owned(), archived_for_did);
                self.keys_from_archive.insert(did.to_owned());
                self.keys_archived_only.insert(did.to_owned());
            } else {
                let fetched = directory.device_transport_keys(did).await?;
                self.transport_keys.insert(did.to_owned(), fetched);
            }
        }
        Ok(self.transport_keys.get(did).map_or(&[], Vec::as_slice))
    }

    /// Refresh live directory leaves/keys for `did` only if archived bindings
    /// lacked a specific device/key and live DS is reachable (never aborts on dead DS).
    async fn try_refresh_live(
        &mut self,
        directory: &dyn crate::store::MailboxDirectory,
        thread_id: &str,
        did: &str,
    ) {
        if self.leaves_from_archive.remove(did)
            && let Ok(Some(live_leaves)) = directory.member_device_keys(thread_id, did).await
        {
            self.leaves.insert(did.to_owned(), Some(live_leaves));
        }
        if self.keys_from_archive.remove(did)
            && let Ok(live_keys) = directory.device_transport_keys(did).await
        {
            self.transport_keys.insert(did.to_owned(), live_keys);
            self.keys_archived_only.remove(did);
        }
    }

    /// Evaluates [`keys_valid_for`] against cached `transport_keys` (and
    /// cached `leaves` when `with_leaves` is true), preserving the exact
    /// `[CB-18]`/`[CB-27]`/`[CB-38]` filtering rules of `Labyrinth::transport_keys`.
    fn eval_transport_keys(&self, did: &str, with_leaves: bool, at: VouchAt) -> Vec<[u8; 32]> {
        let keys = self.transport_keys.get(did).map_or(&[][..], Vec::as_slice);
        let leaves = if with_leaves {
            self.leaves.get(did).and_then(|v| v.as_deref())
        } else {
            None
        };
        match (with_leaves, at) {
            (true, VouchAt::Server(o)) => keys_valid_for(keys, leaves, VouchAt::Server(o)),
            (true, VouchAt::Current) => keys_valid_for(keys, leaves, VouchAt::Current),
            (true, VouchAt::SenderClaim(claim_ms)) => {
                let filtered: Vec<_> = match leaves {
                    Some(l) => keys
                        .iter()
                        .filter(|k| {
                            l.iter()
                                .any(|m| m.key == k.key && m.removed_chat_seq.is_none())
                        })
                        .cloned()
                        .collect(),
                    None => keys.to_vec(),
                };
                keys_valid_for(&filtered, None, VouchAt::SenderClaim(claim_ms))
            }
            (false, VouchAt::Server(mut o)) => {
                if self.keys_archived_only.contains(did)
                    && let Some(seq) = o.chat_seq
                {
                    return keys
                        .iter()
                        .filter(|k| {
                            self.archived.iter().any(|b| {
                                b.account_did == did
                                    && b.signing_public_key == k.key
                                    && b.active_at(seq)
                            })
                        })
                        .map(|k| k.key)
                        .collect();
                }
                o.chat_seq = None;
                keys_valid_for(keys, None, VouchAt::Server(o))
            }
            (false, VouchAt::Current) if self.keys_archived_only.contains(did) => keys
                .iter()
                .filter(|k| {
                    self.archived.iter().any(|b| {
                        b.account_did == did
                            && b.signing_public_key == k.key
                            && b.removed_seq.is_none()
                    })
                })
                .map(|k| k.key)
                .collect(),
            (false, other) => keys_valid_for(keys, None, other),
        }
    }

    /// Returns whether `key` is a valid transport key for `did` at `at` using
    /// cached `device_transport_keys` (and `member_device_keys` when
    /// `check_thread_leaves` is true), falling back to a single
    /// [`try_refresh_live`](Self::try_refresh_live) when archived bindings miss
    /// a newly rotated device key.
    async fn has_valid_transport_key(
        &mut self,
        directory: &dyn crate::store::MailboxDirectory,
        thread_id: &str,
        did: &str,
        check_thread_leaves: bool,
        at: VouchAt,
        key: &[u8; 32],
    ) -> Result<bool> {
        let _ = self.device_keys(directory, did).await?;
        if check_thread_leaves {
            let _ = self.member_leaves(directory, thread_id, did).await?;
        }
        if self
            .eval_transport_keys(did, check_thread_leaves, at)
            .contains(key)
        {
            return Ok(true);
        }
        if self.has_archived_for(did) {
            let explicitly_removed = check_thread_leaves
                && self.archived.iter().any(|b| {
                    b.account_did == did
                        && b.signing_public_key == *key
                        && match at {
                            VouchAt::Server(ServerOrder {
                                chat_seq: Some(seq),
                                ..
                            }) => !b.active_at(seq),
                            VouchAt::Current => b.removed_seq.is_some(),
                            _ => false,
                        }
                });
            if !explicitly_removed {
                self.try_refresh_live(directory, thread_id, did).await;
                return Ok(self
                    .eval_transport_keys(did, check_thread_leaves, at)
                    .contains(key));
            }
        }
        Ok(false)
    }

    fn own_epoch_public(&self, seq: u64) -> Option<&crate::mailbox::EpochPublic> {
        self.own_epochs.get(&seq)
    }

    fn insert_own_epoch_public(&mut self, seq: u64, public: crate::mailbox::EpochPublic) {
        self.own_epochs.insert(seq, public);
    }
}

pub(super) fn detect_receipt_seq_gaps(
    messages: &[LoadedMessage],
    control_markers: &[LoadedControlMarker],
) -> Vec<u64> {
    let mut seqs: Vec<u64> = messages
        .iter()
        .filter_map(|m| m.archived_receipt.as_ref().map(|r| r.signed.payload.seq))
        .chain(control_markers.iter().map(|c| c.marker.seq))
        .collect();
    seqs.sort_unstable();
    seqs.dedup();
    let mut gaps = Vec::new();
    for pair in seqs.windows(2) {
        for missing in (pair[0] + 1)..pair[1] {
            gaps.push(missing);
        }
    }
    gaps
}

fn populate_shard_statuses(
    batch_authors: &[String],
    quarantined: &[AuthorQuarantine],
) -> Vec<ShardReadStatus> {
    let mut by_author: std::collections::BTreeMap<String, ShardReadStatus> =
        std::collections::BTreeMap::new();
    for author in batch_authors {
        by_author
            .entry(author.clone())
            .or_insert_with(|| ShardReadStatus {
                writer_did: author.clone(),
                ok: true,
                error: None,
            });
    }
    for q in quarantined {
        by_author.insert(
            q.author.clone(),
            ShardReadStatus {
                writer_did: q.author.clone(),
                ok: false,
                error: Some(q.detail.clone()),
            },
        );
    }
    by_author.into_values().collect()
}
pub(super) type Keep<'a> = &'a (dyn Fn(&str, u64) -> bool + Sync);

#[allow(clippy::large_enum_variant)]
pub(super) enum OpenedSealed {
    Plain(Vec<u8>),
    Committed {
        frame_nonce: [u8; 32],
        frame: Vec<u8>,
        receipt: ArchivedReceipt,
        mls_binding: Option<MlsTranscriptBinding>,
        /// The receipt's sender DID: the batch author, or the original
        /// sender of a witness copy.
        sender: String,
    },
    ControlMarker(Box<ControlSeqMarker>),
}

/// Sender batch wrapper that decodes `Batch::into_entries` at most once across
/// `compute_receipts_required` and `open_batches`.
pub(super) struct DecodedSenderBatch {
    pub(super) author: String,
    pub(super) rkey: String,
    pub(super) order: Option<ServerOrder>,
    pub(super) thread_id: String,
    raw: Option<Batch>,
    decoded: Option<Result<Vec<BatchEntry>>>,
}

impl DecodedSenderBatch {
    pub(super) fn from_stored(stored: Stored<Batch>) -> Self {
        let thread_id = stored.value.thread_id.clone();
        Self {
            author: stored.author,
            rkey: stored.rkey,
            order: stored.order,
            thread_id,
            raw: Some(stored.value),
            decoded: None,
        }
    }

    pub(super) fn entries(&mut self) -> &Result<Vec<BatchEntry>> {
        if self.decoded.is_none() {
            let res = match self.raw.take() {
                Some(batch) => batch.into_entries(),
                None => Err(Error::Malformed("batch already consumed")),
            };
            self.decoded = Some(res);
        }
        self.decoded.as_ref().expect("decoded just populated")
    }

    pub(super) fn into_entries(mut self) -> Result<Vec<BatchEntry>> {
        if let Some(res) = self.decoded.take() {
            return res;
        }
        match self.raw.take() {
            Some(batch) => batch.into_entries(),
            None => Err(Error::Malformed("batch already consumed")),
        }
    }
}

/// Owner batch wrapper that decodes `OwnerBatch::to_messages` at most once
/// across `compute_receipts_required` and `open_owner_batches`.
pub(super) struct DecodedOwnerBatch {
    pub(super) thread_id: String,
    raw: Option<OwnerBatch>,
    decoded: Option<Result<Vec<OwnerMessage>>>,
}

impl DecodedOwnerBatch {
    pub(super) fn from_stored(stored: Stored<OwnerBatch>) -> Self {
        let thread_id = stored.value.thread_id.clone();
        Self {
            thread_id,
            raw: Some(stored.value),
            decoded: None,
        }
    }

    pub(super) fn messages(&mut self) -> &Result<Vec<OwnerMessage>> {
        if self.decoded.is_none() {
            let res = match self.raw.take() {
                Some(batch) => batch.to_messages(),
                None => Err(Error::Malformed("owner batch already consumed")),
            };
            self.decoded = Some(res);
        }
        self.decoded.as_ref().expect("decoded just populated")
    }

    pub(super) fn into_messages(mut self) -> Result<Vec<OwnerMessage>> {
        if let Some(res) = self.decoded.take() {
            return res;
        }
        match self.raw.take() {
            Some(batch) => batch.to_messages(),
            None => Err(Error::Malformed("owner batch already consumed")),
        }
    }
}

/// Controls which `ownerBatch` items `open_owner_batches` decrypts and verifies.
#[derive(Clone, Copy)]
pub(super) enum OwnerReadMode<'a> {
    /// Decrypt and verify all selected owner records (`load_owner_thread`,
    /// `open_owner_record`, archive/re-archive, or unreadable conversation Space).
    Full,
    /// Readable conversation Space (`space_readable == true`):
    /// skip committed messages already in `space_message_ids` and control markers
    /// already in `space_control_seqs`, while opening missing owner records,
    /// shredded markers, and delete-for-me tombstones.
    FillSpaceGaps {
        space_message_ids: &'a HashSet<String>,
        space_control_seqs: &'a HashSet<u64>,
    },
}

/// Poll two futures concurrently to completion without external runtime crates
/// and without `unsafe` code (`#![forbid(unsafe_code)]`, `wasm32`-safe).
async fn join2<F1, F2>(f1: F1, f2: F2) -> (F1::Output, F2::Output)
where
    F1: core::future::Future,
    F2: core::future::Future,
{
    let mut f1 = core::pin::pin!(f1);
    let mut f2 = core::pin::pin!(f2);
    let mut out1 = None;
    let mut out2 = None;
    core::future::poll_fn(|cx| {
        if out1.is_none()
            && let core::task::Poll::Ready(v) = f1.as_mut().poll(cx)
        {
            out1 = Some(v);
        }
        if out2.is_none()
            && let core::task::Poll::Ready(v) = f2.as_mut().poll(cx)
        {
            out2 = Some(v);
        }
        if out1.is_some() && out2.is_some() {
            core::task::Poll::Ready((out1.take().unwrap(), out2.take().unwrap()))
        } else {
            core::task::Poll::Pending
        }
    })
    .await
}

impl Labyrinth {
    /// Determines whether `thread_id` requires `I13` sequencer receipts:
    /// either the directory already serves a `sequencer_receipt_key` for `thread_id`,
    /// or at least one non-quarantined participant's item in `sender_batches` /
    /// `owner_batches` carries a cryptographically valid ES256 sequencer receipt.
    pub(super) async fn compute_receipts_required(
        &mut self,
        thread_id: &str,
        sender_batches: &mut [DecodedSenderBatch],
        owner_batches: &mut [DecodedOwnerBatch],
        dir_cache: &mut ReadDirectoryCache,
        roster_membership: &mut HashMap<String, bool>,
    ) -> Result<bool> {
        if self.receipt_required(thread_id).await? {
            return Ok(true);
        }
        let leaves_tracked = if !sender_batches.is_empty() {
            match dir_cache
                .member_leaves(self.b.directory.as_ref(), thread_id, &self.did)
                .await?
            {
                Some(own_leaves) => {
                    roster_membership.insert(self.did.clone(), !own_leaves.is_empty());
                    true
                }
                None => false,
            }
        } else {
            false
        };

        for b in sender_batches.iter_mut() {
            if b.thread_id != thread_id {
                continue;
            }
            if leaves_tracked {
                let is_member = if let Some(&m) = roster_membership.get(&b.author) {
                    m
                } else {
                    let m = dir_cache
                        .member_leaves(self.b.directory.as_ref(), thread_id, &b.author)
                        .await?
                        .is_some_and(|l| !l.is_empty());
                    roster_membership.insert(b.author.clone(), m);
                    m
                };
                if !is_member {
                    continue;
                }
            }
            let Ok(entries) = b.entries() else {
                continue;
            };
            for entry in entries {
                if let BatchEntry::Sealed(s) = entry
                    && let Some(ref archived) = s.sequencer_receipt
                    && self
                        .verify_and_remember_receipt(thread_id, &archived.signed)
                        .await
                        .is_ok()
                {
                    return Ok(true);
                }
            }
        }

        for b in owner_batches.iter_mut() {
            if b.thread_id != thread_id {
                continue;
            }
            let Ok(msgs) = b.messages() else {
                continue;
            };
            for m in msgs {
                if m.thread_id == thread_id
                    && let Some(ref archived) = m.sequencer_receipt
                    && self
                        .verify_and_remember_receipt(thread_id, &archived.signed)
                        .await
                        .is_ok()
                {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    /// Read only this account's authenticated owner archive, without consulting
    /// a conversation Space that may no longer exist or admit this account.
    pub async fn load_owner_thread(&mut self, thread_id: &str) -> Result<ThreadHistory> {
        self.seed_store_writer_floors();
        let mut batches: Vec<DecodedOwnerBatch> = self
            .b
            .mailbox
            .list_owner_batches(thread_id, TimeRange::ALL)
            .await?
            .into_iter()
            .map(DecodedOwnerBatch::from_stored)
            .collect();
        self.sync_store_writer_floors()?;
        let mut dir_cache =
            ReadDirectoryCache::for_thread(self.member_device_bindings.get(thread_id));
        let mut roster_membership = HashMap::new();
        let receipts_required = self
            .compute_receipts_required(
                thread_id,
                &mut [],
                &mut batches,
                &mut dir_cache,
                &mut roster_membership,
            )
            .await?;
        let mut history = ThreadHistory::default();
        let tombstones = self
            .open_owner_batches(
                thread_id,
                batches,
                &|_, _| true,
                None,
                &mut history,
                receipts_required,
                &mut dir_cache,
                OwnerReadMode::Full,
            )
            .await?;
        finish(&mut history, &tombstones);
        history.missing_receipt_seqs =
            detect_receipt_seq_gaps(&history.messages, &history.control_markers);
        Ok(history)
    }

    /// Open an explicitly supplied owner record with the same checks as history.
    pub async fn open_owner_record(&mut self, batch: OwnerBatch) -> Result<ThreadHistory> {
        let thread_id = batch.thread_id.clone();
        let stored = Stored {
            author: self.did.clone(),
            rkey: String::new(),
            order: None,
            value: batch,
        };
        let mut slice = vec![DecodedOwnerBatch::from_stored(stored)];
        let mut dir_cache =
            ReadDirectoryCache::for_thread(self.member_device_bindings.get(&thread_id));
        let mut roster_membership = HashMap::new();
        let receipts_required = self
            .compute_receipts_required(
                &thread_id,
                &mut [],
                &mut slice,
                &mut dir_cache,
                &mut roster_membership,
            )
            .await?;
        let mut history = ThreadHistory::default();
        let tombstones = self
            .open_owner_batches(
                &thread_id,
                slice,
                &|_, _| true,
                None,
                &mut history,
                receipts_required,
                &mut dir_cache,
                OwnerReadMode::Full,
            )
            .await?;
        finish(&mut history, &tombstones);
        history.missing_receipt_seqs =
            detect_receipt_seq_gaps(&history.messages, &history.control_markers);
        Ok(history)
    }

    /// Load and decrypt every message of `thread_id` in `range`.
    ///
    /// Redactions and owner tombstones are reconciled over the complete thread
    /// before the display range is applied. Otherwise an older unsend/delete
    /// can be omitted while a newer witness copy is returned.
    pub async fn load_thread(
        &mut self,
        thread_id: &str,
        range: TimeRange,
    ) -> Result<ThreadHistory> {
        let mut h = ThreadHistory {
            space_readable: true,
            ..ThreadHistory::default()
        };
        self.seed_store_writer_floors();
        let (batches_res, owner_res) = join2(
            self.b
                .threads
                .list_batches_quarantined(thread_id, None, TimeRange::ALL),
            self.b.mailbox.list_owner_batches(thread_id, TimeRange::ALL),
        )
        .await;
        let batches = self.readable_quarantined(&mut h, batches_res)?;
        let batch_authors: Vec<String> = batches.iter().map(|b| b.author.clone()).collect();
        let owner = owner_res?;
        self.sync_store_writer_floors()?;
        let mut decoded_batches: Vec<DecodedSenderBatch> = batches
            .into_iter()
            .map(DecodedSenderBatch::from_stored)
            .collect();
        let mut decoded_owner: Vec<DecodedOwnerBatch> = owner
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
        let keep = |_: &str, ts: u64| range.contains(ts);
        self.open_batches(
            thread_id,
            decoded_batches,
            &keep,
            None,
            &mut h,
            true,
            receipts_required,
            &mut dir_cache,
            &mut roster_membership,
        )
        .await?;
        let space_message_ids: HashSet<String> =
            h.messages.iter().map(|m| m.message_id.clone()).collect();
        let space_control_seqs: HashSet<u64> =
            h.control_markers.iter().map(|c| c.marker.seq).collect();
        // An admitted Space is authoritative for message copies it already
        // supplies. Whenever `space_readable` is true, use set-difference gap
        // filling so committed owner copies already in `space_message_ids` and
        // control markers already in `space_control_seqs` skip decryption and
        // directory verification, while missing edge/interior sequences,
        // owner-only records, shredded markers, and tombstones are still read
        // (`CB-45`, `P2-6`).
        let owner_mode = if !h.space_readable {
            OwnerReadMode::Full
        } else {
            OwnerReadMode::FillSpaceGaps {
                space_message_ids: &space_message_ids,
                space_control_seqs: &space_control_seqs,
            }
        };
        let tombstones = self
            .open_owner_batches(
                thread_id,
                decoded_owner,
                &keep,
                None,
                &mut h,
                receipts_required,
                &mut dir_cache,
                owner_mode,
            )
            .await?;
        self.sync_store_writer_floors()?;
        finish(&mut h, &tombstones);
        h.shard_statuses = populate_shard_statuses(&batch_authors, &h.quarantined);
        h.missing_receipt_seqs = detect_receipt_seq_gaps(&h.messages, &h.control_markers);
        Ok(h)
    }

    /// A sender-batch listing with per-author quarantine reporting; `Forbidden`
    /// (removed from a Space) degrades to the owner archive and clears
    /// `h.space_readable`.
    pub(super) fn readable_quarantined(
        &self,
        h: &mut ThreadHistory,
        r: Result<(Vec<Stored<Batch>>, Vec<AuthorQuarantine>)>,
    ) -> Result<Vec<Stored<Batch>>> {
        match r {
            Ok((b, quarantined)) => {
                for q in quarantined {
                    push_quarantine(&mut h.quarantined, q.author, q.reason, q.detail);
                }
                Ok(b)
            }
            Err(Error::Forbidden) => {
                h.space_readable = false;
                Ok(Vec::new())
            }
            Err(e) => Err(e),
        }
    }

    /// Opens every item of `batches` that `keep(messageId, timestamp)`
    /// selects into `h`, in server admission order, so witness copies reach
    /// [`finish`] earliest-admitted first. Malformed batches, unverifiable
    /// redactions, non-participant authors, out-of-range timestamps, and
    /// excessive MEK misses are isolated per author in `h.quarantined`.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn open_batches(
        &mut self,
        thread_id: &str,
        mut batches: Vec<DecodedSenderBatch>,
        keep: Keep<'_>,
        keep_id: Option<&(dyn Fn(&str) -> bool + Sync)>,
        h: &mut ThreadHistory,
        _strict: bool,
        receipts_required: bool,
        dir_cache: &mut ReadDirectoryCache,
        roster_membership: &mut HashMap<String, bool>,
    ) -> Result<()> {
        let mut meks_dirty = false;
        let res: Result<()> = async {
            batches.sort_by_key(|b| b.order.map(|o| o.labyrinth_seq));
            let mut leaves_tracked = false;
            if !batches.is_empty() {
                match dir_cache
                    .member_leaves(self.b.directory.as_ref(), thread_id, &self.did)
                    .await?
                {
                    Some(own_leaves) => {
                        leaves_tracked = true;
                        roster_membership.insert(self.did.clone(), !own_leaves.is_empty());
                    }
                    None if receipts_required => {
                        return Err(Error::DirectoryIncomplete {
                            pds_present: true,
                            ds_present: false,
                        });
                    }
                    None => {}
                }
            }
            let mut mek_lookups = MekLookups::default();
            for b in batches {
                if leaves_tracked {
                    let is_member = if let Some(is_member) = roster_membership.get(&b.author) {
                        *is_member
                    } else {
                        let is_member = dir_cache
                            .member_leaves(self.b.directory.as_ref(), thread_id, &b.author)
                            .await?
                            .is_some_and(|leaves| !leaves.is_empty());
                        roster_membership.insert(b.author.clone(), is_member);
                        is_member
                    };
                    if !is_member {
                        let b_author = b.author.clone();
                        push_quarantine(
                            &mut h.quarantined,
                            b_author.clone(),
                            QuarantineReason::NonParticipant,
                            "batch author is not a conversation participant",
                        );
                        if !receipts_required
                            && b.thread_id == thread_id
                            && let Ok(items) = b.into_entries()
                        {
                            for entry in items {
                                if let BatchEntry::Sealed(s) = entry
                                    && keep(&s.message_id, s.timestamp)
                                {
                                    h.undecryptable.push(Undecryptable {
                                        message_id: s.message_id,
                                        timestamp: s.timestamp,
                                        sender: Some(b_author.clone()),
                                        error: Error::BadPublicKey,
                                    });
                                }
                            }
                        }
                        continue;
                    }
                }
                let b_author = b.author.clone();
                let b_rkey = b.rkey.clone();
                let b_order = b.order;
                let author = Some(b_author.clone());
                let items = if b.thread_id == thread_id {
                    b.into_entries()
                } else {
                    Err(Error::Malformed("batch filed under another thread"))
                };
                let items = match items {
                    Ok(items) => items,
                    Err(error) => {
                        push_quarantine(
                            &mut h.quarantined,
                            b_author,
                            QuarantineReason::MalformedRecord,
                            error.to_string(),
                        );
                        h.undecryptable.push(Undecryptable {
                            message_id: format!("batch:{b_rkey}"),
                            timestamp: 0,
                            sender: author,
                            error,
                        });
                        continue;
                    }
                };
                for entry in items {
                    let entry_id = match &entry {
                        BatchEntry::Sealed(s) => s.message_id.as_str(),
                        BatchEntry::Redacted { message_id, .. } => message_id.as_str(),
                    };
                    if keep_id.is_some_and(|pred| !pred(entry_id)) {
                        continue;
                    }
                    if matches!(&entry, BatchEntry::Sealed(s) if !keep(&s.message_id, s.timestamp))
                    {
                        continue;
                    }
                    let s = match entry {
                        BatchEntry::Sealed(s) => s,
                        BatchEntry::Redacted {
                            message_id,
                            timestamp,
                            redaction,
                        } => {
                            if self
                                .verify_redaction(
                                    thread_id,
                                    &b_author,
                                    &message_id,
                                    &redaction,
                                    dir_cache,
                                )
                                .await
                            {
                                h.redacted.push(RedactedMessage {
                                    message_id,
                                    timestamp,
                                    sender: b_author.clone(),
                                });
                            } else {
                                push_quarantine(
                                    &mut h.quarantined,
                                    b_author.clone(),
                                    QuarantineReason::InvalidRedaction,
                                    format!("unverifiable redaction on {message_id}"),
                                );
                                h.undecryptable.push(Undecryptable {
                                    message_id,
                                    timestamp,
                                    sender: author.clone(),
                                    error: Error::BadSignature,
                                });
                            }
                            continue;
                        }
                    };
                    if s.timestamp > i64::MAX as u64 {
                        push_quarantine(
                            &mut h.quarantined,
                            b_author.clone(),
                            QuarantineReason::TimestampOutOfRange,
                            format!("timestamp {} exceeds i64::MAX", s.timestamp),
                        );
                        h.undecryptable.push(Undecryptable {
                            message_id: s.message_id.clone(),
                            timestamp: s.timestamp,
                            sender: author.clone(),
                            error: Error::Malformed("timestamp exceeds i64::MAX"),
                        });
                        continue;
                    }
                    let at = VouchAt::of(b_order, s.timestamp);
                    match self
                        .open_sealed_bounded(
                            thread_id,
                            &b_author,
                            &s,
                            at,
                            receipts_required,
                            dir_cache,
                            &mut mek_lookups,
                            &mut h.quarantined,
                            &mut meks_dirty,
                        )
                        .await
                    {
                        Ok(opened) => match opened {
                            OpenedSealed::Plain(frame) => {
                                h.messages.push(LoadedMessage {
                                    thread_id: thread_id.to_owned(),
                                    message_id: s.message_id.clone(),
                                    timestamp: s.timestamp,
                                    sender: Some(b_author.clone()),
                                    frame,
                                    archived_receipt: None,
                                    frame_nonce: None,
                                    mls_binding: None,
                                    source: MessageSource::Sender,
                                    conflict: false,
                                });
                            }
                            OpenedSealed::Committed {
                                frame,
                                receipt,
                                frame_nonce,
                                mls_binding,
                                sender,
                            } => {
                                let source = if sender == b_author {
                                    MessageSource::Sender
                                } else {
                                    MessageSource::Witness
                                };
                                h.messages.push(LoadedMessage {
                                    thread_id: thread_id.to_owned(),
                                    message_id: s.message_id.clone(),
                                    timestamp: s.timestamp,
                                    sender: Some(sender),
                                    frame,
                                    archived_receipt: Some(receipt),
                                    frame_nonce: Some(frame_nonce),
                                    mls_binding,
                                    source,
                                    conflict: false,
                                });
                            }
                            OpenedSealed::ControlMarker(marker) => {
                                h.control_markers.push(LoadedControlMarker {
                                    thread_id: thread_id.to_owned(),
                                    message_id: s.message_id.clone(),
                                    timestamp: s.timestamp,
                                    marker: *marker,
                                    archived_by: Some(b_author.clone()),
                                    source: MessageSource::Sender,
                                });
                            }
                        },
                        Err(error) => h.undecryptable.push(Undecryptable {
                            message_id: s.message_id.clone(),
                            timestamp: s.timestamp,
                            sender: author.clone(),
                            error,
                        }),
                    }
                }
            }
            Ok(())
        }
        .await;
        if meks_dirty {
            let checkpoint = self.checkpoint_state();
            res?;
            checkpoint?;
        } else {
            res?;
        }
        Ok(())
    }

    /// Whether `redaction` is a verified unsend of `message_id` on
    /// `author`'s item ([CB-38]). Only the author's own signed redaction
    /// counts; a server removal never does (G16).
    async fn verify_redaction(
        &self,
        thread_id: &str,
        author: &str,
        message_id: &str,
        redaction: &StoredRedaction,
        dir_cache: &mut ReadDirectoryCache,
    ) -> bool {
        match redaction {
            StoredRedaction::Author(r) => {
                self.redaction_by_author(thread_id, author, message_id, r, dir_cache)
                    .await
            }
            StoredRedaction::Unsigned { .. } => false,
        }
    }

    /// [CB-38]: the redaction is signed by a chat device of `author` that
    /// was valid when the server applied it (now, without a stamp).
    async fn redaction_by_author(
        &self,
        thread_id: &str,
        author: &str,
        message_id: &str,
        r: &crate::deletion::Redaction,
        dir_cache: &mut ReadDirectoryCache,
    ) -> bool {
        if r.verify(author, thread_id, message_id).is_err() {
            return false;
        }
        let at = r
            .redacted_at
            .as_deref()
            .and_then(|t| crate::records::ms_from_datetime(t).ok())
            .map_or(VouchAt::Current, VouchAt::SenderClaim);
        if self.has_archived_member_key(Some(thread_id), author, &r.transport_public_key, at) {
            return true;
        }
        dir_cache
            .has_valid_transport_key(
                self.b.directory.as_ref(),
                thread_id,
                author,
                false,
                at,
                &r.transport_public_key,
            )
            .await
            .unwrap_or(false)
    }

    fn has_archived_member_key(
        &self,
        thread_id: Option<&str>,
        did: &str,
        key: &[u8; 32],
        at: VouchAt,
    ) -> bool {
        let check = |bindings: &[labyrinth_protocol::MemberDeviceKeyBinding]| -> bool {
            bindings.iter().any(|b| {
                b.account_did == did
                    && b.signing_public_key == *key
                    && match at {
                        VouchAt::Server(ServerOrder {
                            chat_seq: Some(seq),
                            ..
                        }) => b.active_at(seq),
                        VouchAt::Current => b.removed_seq.is_none(),
                        _ => true,
                    }
            })
        };
        match thread_id {
            Some(tid) => self
                .member_device_bindings
                .get(tid)
                .is_some_and(|bs| check(bs)),
            None => self.member_device_bindings.values().any(|bs| check(bs)),
        }
    }

    /// Opens my owner batches into `h`; returns the delete-for-me
    /// tombstones among them.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn open_owner_batches(
        &mut self,
        thread_id: &str,
        batches: Vec<DecodedOwnerBatch>,
        keep: Keep<'_>,
        keep_id: Option<&(dyn Fn(&str) -> bool + Sync)>,
        h: &mut ThreadHistory,
        receipts_required: bool,
        dir_cache: &mut ReadDirectoryCache,
        mode: OwnerReadMode<'_>,
    ) -> Result<Vec<Tombstone>> {
        let mut tombstones = Vec::new();
        for b in batches {
            for m in b.into_messages()? {
                if m.thread_id != thread_id {
                    continue;
                }
                if keep_id.is_some_and(|pred| !pred(&m.message_id)) {
                    continue;
                }
                match mode {
                    OwnerReadMode::Full => {}
                    OwnerReadMode::FillSpaceGaps {
                        space_message_ids,
                        space_control_seqs,
                    } => {
                        if m.sequencer_receipt.is_some()
                            && space_message_ids.contains(&m.message_id)
                        {
                            continue;
                        }
                        if m.sequencer_receipt.is_none()
                            && m.seq.is_some_and(|seq| space_control_seqs.contains(&seq))
                        {
                            continue;
                        }
                    }
                }
                let selected = keep(&m.message_id, m.timestamp);
                if m.timestamp > i64::MAX as u64 {
                    if selected {
                        h.undecryptable.push(Undecryptable {
                            message_id: m.message_id,
                            timestamp: m.timestamp,
                            sender: None,
                            error: Error::Malformed("timestamp exceeds i64::MAX"),
                        });
                    }
                    continue;
                }
                let opened = if crate::vault_key_table::is_ggm_owner_message(&m) {
                    self.ensure_vault_key_table().await?;
                    match self.vault_key_table.as_ref() {
                        Some(table) => crate::vault_key_table::open_owner_ggm_item(table, &m),
                        None => Err(Error::NotRecipient),
                    }
                } else {
                    match self.epoch_secret(m.epoch_seq).await {
                        Ok(e) => open_owner_content(e.root(), &m),
                        Err(err) => Err(err),
                    }
                };
                match opened {
                    Ok(OwnerContent::Frame(frame)) if selected => {
                        if let OwnerReadMode::FillSpaceGaps {
                            space_message_ids, ..
                        } = mode
                            && space_message_ids.contains(&m.message_id)
                        {
                            continue;
                        }
                        if m.sequencer_receipt.is_some() || receipts_required {
                            h.undecryptable.push(Undecryptable {
                                message_id: m.message_id,
                                timestamp: m.timestamp,
                                sender: None,
                                error: Error::ReceiptCommitmentMismatch,
                            });
                        } else {
                            h.messages.push(LoadedMessage {
                                thread_id: thread_id.to_owned(),
                                message_id: m.message_id,
                                timestamp: m.timestamp,
                                sender: None,
                                frame,
                                archived_receipt: None,
                                frame_nonce: None,
                                mls_binding: None,
                                source: MessageSource::Owner,
                                conflict: false,
                            });
                        }
                    }
                    Ok(OwnerContent::AttributedFrame { sender_did, frame }) if selected => {
                        if let OwnerReadMode::FillSpaceGaps {
                            space_message_ids, ..
                        } = mode
                            && space_message_ids.contains(&m.message_id)
                        {
                            continue;
                        }
                        if m.sequencer_receipt.is_some() || receipts_required {
                            h.undecryptable.push(Undecryptable {
                                message_id: m.message_id,
                                timestamp: m.timestamp,
                                sender: Some(sender_did),
                                error: Error::ReceiptCommitmentMismatch,
                            });
                        } else {
                            h.messages.push(LoadedMessage {
                                thread_id: thread_id.to_owned(),
                                message_id: m.message_id,
                                timestamp: m.timestamp,
                                sender: Some(sender_did),
                                frame,
                                archived_receipt: None,
                                frame_nonce: None,
                                mls_binding: None,
                                source: MessageSource::Owner,
                                conflict: false,
                            });
                        }
                    }
                    Ok(OwnerContent::CommittedFrame { frame_nonce, frame }) if selected => {
                        if let OwnerReadMode::FillSpaceGaps {
                            space_message_ids, ..
                        } = mode
                            && space_message_ids.contains(&m.message_id)
                        {
                            continue;
                        }
                        let verified = async {
                            let archived = m
                                .sequencer_receipt
                                .as_ref()
                                .ok_or(Error::ReceiptCommitmentMismatch)?;
                            self.verify_and_remember_receipt(thread_id, &archived.signed)
                                .await?;
                            labyrinth_protocol::verify_archived_item_commitment(
                                &archived.signed,
                                &frame_nonce,
                                &frame,
                            )
                            .map_err(|_| Error::ReceiptCommitmentMismatch)?;
                            self.verify_original_sender_attestation_cached(
                                thread_id,
                                &m.message_id,
                                archived,
                                dir_cache,
                            )
                            .await
                        }
                        .await;
                        match verified {
                            Ok(sender_did) => h.messages.push(LoadedMessage {
                                thread_id: thread_id.to_owned(),
                                message_id: m.message_id,
                                timestamp: m.timestamp,
                                sender: Some(sender_did),
                                frame,
                                archived_receipt: m.sequencer_receipt,
                                frame_nonce: Some(frame_nonce),
                                mls_binding: None,
                                source: MessageSource::Owner,
                                conflict: false,
                            }),
                            Err(error) => h.undecryptable.push(Undecryptable {
                                message_id: m.message_id,
                                timestamp: m.timestamp,
                                sender: None,
                                error,
                            }),
                        }
                    }
                    Ok(OwnerContent::Tombstone { author }) => {
                        tombstones.push((m.message_id, author));
                    }
                    Ok(OwnerContent::ControlMarker(marker)) if selected => {
                        if let OwnerReadMode::FillSpaceGaps {
                            space_control_seqs, ..
                        } = mode
                            && space_control_seqs.contains(&marker.seq)
                        {
                            continue;
                        }
                        let verified = async {
                            if m.sequencer_receipt.is_some() {
                                return Err(Error::ReceiptCommitmentMismatch);
                            }
                            marker.validate(thread_id)?;
                            if m.seq != Some(marker.seq)
                                || m.message_id != marker.canonical_message_id()
                                || m.timestamp != marker.timestamp_ms()
                            {
                                return Err(Error::ReceiptCommitmentMismatch);
                            }
                            self.verify_and_remember_receipt(thread_id, &marker.sequencer_receipt)
                                .await
                        }
                        .await;
                        match verified {
                            Ok(()) => h.control_markers.push(LoadedControlMarker {
                                thread_id: thread_id.to_owned(),
                                message_id: m.message_id,
                                timestamp: m.timestamp,
                                marker: *marker,
                                archived_by: Some(self.did.clone()),
                                source: MessageSource::Owner,
                            }),
                            Err(error) => h.undecryptable.push(Undecryptable {
                                message_id: m.message_id,
                                timestamp: m.timestamp,
                                sender: None,
                                error,
                            }),
                        }
                    }
                    Ok(_) => {}
                    Err(Error::Shredded) if selected => h.shredded.push(ShreddedMessage {
                        message_id: m.message_id,
                        timestamp: m.timestamp,
                    }),
                    Err(error) if selected => h.undecryptable.push(Undecryptable {
                        message_id: m.message_id,
                        timestamp: m.timestamp,
                        sender: None,
                        error,
                    }),
                    Err(_) => {}
                }
            }
        }
        Ok(tombstones)
    }

    async fn verify_author_device_at_receipt(
        &self,
        thread_id: &str,
        author: &str,
        s: &SealedMessage,
        receipt_seq: u64,
        receipt_order: ServerOrder,
        dir_cache: &mut ReadDirectoryCache,
    ) -> Result<()> {
        let receipt_at = VouchAt::Server(receipt_order);
        let verify_with_cache = |cache: &ReadDirectoryCache| -> Option<Result<()>> {
            let leaves = cache.leaves.get(author)?.as_ref()?;
            let author_keys = cache.transport_keys.get(author)?;
            Some(verify_sender_device(
                s,
                &keys_valid_for(author_keys, Some(leaves), receipt_at),
            ))
        };
        let _ = dir_cache
            .member_leaves(self.b.directory.as_ref(), thread_id, author)
            .await?;
        if dir_cache
            .leaves
            .get(author)
            .and_then(|v| v.as_ref())
            .is_none()
        {
            return Err(Error::DirectoryIncomplete {
                pds_present: true,
                ds_present: false,
            });
        }
        let _ = dir_cache
            .device_keys(self.b.directory.as_ref(), author)
            .await?;
        if let Some(res) = verify_with_cache(dir_cache) {
            if res.is_err() && dir_cache.has_archived_for(author) {
                let explicitly_removed = dir_cache.archived.iter().any(|b| {
                    b.account_did == author
                        && b.signing_public_key == s.sender_transport_pub
                        && !b.active_at(receipt_seq)
                });
                if !explicitly_removed {
                    dir_cache
                        .try_refresh_live(self.b.directory.as_ref(), thread_id, author)
                        .await;
                }
                if let Some(res2) = verify_with_cache(dir_cache) {
                    res2?;
                }
            } else {
                res?;
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn open_sealed_bounded(
        &mut self,
        thread_id: &str,
        author: &str,
        s: &SealedMessage,
        at: VouchAt,
        receipts_required: bool,
        dir_cache: &mut ReadDirectoryCache,
        mek_lookups: &mut MekLookups,
        quarantined: &mut Vec<AuthorQuarantine>,
        meks_dirty: &mut bool,
    ) -> Result<OpenedSealed> {
        if let Some(archived) = &s.sequencer_receipt {
            self.verify_and_remember_receipt(thread_id, &archived.signed)
                .await?;
            let sender = archived.original_sender_attestation.sender_did.clone();

            let issued_ms = u64::try_from(archived.signed.payload.issued_at_ms)
                .map_err(|_| Error::Malformed("negative receipt issuedAtMs"))?;
            let receipt_order = ServerOrder {
                labyrinth_seq: archived.signed.payload.seq,
                chat_seq: Some(archived.signed.payload.seq),
                received_at_ms: issued_ms,
            };
            self.verify_author_device_at_receipt(
                thread_id,
                author,
                s,
                archived.signed.payload.seq,
                receipt_order,
                dir_cache,
            )
            .await?;
            let mek = self
                .mek_for_bounded(
                    thread_id,
                    author,
                    &s.mek_id,
                    issued_ms,
                    Some(receipt_order),
                    dir_cache,
                    mek_lookups,
                    quarantined,
                    meks_dirty,
                )
                .await?;
            let expected_space_uri = self.b.threads.thread_space_uri(thread_id);
            let (frame_nonce, frame, mls_binding) = open_sender_committed_with_binding(
                s,
                thread_id,
                &mek,
                expected_space_uri.as_deref(),
            )?;
            labyrinth_protocol::verify_archived_item_commitment(
                &archived.signed,
                &frame_nonce,
                &frame,
            )
            .map_err(|_| Error::ReceiptCommitmentMismatch)?;
            let verified_sender = self
                .verify_original_sender_attestation_cached(
                    thread_id,
                    &s.message_id,
                    archived,
                    dir_cache,
                )
                .await?;
            if verified_sender != sender {
                return Err(Error::BadSignature);
            }
            return Ok(OpenedSealed::Committed {
                frame_nonce,
                frame,
                receipt: archived.clone(),
                mls_binding,
                sender,
            });
        }

        if receipts_required {
            // In I13-enforced conversations, the only valid receiptless outer
            // `SealedMessage` is an encrypted `ControlSeqMarker`, which carries
            // `seq: Some(seq)` on the outer envelope and its ES256
            // `SignedSequencerReceipt` strictly inside MEK AEAD ciphertext.
            let Some(outer_seq) = s.seq else {
                return Err(Error::ReceiptCommitmentMismatch);
            };
            if outer_seq == 0 {
                return Err(Error::ReceiptCommitmentMismatch);
            }
            let receipt_order = ServerOrder {
                labyrinth_seq: outer_seq,
                chat_seq: Some(outer_seq),
                received_at_ms: s.timestamp,
            };
            self.verify_author_device_at_receipt(
                thread_id,
                author,
                s,
                outer_seq,
                receipt_order,
                dir_cache,
            )
            .await?;
            let mek = self
                .mek_for_bounded(
                    thread_id,
                    author,
                    &s.mek_id,
                    s.timestamp,
                    Some(receipt_order),
                    dir_cache,
                    mek_lookups,
                    quarantined,
                    meks_dirty,
                )
                .await?;
            let SenderContent::ControlMarker(marker) = open_sender_content(s, thread_id, &mek)?
            else {
                return Err(Error::ReceiptCommitmentMismatch);
            };
            marker.validate(thread_id)?;
            if marker.seq != outer_seq
                || marker.timestamp_ms() != s.timestamp
                || s.message_id != marker.canonical_message_id()
            {
                return Err(Error::ReceiptCommitmentMismatch);
            }
            self.verify_and_remember_receipt(thread_id, &marker.sequencer_receipt)
                .await?;
            return Ok(OpenedSealed::ControlMarker(marker));
        }

        if !dir_cache
            .has_valid_transport_key(
                self.b.directory.as_ref(),
                thread_id,
                author,
                true,
                at,
                &s.sender_transport_pub,
            )
            .await?
        {
            return Err(Error::BadPublicKey);
        }
        let mek = self
            .mek_for_bounded(
                thread_id,
                author,
                &s.mek_id,
                s.timestamp,
                None,
                dir_cache,
                mek_lookups,
                quarantined,
                meks_dirty,
            )
            .await?;
        match open_sender_content(s, thread_id, &mek)? {
            SenderContent::Frame(frame) => Ok(OpenedSealed::Plain(frame)),
            SenderContent::ControlMarker(marker) => {
                marker.validate(thread_id)?;
                if s.seq != Some(marker.seq)
                    || marker.timestamp_ms() != s.timestamp
                    || s.message_id != marker.canonical_message_id()
                {
                    return Err(Error::ReceiptCommitmentMismatch);
                }
                self.verify_and_remember_receipt(thread_id, &marker.sequencer_receipt)
                    .await?;
                Ok(OpenedSealed::ControlMarker(marker))
            }
        }
    }

    pub(super) async fn verify_original_sender_attestation(
        &self,
        thread_id: &str,
        message_id: &str,
        archived: &ArchivedReceipt,
    ) -> Result<String> {
        let mut dir_cache =
            ReadDirectoryCache::for_thread(self.member_device_bindings.get(thread_id));
        self.verify_original_sender_attestation_cached(
            thread_id,
            message_id,
            archived,
            &mut dir_cache,
        )
        .await
    }

    async fn verify_original_sender_attestation_cached(
        &self,
        thread_id: &str,
        message_id: &str,
        archived: &ArchivedReceipt,
        dir_cache: &mut ReadDirectoryCache,
    ) -> Result<String> {
        let (sender_did, sender_device_id) = archived
            .signed
            .payload
            .split_sender_device()
            .map_err(|_| Error::Malformed("invalid senderDevice in receipt"))?;
        let attestation = &archived.original_sender_attestation;
        if attestation.sender_did != sender_did || attestation.sender_device_id != sender_device_id
        {
            return Err(Error::BadSignature);
        }

        // Enforce v2 per-device key binding unconditionally (legacy v1 fallback retired).
        attestation.verify(
            thread_id,
            message_id,
            &archived.signed.payload.archive_commitment,
        )?;

        let issued_ms = u64::try_from(archived.signed.payload.issued_at_ms)
            .map_err(|_| Error::Malformed("negative receipt issuedAtMs"))?;
        let at = VouchAt::Server(ServerOrder {
            labyrinth_seq: archived.signed.payload.seq,
            chat_seq: Some(archived.signed.payload.seq),
            received_at_ms: issued_ms,
        });

        let leaves = dir_cache
            .member_leaves(self.b.directory.as_ref(), thread_id, sender_did)
            .await?
            .ok_or(Error::DirectoryIncomplete {
                pds_present: true,
                ds_present: false,
            })?
            .to_vec();
        let account_keys = dir_cache
            .device_keys(self.b.directory.as_ref(), sender_did)
            .await?;

        if !keys_valid_for_device(account_keys, Some(&leaves), sender_device_id, at)
            .contains(&attestation.sender_transport_public_key)
        {
            if dir_cache.has_archived_for(sender_did) {
                let explicitly_removed = dir_cache.archived.iter().any(|b| {
                    b.account_did == sender_did
                        && b.device_id == sender_device_id
                        && b.signing_public_key == attestation.sender_transport_public_key
                        && !b.active_at(archived.signed.payload.seq)
                });
                if !explicitly_removed {
                    dir_cache
                        .try_refresh_live(self.b.directory.as_ref(), thread_id, sender_did)
                        .await;
                    let refreshed_leaves = dir_cache
                        .leaves
                        .get(sender_did)
                        .and_then(|v| v.as_deref())
                        .unwrap_or(&[]);
                    let refreshed_keys = dir_cache
                        .transport_keys
                        .get(sender_did)
                        .map_or(&[][..], Vec::as_slice);
                    if keys_valid_for_device(
                        refreshed_keys,
                        Some(refreshed_leaves),
                        sender_device_id,
                        at,
                    )
                    .contains(&attestation.sender_transport_public_key)
                    {
                        return Ok(sender_did.to_owned());
                    }
                }
            }
            return Err(Error::BadSignature);
        }
        Ok(sender_did.to_owned())
    }

    #[allow(clippy::too_many_arguments)]
    async fn mek_for_bounded(
        &mut self,
        thread_id: &str,
        author: &str,
        mek_id: &[u8; 12],
        claim_ms: u64,
        receipt_order: Option<ServerOrder>,
        dir_cache: &mut ReadDirectoryCache,
        mek_lookups: &mut MekLookups,
        quarantined: &mut Vec<AuthorQuarantine>,
        meks_dirty: &mut bool,
    ) -> Result<Mek> {
        if let Some(m) = self
            .meks
            .get(thread_id)
            .and_then(|v| v.iter().find(|m| m.id() == mek_id))
        {
            return Ok(m.clone());
        }
        self.ensure_vault_key_table().await?;
        if let Some(secret) = self
            .vault_key_table
            .as_ref()
            .and_then(|t| t.lookup_conversation_mek(mek_id))
        {
            return Ok(Mek::from_ingested(*mek_id, zeroize::Zeroizing::new(secret)));
        }
        if let Some(miss) = mek_lookups.unavailable.get(mek_id) {
            return Err(miss.error());
        }
        if let Some(detail) = mek_lookups.exhausted(author) {
            push_quarantine(
                quarantined,
                author.to_owned(),
                QuarantineReason::ExcessiveMekMisses,
                detail,
            );
            return Err(Error::NotFound("mek lookup budget exceeded for author"));
        }
        let mut candidate_seen = false;
        let mut all_unaddressed = true;
        let mut all_shredded = true;
        let mut err = Error::NotFound("mek");
        if self.b.threads.supports_author_mek_fast_path() {
            if let Some(c) = self
                .b
                .threads
                .find_mek_from_author(thread_id, author, mek_id)
                .await?
            {
                candidate_seen = true;
                let at = VouchAt::of(c.order.or(receipt_order), claim_ms);
                match self.open_mek_record(thread_id, &c, at, dir_cache).await {
                    Ok(m) => {
                        self.meks
                            .entry(thread_id.to_owned())
                            .or_default()
                            .push(m.clone());
                        *meks_dirty = true;
                        return Ok(m);
                    }
                    Err(e) => {
                        all_unaddressed &= matches!(e, Error::NotRecipient | Error::Shredded);
                        all_shredded &= e == Error::Shredded;
                        err = e;
                    }
                }
            }
            let candidates = self
                .b
                .threads
                .find_meks_excluding_author(thread_id, author, mek_id)
                .await?;
            for c in candidates {
                candidate_seen = true;
                let at = VouchAt::of(c.order.or(receipt_order), claim_ms);
                match self.open_mek_record(thread_id, &c, at, dir_cache).await {
                    Ok(m) => {
                        self.meks
                            .entry(thread_id.to_owned())
                            .or_default()
                            .push(m.clone());
                        *meks_dirty = true;
                        return Ok(m);
                    }
                    Err(e) => {
                        all_unaddressed &= matches!(e, Error::NotRecipient | Error::Shredded);
                        all_shredded &= e == Error::Shredded;
                        err = e;
                    }
                }
            }
        } else {
            let candidates = self
                .b
                .threads
                .find_meks_with_hint(thread_id, mek_id, Some(author))
                .await?;
            for c in candidates {
                candidate_seen = true;
                let at = VouchAt::of(c.order.or(receipt_order), claim_ms);
                match self.open_mek_record(thread_id, &c, at, dir_cache).await {
                    Ok(m) => {
                        self.meks
                            .entry(thread_id.to_owned())
                            .or_default()
                            .push(m.clone());
                        *meks_dirty = true;
                        return Ok(m);
                    }
                    Err(e) => {
                        all_unaddressed &= matches!(e, Error::NotRecipient | Error::Shredded);
                        all_shredded &= e == Error::Shredded;
                        err = e;
                    }
                }
            }
        }
        let budget = if !candidate_seen {
            mek_lookups.unavailable.insert(*mek_id, MekMiss::NotFound);
            &mut mek_lookups.misses
        } else if all_shredded {
            mek_lookups.unavailable.insert(*mek_id, MekMiss::Shredded);
            &mut mek_lookups.unaddressed
        } else if all_unaddressed {
            // Ordinary history from before this account joined. The answer
            // holds for every item under this MEK, so it is asked for once and
            // does not use the budget meant for missing and forged MEKs.
            mek_lookups
                .unavailable
                .insert(*mek_id, MekMiss::NotRecipient);
            &mut mek_lookups.unaddressed
        } else {
            &mut mek_lookups.misses
        };
        let used = budget.entry(author.to_owned()).or_insert(0);
        *used = used.saturating_add(1);
        if let Some(detail) = mek_lookups.exhausted(author) {
            push_quarantine(
                quarantined,
                author.to_owned(),
                QuarantineReason::ExcessiveMekMisses,
                detail,
            );
        }
        Err(err)
    }

    async fn open_mek_record(
        &mut self,
        thread_id: &str,
        c: &Stored<MekDistribution>,
        at: VouchAt,
        dir_cache: &mut ReadDirectoryCache,
    ) -> Result<Mek> {
        let (rec, sender_epoch) = c.value.to_record()?;
        if rec.thread_id != thread_id {
            return Err(Error::Malformed("MEK filed under another thread"));
        }
        match (&rec.sender, &sender_epoch) {
            (MekSender::Labyrinth { did, .. }, Some(epoch)) => {
                if *did != c.author {
                    return Err(Error::Malformed("MEK sender is not the record author"));
                }
                epoch.verify(did, None)?;
                if !self.has_archived_member_key(
                    Some(thread_id),
                    did,
                    &epoch.attestation.transport_public_key,
                    at,
                ) && !self.has_archived_member_key(
                    None,
                    did,
                    &epoch.attestation.transport_public_key,
                    at,
                ) && !dir_cache
                    .has_valid_transport_key(
                        self.b.directory.as_ref(),
                        thread_id,
                        did,
                        false,
                        at,
                        &epoch.attestation.transport_public_key,
                    )
                    .await?
                {
                    return Err(Error::Unattested);
                }
            }
            (MekSender::Transport { transport_pub, .. }, _) => {
                if !self.has_archived_member_key(Some(thread_id), &c.author, transport_pub, at)
                    && !dir_cache
                        .has_valid_transport_key(
                            self.b.directory.as_ref(),
                            thread_id,
                            &c.author,
                            true,
                            at,
                            transport_pub,
                        )
                        .await?
                {
                    return Err(Error::Unattested);
                }
            }
            (MekSender::Labyrinth { .. }, None) => return Err(Error::NotFound("sender epoch")),
        }
        let head = rec
            .recipients
            .iter()
            .find(|r| r.did == self.did)
            .ok_or(Error::NotRecipient)?
            .recipient_epoch_head;
        let seq = self.seq_for_head(&head).await?;
        let (_, keys) = self.my_keys(seq).await?;
        let my_public = if seq == self.latest
            && let Some(public) = self.own_latest.as_ref().filter(|p| p.seq == seq)
        {
            public.clone()
        } else if let Some(public) = dir_cache.own_epoch_public(seq) {
            public.clone()
        } else {
            let public = self.epoch_record(seq).await?.1.public;
            dir_cache.insert_own_epoch_public(seq, public.clone());
            public
        };
        mek::open(&rec, &self.did, &my_public, &keys, sender_epoch.as_ref())
    }

    async fn seq_for_head(&mut self, head: &[u8; 32]) -> Result<u64> {
        if let Some(s) = self.heads.get(head) {
            return Ok(*s);
        }
        for e in self.b.mailbox.list_epochs().await? {
            let h = e.value.public.epoch_head.array::<32>("epochHead length")?;
            self.heads.insert(h, e.value.seq());
        }
        self.heads.get(head).copied().ok_or(Error::WrongEpoch)
    }
}

/// Applies redactions and delete-for-me tombstones, merges copies and sorts.
pub(super) fn finish(h: &mut ThreadHistory, tombstones: &[Tombstone]) {
    // A verified unsend ([CB-38]) replaces the author's own item. Wherever
    // it is stored, it also hides every other copy attributed to that
    // author: witness copies and owner copies.
    h.redacted.sort_by(|a, b| {
        (&a.message_id, &a.sender, a.timestamp).cmp(&(&b.message_id, &b.sender, b.timestamp))
    });
    h.redacted
        .dedup_by(|later, kept| later.message_id == kept.message_id && later.sender == kept.sender);
    let gone: HashSet<(&str, &str)> = h
        .redacted
        .iter()
        .map(|r| (r.message_id.as_str(), r.sender.as_str()))
        .collect();
    h.messages.retain(|m| {
        !m.sender
            .as_deref()
            .is_some_and(|s| gone.contains(&(m.message_id.as_str(), s)))
    });
    let hidden = |id: &str, sender: Option<&String>| {
        tombstones.iter().any(|(t, author)| {
            t == id && (sender.is_none() || author.is_none() || author.as_ref() == sender)
        })
    };
    let mut deleted: Vec<String> = Vec::new();
    h.messages.retain(|m| {
        let hide = hidden(&m.message_id, m.sender.as_ref());
        if hide {
            deleted.push(m.message_id.clone());
        }
        !hide
    });
    h.undecryptable
        .retain(|u| !hidden(&u.message_id, u.sender.as_ref()));
    h.shredded.retain(|s| !hidden(&s.message_id, None));
    h.redacted
        .retain(|r| !hidden(&r.message_id, Some(&r.sender)));
    deleted.sort();
    deleted.dedup();
    h.deleted_for_me = deleted;
    dedupe(h);
    h.messages
        .sort_by(|a, b| (a.timestamp, &a.message_id).cmp(&(b.timestamp, &b.message_id)));
    h.control_markers.sort_by(|a, b| {
        (a.marker.seq, a.timestamp, &a.message_id).cmp(&(b.marker.seq, b.timestamp, &b.message_id))
    });
    h.undecryptable
        .sort_by(|a, b| (a.timestamp, &a.message_id).cmp(&(b.timestamp, &b.message_id)));
    h.shredded
        .sort_by(|a, b| (a.timestamp, &a.message_id).cmp(&(b.timestamp, &b.message_id)));
    h.shredded.dedup_by(|later, kept| {
        later.message_id == kept.message_id && later.timestamp == kept.timestamp
    });
    h.redacted
        .sort_by(|a, b| (a.timestamp, &a.message_id).cmp(&(b.timestamp, &b.message_id)));
    h.rejected
        .sort_by(|a, b| (a.timestamp, &a.message_id).cmp(&(b.timestamp, &b.message_id)));
    h.quarantined.sort_by(|a, b| a.author.cmp(&b.author));
}

fn committed(m: &LoadedMessage) -> bool {
    m.archived_receipt.is_some() || m.frame_nonce.is_some()
}

/// Copies of one message id that are provably the same message: equal
/// frames, no differing sender, and equal receipts and nonces when both are
/// committed.
fn same(k: &LoadedMessage, m: &LoadedMessage) -> bool {
    k.frame == m.frame
        && (k.sender.is_none() || m.sender.is_none() || k.sender == m.sender)
        && (k.mls_binding.is_none() || m.mls_binding.is_none() || k.mls_binding == m.mls_binding)
        && (!committed(k)
            || !committed(m)
            || (k.archived_receipt == m.archived_receipt && k.frame_nonce == m.frame_nonce))
}

/// The sequenced entry a committed copy's receipt names.
fn receipt_entry(m: &LoadedMessage) -> Option<(String, String)> {
    m.archived_receipt.as_ref().map(|r| {
        (
            r.signed.payload.sequencer_did.clone(),
            r.signed.payload.entry_id.clone(),
        )
    })
}

/// Accept, merge and flag copies (see [`Labyrinth::load_thread`]).
///
/// Sender and owner copies are accepted as they are. Neither a receipt nor a
/// frame authenticates the message id a witness files a copy under (the
/// sequencer's `entryId` is its own), so a witness copy is a third party's
/// claim: in admission order it is accepted only if it equals an accepted
/// copy with its message id, or if it is the first claim on both that id and
/// its receipt's entry. Otherwise it is rejected (ruling 3). Accepted copies
/// then merge: the author's own sender copy is kept first, then the earliest
/// witness copy, then attributed owner copies, then unattributed legacy
/// owner copies. Differing sender or owner copies of one id are flagged.
fn dedupe(h: &mut ThreadHistory) {
    let (witnesses, mut accepted): (Vec<_>, Vec<_>) = core::mem::take(&mut h.messages)
        .into_iter()
        .partition(|m| m.source == MessageSource::Witness);
    let mut ids: HashMap<String, Vec<usize>> = HashMap::new();
    let mut entries: HashSet<(String, String)> = HashSet::new();
    for (i, k) in accepted.iter().enumerate() {
        ids.entry(k.message_id.clone()).or_default().push(i);
        entries.extend(receipt_entry(k));
    }
    for w in witnesses {
        let reason = match ids.get(&w.message_id) {
            Some(ix) if ix.iter().any(|&i| same(&accepted[i], &w)) => None,
            Some(_) => Some(Rejection::Contradicts),
            None if receipt_entry(&w).is_some_and(|e| entries.contains(&e)) => {
                Some(Rejection::ReceiptReused)
            }
            None => None,
        };
        if let Some(reason) = reason {
            h.rejected.push(RejectedCopy {
                message_id: w.message_id,
                timestamp: w.timestamp,
                sender: w.sender,
                reason,
            });
            continue;
        }
        ids.entry(w.message_id.clone())
            .or_default()
            .push(accepted.len());
        entries.extend(receipt_entry(&w));
        accepted.push(w);
    }
    accepted.sort_by_key(|m| match m.source {
        MessageSource::Sender => (0, false, 0),
        MessageSource::Witness => (1, false, m.timestamp),
        MessageSource::Owner => (2, m.sender.is_none(), 0),
    });
    let mut by_id: HashMap<String, Vec<usize>> = HashMap::new();
    for m in accepted {
        let same_ix = by_id
            .get(&m.message_id)
            .and_then(|ix| ix.iter().copied().find(|&i| same(&h.messages[i], &m)));
        if let Some(i) = same_ix {
            if !committed(&h.messages[i]) {
                h.messages[i].archived_receipt = m.archived_receipt;
                h.messages[i].frame_nonce = m.frame_nonce;
            }
            if h.messages[i].mls_binding.is_none() {
                h.messages[i].mls_binding = m.mls_binding;
            }
        } else {
            by_id
                .entry(m.message_id.clone())
                .or_default()
                .push(h.messages.len());
            h.messages.push(m);
        }
    }
    for ix in by_id.values().filter(|ix| ix.len() > 1) {
        for &i in ix {
            h.messages[i].conflict = true;
        }
    }
    let messages = &h.messages;
    h.undecryptable.retain(|u| {
        !messages
            .iter()
            .any(|m| m.message_id == u.message_id && (u.sender.is_none() || m.sender == u.sender))
    });
    h.shredded
        .retain(|s| !messages.iter().any(|m| m.message_id == s.message_id));
    // Reconcile control-seq markers: a control marker may never override or reuse
    // the receipt/seq of an accepted application message, and duplicate verified
    // markers archived by multiple peers merge into one canonical entry per seq.
    let accepted_msg_seqs: HashSet<u64> = h
        .messages
        .iter()
        .filter_map(|m| m.archived_receipt.as_ref().map(|r| r.signed.payload.seq))
        .collect();
    let accepted_msg_entries: HashSet<(String, String)> =
        h.messages.iter().filter_map(receipt_entry).collect();
    let mut raw_markers = core::mem::take(&mut h.control_markers);
    raw_markers.sort_by(|a, b| {
        let rank = |src: MessageSource| match src {
            MessageSource::Sender => 0u8,
            MessageSource::Witness => 1u8,
            MessageSource::Owner => 2u8,
        };
        (
            a.marker.seq,
            rank(a.source),
            a.timestamp,
            &a.message_id,
            &a.archived_by,
        )
            .cmp(&(
                b.marker.seq,
                rank(b.source),
                b.timestamp,
                &b.message_id,
                &b.archived_by,
            ))
    });
    let mut kept_marker_seqs: HashSet<u64> = HashSet::new();
    let mut kept_marker_entries: HashSet<(String, String)> = HashSet::new();
    for cm in raw_markers {
        let entry_key = (
            cm.marker.sequencer_receipt.payload.sequencer_did.clone(),
            cm.marker.sequencer_receipt.payload.entry_id.clone(),
        );
        if accepted_msg_seqs.contains(&cm.marker.seq) || accepted_msg_entries.contains(&entry_key) {
            h.rejected.push(RejectedCopy {
                message_id: cm.message_id,
                timestamp: cm.timestamp,
                sender: cm.archived_by,
                reason: Rejection::ReceiptReused,
            });
            continue;
        }
        if kept_marker_seqs.contains(&cm.marker.seq) || kept_marker_entries.contains(&entry_key) {
            continue;
        }
        kept_marker_seqs.insert(cm.marker.seq);
        kept_marker_entries.insert(entry_key);
        h.control_markers.push(cm);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::records::{Bytes, OwnerMessageDef, SealedMessageDef, nsid};

    #[test]
    fn decoded_sender_batch_decodes_once_and_reuses_result() {
        let batch = Batch {
            type_: nsid::BATCH.into(),
            thread_id: "t1".into(),
            items: vec![SealedMessageDef {
                message_id: "m1".into(),
                seq: Some(1),
                timestamp: 100,
                mek_id: Bytes(vec![1; 12]),
                sender_transport_pubkey: Bytes(vec![2; 32]),
                signed_enc_message: Bytes(vec![3; 64]),
                sequencer_receipt: None,
                redaction: None,
            }],
            created_at: "2026-01-01T00:00:00Z".into(),
        };
        let mut decoded = DecodedSenderBatch::from_stored(Stored {
            author: "did:plc:alice".into(),
            rkey: "r1".into(),
            order: None,
            value: batch,
        });
        assert!(decoded.raw.is_some());
        assert!(decoded.decoded.is_none());

        let entries_ref = decoded.entries().as_ref().expect("first decode succeeds");
        assert_eq!(entries_ref.len(), 1);
        // Raw batch was consumed on first decode; second call reuses cached entries.
        assert!(decoded.raw.is_none());
        assert!(decoded.decoded.is_some());

        let entries_owned = decoded.into_entries().expect("reuses cached decode");
        assert_eq!(entries_owned.len(), 1);
    }

    #[test]
    fn decoded_owner_batch_decodes_once_and_preserves_errors() {
        let malformed = OwnerBatch {
            type_: nsid::OWNER_BATCH.into(),
            thread_id: "t1".into(),
            items: vec![OwnerMessageDef {
                thread_id: "other-thread".into(),
                message_id: "m1".into(),
                seq: None,
                timestamp: 100,
                epoch_number: 1,
                version: 5,
                encrypted: Bytes(vec![0; 32]),
                sequencer_receipt: None,
            }],
            created_at: "2026-01-01T00:00:00Z".into(),
        };
        let mut decoded = DecodedOwnerBatch::from_stored(Stored {
            author: "did:plc:alice".into(),
            rkey: "r1".into(),
            order: None,
            value: malformed,
        });
        assert!(decoded.messages().is_err());
        assert!(decoded.raw.is_none());
        assert!(decoded.into_messages().is_err());
    }

    #[test]
    fn join2_polls_both_futures_to_completion() {
        let (a, b) = futures::executor::block_on(join2(async { 40 + 2 }, async { "ok" }));
        assert_eq!(a, 42);
        assert_eq!(b, "ok");
    }
}
