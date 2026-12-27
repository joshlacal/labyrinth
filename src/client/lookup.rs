//! Lookups beyond a time range (gap audit 2.2, 2.3, 1.3): one message by
//! id, newest-first pages, and the threads this account has history in.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use super::Labyrinth;
use super::read::{
    DecodedOwnerBatch, DecodedSenderBatch, OwnerReadMode, ReadDirectoryCache, ThreadHistory,
    detect_receipt_seq_gaps, finish,
};
use crate::records::{Batch, OwnerBatch};
use crate::store::{Stored, TimeRange};
use crate::{Error, Result};

/// Where a newest-first page ended: the oldest message position
/// `(timestamp, messageId)` it covered. The next page holds only messages
/// positioned strictly older (by timestamp, then message id). Serializes as
/// `"<timestamp>:<messageId>"`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct ThreadCursor {
    pub timestamp: u64,
    pub message_id: String,
}

impl ThreadCursor {
    fn key(&self) -> (u64, &str) {
        (self.timestamp, &self.message_id)
    }

    /// Parses [`ToString`] output.
    pub fn parse(s: &str) -> Result<Self> {
        let (ts, id) = s.split_once(':').ok_or(Error::Malformed("thread cursor"))?;
        Ok(Self {
            timestamp: ts.parse().map_err(|_| Error::Malformed("thread cursor"))?,
            message_id: id.to_owned(),
        })
    }
}

impl core::fmt::Display for ThreadCursor {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}:{}", self.timestamp, self.message_id)
    }
}

/// One newest-first page of a thread.
#[derive(Clone, Debug, Default)]
pub struct ThreadPage {
    /// The page, every list ordered **newest first**.
    pub history: ThreadHistory,
    /// Pass back as `before` for the next (older) page; `None` once the
    /// thread is exhausted.
    pub next: Option<ThreadCursor>,
}

/// A thread this account has history in.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct ThreadSummary {
    pub thread_id: String,
    /// It holds a MEK this account wrote or was addressed in.
    pub sender_history: bool,
    /// This account's mailbox holds owner records for it (re-archive on
    /// leave, delete-for-me tombstones).
    pub owner_archive: bool,
}

/// [`Labyrinth::list_threads_report`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ThreadList {
    pub threads: Vec<ThreadSummary>,
    /// Sequencer DS DIDs the server could not reach: conversations they
    /// sequence may be missing from `threads`. Show the list as partial.
    pub incomplete: Vec<String>,
}

fn is_outer_control_marker(seq: Option<u64>, has_receipt: bool) -> bool {
    seq.is_some() && !has_receipt
}

fn project_history(
    h: &mut ThreadHistory,
    keep: impl Fn(&str) -> bool,
    keep_control: impl Fn(&str) -> bool,
) {
    h.messages.retain(|m| keep(&m.message_id));
    h.control_markers.retain(|c| keep_control(&c.message_id));
    h.undecryptable
        .retain(|m| keep(&m.message_id) || keep_control(&m.message_id));
    h.redacted.retain(|m| keep(&m.message_id));
    h.deleted_for_me.retain(|id| keep(id));
    h.rejected.retain(|m| keep(&m.message_id));
}

impl Labyrinth {
    /// Expands `selected_ids` to include any sibling `message_id` whose outer
    /// `sequencer_receipt` shares `(sequencer_did, entry_id)` with a receipt on
    /// `selected_ids`, preserving conversation-wide `ReceiptReused` admission
    /// while AEAD-decrypting only the selected messages (plus any receipt collision).
    fn expand_ids_for_receipt_collisions(
        thread_id: &str,
        batches: &[Stored<Batch>],
        owner: &[Stored<OwnerBatch>],
        selected_ids: &BTreeSet<String>,
    ) -> HashSet<String> {
        let mut target_entries: HashSet<(&str, &str)> = HashSet::new();
        for b in batches.iter().filter(|b| b.value.thread_id == thread_id) {
            for i in &b.value.items {
                if selected_ids.contains(&i.message_id)
                    && let Some(ref r) = i.sequencer_receipt
                {
                    target_entries.insert((r.sequencer_did.as_str(), r.entry_id.as_str()));
                }
            }
        }
        for b in owner.iter().filter(|b| b.value.thread_id == thread_id) {
            for i in &b.value.items {
                if i.thread_id == thread_id
                    && selected_ids.contains(&i.message_id)
                    && let Some(ref r) = i.sequencer_receipt
                {
                    target_entries.insert((r.sequencer_did.as_str(), r.entry_id.as_str()));
                }
            }
        }
        let mut decrypt_ids: HashSet<String> = selected_ids.iter().cloned().collect();
        if !target_entries.is_empty() {
            for b in batches.iter().filter(|b| b.value.thread_id == thread_id) {
                for i in &b.value.items {
                    if let Some(ref r) = i.sequencer_receipt
                        && target_entries.contains(&(r.sequencer_did.as_str(), r.entry_id.as_str()))
                    {
                        decrypt_ids.insert(i.message_id.clone());
                    }
                }
            }
            for b in owner.iter().filter(|b| b.value.thread_id == thread_id) {
                for i in &b.value.items {
                    if i.thread_id == thread_id
                        && let Some(ref r) = i.sequencer_receipt
                        && target_entries.contains(&(r.sequencer_did.as_str(), r.entry_id.as_str()))
                    {
                        decrypt_ids.insert(i.message_id.clone());
                    }
                }
            }
        }
        decrypt_ids
    }

    async fn open_selected_subset(
        &mut self,
        thread_id: &str,
        batches: Vec<Stored<Batch>>,
        owner: Vec<Stored<OwnerBatch>>,
        selected_ids: &BTreeSet<String>,
        control_seq_window: Option<(u64, u64)>,
        mut h: ThreadHistory,
    ) -> Result<ThreadHistory> {
        let mut decrypt_ids =
            Self::expand_ids_for_receipt_collisions(thread_id, &batches, &owner, selected_ids);
        let mut control_ids: HashSet<String> = HashSet::new();
        if let Some((min_seq, max_seq)) = control_seq_window {
            for b in batches.iter().filter(|b| b.value.thread_id == thread_id) {
                for i in &b.value.items {
                    if is_outer_control_marker(i.seq, i.sequencer_receipt.is_some())
                        && i.seq.is_some_and(|seq| seq >= min_seq && seq <= max_seq)
                    {
                        decrypt_ids.insert(i.message_id.clone());
                        control_ids.insert(i.message_id.clone());
                    }
                }
            }
            for b in owner.iter().filter(|b| b.value.thread_id == thread_id) {
                for i in &b.value.items {
                    if i.thread_id == thread_id
                        && is_outer_control_marker(i.seq, i.sequencer_receipt.is_some())
                        && i.seq.is_some_and(|seq| seq >= min_seq && seq <= max_seq)
                    {
                        decrypt_ids.insert(i.message_id.clone());
                        control_ids.insert(i.message_id.clone());
                    }
                }
            }
        }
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
        let keep_id = |id: &str| decrypt_ids.contains(id);
        let keep = |id: &str, _: u64| decrypt_ids.contains(id);
        self.open_batches(
            thread_id,
            decoded_batches,
            &keep,
            Some(&keep_id),
            &mut h,
            true,
            receipts_required,
            &mut dir_cache,
            &mut roster_membership,
        )
        .await?;
        let space_gaps = detect_receipt_seq_gaps(&h.messages, &h.control_markers);
        let space_message_ids: HashSet<String> =
            h.messages.iter().map(|m| m.message_id.clone()).collect();
        let space_control_seqs: HashSet<u64> =
            h.control_markers.iter().map(|c| c.marker.seq).collect();
        let owner_mode = if !h.space_readable {
            OwnerReadMode::Full
        } else if space_gaps.is_empty() && h.quarantined.is_empty() {
            OwnerReadMode::TombstonesOnly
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
                Some(&keep_id),
                &mut h,
                receipts_required,
                &mut dir_cache,
                owner_mode,
            )
            .await?;
        self.sync_store_writer_floors()?;
        finish(&mut h, &tombstones);
        project_history(
            &mut h,
            |id| selected_ids.contains(id),
            |id| control_ids.contains(id),
        );
        h.missing_receipt_seqs = detect_receipt_seq_gaps(&h.messages, &h.control_markers);
        Ok(h)
    }

    /// Every accepted copy of `message_id` in `thread_id`, with redactions,
    /// delete-for-me and conversation-wide receipt replay admission applied.
    pub async fn load_message(
        &mut self,
        thread_id: &str,
        message_id: &str,
    ) -> Result<ThreadHistory> {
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
        let owner = self
            .b
            .mailbox
            .list_owner_batches(thread_id, TimeRange::ALL)
            .await?;
        self.sync_store_writer_floors()?;
        let selected_ids = BTreeSet::from([message_id.to_owned()]);
        self.open_selected_subset(thread_id, batches, owner, &selected_ids, None, h)
            .await
    }

    /// The `limit` newest messages of `thread_id` older than `before` (the
    /// newest overall without it), decrypted, newest first. Only their copies
    /// are decrypted.
    ///
    /// A message's copies can sit at different timestamps (a witness stamps
    /// its receive time), so each message has one position, taken from all
    /// of its copies: its sender copy's earliest timestamp, else its earliest
    /// witness copy's, else its earliest owner copy's. A message appears on
    /// exactly one page, with every copy, so merging works as in
    /// [`load_thread`](Self::load_thread). A page can come back shorter than
    /// `limit` when delete-for-me tombstones hide some of its messages, or
    /// when its window holds copies of messages positioned on other pages.
    pub async fn load_thread_page(
        &mut self,
        thread_id: &str,
        before: Option<&ThreadCursor>,
        limit: usize,
    ) -> Result<ThreadPage> {
        let limit = limit.max(1);
        let older = |ts: u64, id: &str| before.is_none_or(|c| (ts, id) < c.key());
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
        let owner = self
            .b
            .mailbox
            .list_owner_batches(thread_id, TimeRange::ALL)
            .await?;
        self.sync_store_writer_floors()?;

        // Select positioning `(rank, timestamp)` per message_id from outer batch
        // metadata in a single pass, avoiding redundant full-history fetches and
        // avoiding AEAD decryption of unselected pages.
        let mut rank: BTreeMap<String, (u8, u64)> = BTreeMap::new();
        fn note(rank: &mut BTreeMap<String, (u8, u64)>, id: &str, r: (u8, u64)) {
            if r.1 > i64::MAX as u64 {
                return;
            }
            rank.entry(id.to_owned())
                .and_modify(|cur| *cur = (*cur).min(r))
                .or_insert(r);
        }
        for b in batches.iter().filter(|b| b.value.thread_id == thread_id) {
            for i in &b.value.items {
                if is_outer_control_marker(i.seq, i.sequencer_receipt.is_some()) {
                    continue;
                }
                let witness = i
                    .sequencer_receipt
                    .as_ref()
                    .is_some_and(|r| r.sender_did != b.author);
                note(&mut rank, &i.message_id, (u8::from(witness), i.timestamp));
            }
        }
        if !h.space_readable {
            for i in owner.iter().flat_map(|b| &b.value.items) {
                if i.thread_id == thread_id
                    && !is_outer_control_marker(i.seq, i.sequencer_receipt.is_some())
                {
                    note(&mut rank, &i.message_id, (2, i.timestamp));
                }
            }
        } else {
            for i in owner.iter().flat_map(|b| &b.value.items) {
                if i.thread_id == thread_id
                    && !is_outer_control_marker(i.seq, i.sequencer_receipt.is_some())
                    && rank.contains_key(&i.message_id)
                {
                    note(&mut rank, &i.message_id, (2, i.timestamp));
                }
            }
        }

        let mut candidates: Vec<(u64, String)> = rank
            .into_iter()
            .map(|(id, (_, ts))| (ts, id))
            .filter(|(ts, id)| older(*ts, id))
            .collect();
        if candidates.is_empty() {
            return Ok(ThreadPage {
                history: h,
                next: None,
            });
        }
        candidates.sort_unstable_by(|a, b| b.cmp(a));
        let next = (candidates.len() > limit).then(|| {
            let (ts, ref id) = candidates[limit - 1];
            ThreadCursor {
                timestamp: ts,
                message_id: id.clone(),
            }
        });
        let selected_ids: BTreeSet<String> = candidates
            .into_iter()
            .take(limit)
            .map(|(_, id)| id)
            .collect();

        let mut min_seq: Option<u64> = None;
        let mut max_seq: Option<u64> = None;
        let mut observe_seq = |seq: Option<u64>| {
            if let Some(s) = seq {
                min_seq = Some(min_seq.map_or(s, |cur| cur.min(s)));
                max_seq = Some(max_seq.map_or(s, |cur| cur.max(s)));
            }
        };
        for b in batches.iter().filter(|b| b.value.thread_id == thread_id) {
            for i in &b.value.items {
                if selected_ids.contains(&i.message_id) {
                    observe_seq(
                        i.seq
                            .or_else(|| i.sequencer_receipt.as_ref().map(|r| r.seq)),
                    );
                }
            }
        }
        for b in owner.iter().filter(|b| b.value.thread_id == thread_id) {
            for i in &b.value.items {
                if i.thread_id == thread_id && selected_ids.contains(&i.message_id) {
                    observe_seq(
                        i.seq
                            .or_else(|| i.sequencer_receipt.as_ref().map(|r| r.seq)),
                    );
                }
            }
        }
        let control_seq_window = min_seq.zip(max_seq);

        let mut history = self
            .open_selected_subset(
                thread_id,
                batches,
                owner,
                &selected_ids,
                control_seq_window,
                h,
            )
            .await?;
        history.messages.reverse();
        history.control_markers.reverse();
        history.undecryptable.reverse();
        history.redacted.reverse();
        history.rejected.reverse();
        Ok(ThreadPage { history, next })
    }

    /// Every thread this account has history in, from its own records:
    /// MEKs it wrote or was addressed in, and its owner archive. A device
    /// restored after leaving a conversation still finds it here.
    /// Fails with [`Error::NotSupported`] only if neither store can list,
    /// and with [`Error::Backend`] if a sequencer was unreachable (use
    /// [`list_threads_report`](Self::list_threads_report) for the partial
    /// list).
    pub async fn list_threads(&self) -> Result<Vec<ThreadSummary>> {
        let list = self.list_threads_report().await?;
        if list.incomplete.is_empty() {
            Ok(list.threads)
        } else {
            Err(Error::Backend(format!(
                "listThreads incomplete: unreachable sequencers {}",
                list.incomplete.join(", ")
            )))
        }
    }

    /// [`list_threads`](Self::list_threads), returning a partial list with
    /// the unreachable sequencers named instead of failing.
    pub async fn list_threads_report(&self) -> Result<ThreadList> {
        let unsupported = |r: Result<Vec<String>>| match r {
            Err(Error::NotSupported(_)) => Ok(None),
            r => r.map(Some),
        };
        let (sender, incomplete) = match self.b.threads.list_threads_report().await {
            Ok(l) => (Some(l.threads), l.incomplete),
            Err(Error::NotSupported(_)) => (None, Vec::new()),
            Err(e) => return Err(e),
        };
        let owner = unsupported(self.b.mailbox.list_owner_threads().await)?;
        if sender.is_none() && owner.is_none() {
            return Err(Error::NotSupported("listThreads"));
        }
        let (sender, owner) = (sender.unwrap_or_default(), owner.unwrap_or_default());
        let all: BTreeSet<&String> = sender.iter().chain(owner.iter()).collect();
        let threads = all
            .into_iter()
            .map(|t| ThreadSummary {
                thread_id: t.clone(),
                sender_history: sender.contains(t),
                owner_archive: owner.contains(t),
            })
            .collect();
        Ok(ThreadList {
            threads,
            incomplete,
        })
    }
}
