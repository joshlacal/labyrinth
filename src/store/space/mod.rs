//! ATProto Spaces storage (`com.atproto.space.*`) for personal mailboxes and
//! conversation history (`SPEC §9`, Gates 1, 3, and 5).

pub mod host;
pub(crate) mod star;
pub mod thread;

pub use petrel_spaces;
pub use star::{ParsedStarRepo, VerifiedStarRecord};
pub use thread::{SequencedSpaceThreadStore, SpaceThreadStore, batch_cid};

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::{
    AtomicEnrollBundle, EnrollCleanup, KeyPublisher, MailboxStore, MaybeSend, MaybeSync, Stored,
    TimeRange,
};
use crate::attachment::{AttachmentCiphertextMeta, verify_attachment_ciphertext};
use crate::epoch::space_epoch_id;
use crate::records::{
    AttachmentManifest, Bytes, ChannelKeyringRecord, CircleOwnerStateRecord, Device, Epoch,
    EpochMember, MailboxKeysRecord, OtcSession, OwnerBatch, ReadStateRecord, VirtualDevice,
    datetime_from_ms, nsid,
};
use crate::sign::XVerifyingKey;
use crate::{Error, Result};

/// `spaceType` of the personal mailbox Space.
pub const MAILBOX_SPACE_TYPE: &str = "blue.catbird.partridge.mailbox";

/// `spaceType` of a conversation Space.
pub const CONVERSATION_SPACE_TYPE: &str = "blue.catbird.partridge.conversation";

/// `skey` of the personal mailbox Space (one per account).
pub const MAILBOX_SKEY: &str = "self";

/// Most writes in one `applyWrites` (reference PDS `MAX_WRITES`).
pub const MAX_WRITES: usize = 200;

/// Records per `listRecords` page (`Swan` `atproto#5187` permits `1..=100`).
pub const LIST_LIMIT: usize = 50;

pub(super) const MAX_SPACE_PAGES: usize = 1_024;
pub(super) const MAX_SPACE_LIST_ITEMS: usize = 10_000;
pub(super) const MAX_SPACE_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
pub(super) const MAX_SPACE_LIST_RESPONSE_BYTES: usize = 64 * 1024 * 1024;
pub(super) const MAX_SPACE_CURSOR_BYTES: usize = 1_024;

/// Maximum response body size for Space writes, control procedures, and small records (`256 KiB`).
pub const MAX_SPACE_SMALL_RESPONSE_BYTES: usize = 256 * 1024;

/// Maximum response body size for large single-record fetches (`batch`, `ownerBatch`, `mek`, `circleOwnerState`: `2 MiB`).
pub const MAX_SPACE_RECORD_RESPONSE_BYTES: usize = 2 * 1024 * 1024;

/// Maximum total response header bytes accepted on `query_with_headers_bounded` (`64 KiB`).
pub const MAX_SPACE_HEADER_BYTES: usize = 64 * 1024;

pub(super) fn max_record_response_bytes(collection: &str) -> usize {
    match collection {
        nsid::BATCH
        | nsid::OWNER_BATCH
        | nsid::MEK
        | nsid::CIRCLE_OWNER_STATE
        | nsid::CHANNEL_KEYRING => MAX_SPACE_RECORD_RESPONSE_BYTES,
        _ => MAX_SPACE_SMALL_RESPONSE_BYTES,
    }
}

pub(super) fn next_tid_from(now_ms: u64, counter: &std::sync::atomic::AtomicU64) -> String {
    const S32: &[u8; 32] = b"234567abcdefghijklmnopqrstuvwxyz";
    let c = counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let us = now_ms.saturating_mul(1_000).wrapping_add(c);
    let v = ((us & ((1u64 << 53) - 1)) << 10) | (c & 0x3ff);
    (0..13)
        .rev()
        .map(|i| S32[((v >> (5 * i)) & 31) as usize] as char)
        .collect()
}

/// The Space NSIDs the stores call.
pub mod endpoint {
    pub const APPLY_WRITES: &str = "com.atproto.space.applyWrites";
    pub const CREATE_SPACE: &str = "com.atproto.space.createSpace";
    pub const DELETE_SPACE: &str = "com.atproto.space.deleteSpace";
    pub const GET_RECORD: &str = "com.atproto.space.getRecord";
    pub const LIST_RECORDS: &str = "com.atproto.space.listRecords";
    pub const LIST_WRITERS: &str = "com.atproto.space.listWriters";
    pub const LIST_REPOS: &str = LIST_WRITERS;
    pub const LIST_SPACES: &str = "com.atproto.space.listSpaces";
    pub const DELETE_RECORD: &str = "com.atproto.space.deleteRecord";
    pub const AUTHORIZE_SPACE_SYNC: &str = "com.atproto.space.authorizeSpaceSync";
    pub const GET_REPO: &str = "com.atproto.space.getRepo";
    pub const GET_BLOB: &str = "com.atproto.space.getBlob";
    pub const UPLOAD_BLOB: &str = "com.atproto.repo.uploadBlob";
    pub const PUT_MEMBERS: &str = "com.atproto.memberspace.putMembers";
    pub const REMOVE_MEMBERS: &str = "com.atproto.memberspace.removeMembers";
    pub const LIST_MEMBERS: &str = "com.atproto.memberspace.listMembers";
}

/// Every collection the personal mailbox Space holds, for purge.
pub const MAILBOX_COLLECTIONS: [&str; 10] = [
    nsid::DEVICE,
    nsid::EPOCH,
    nsid::EPOCH_MEMBER,
    nsid::VIRTUAL_DEVICE,
    nsid::OTC_SESSION,
    nsid::READ_STATE,
    nsid::CIRCLE_OWNER_STATE,
    nsid::CHANNEL_KEYRING,
    nsid::OWNER_BATCH,
    nsid::ATTACHMENT_MANIFEST,
];

/// Monotonic per-`(space_uri, author_did)` repository commit revision floors.
///
/// Tracks the highest observed commit revision (`repoRev` / `Atproto-Space-Commit`
/// `rev`) per `(space_uri, author_did)` and refuses any rollback (`offered < pinned`)
/// with [`Error::WriterRollback`].
#[derive(Clone, Default, Debug)]
pub struct WriterRevFloors {
    inner: Arc<Mutex<BTreeMap<(String, String), String>>>,
}

impl WriterRevFloors {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn from_map(floors: BTreeMap<(String, String), String>) -> Self {
        let out = Self::new();
        out.replace(&floors);
        out
    }

    /// Read-only check verifying `(space, author, offered_rev)` is well-formed and not
    /// older than any previously authenticated revision floor, without mutating floors.
    pub fn check_not_rolled_back(
        &self,
        space: &str,
        author: &str,
        offered_rev: &str,
    ) -> Result<()> {
        crate::store::validate_writer_rev_floor(space, author, offered_rev)?;
        let key = (
            crate::store::canonical_writer_floor_space(space),
            author.to_owned(),
        );
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(pinned) = guard.get(&key)
            && offered_rev < pinned.as_str()
        {
            return Err(Error::WriterRollback {
                space: space.to_owned(),
                author: author.to_owned(),
                pinned_rev: pinned.clone(),
                offered_rev: offered_rev.to_owned(),
            });
        }
        Ok(())
    }

    pub fn observe(&self, space: &str, author: &str, offered_rev: &str) -> Result<()> {
        crate::store::validate_writer_rev_floor(space, author, offered_rev)?;
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let key = (
            crate::store::canonical_writer_floor_space(space),
            author.to_owned(),
        );
        if let Some(pinned) = guard.get(&key) {
            if offered_rev < pinned.as_str() {
                return Err(Error::WriterRollback {
                    space: space.to_owned(),
                    author: author.to_owned(),
                    pinned_rev: pinned.clone(),
                    offered_rev: offered_rev.to_owned(),
                });
            }
            if offered_rev == pinned.as_str() {
                return Ok(());
            }
            guard.insert(key, offered_rev.to_owned());
            return Ok(());
        }
        if guard.len() >= crate::store::MAX_WRITER_FLOOR_ENTRIES {
            return Err(Error::Malformed("writer revision floor table full"));
        }
        guard.insert(key, offered_rev.to_owned());
        Ok(())
    }

    /// Raises floors from `floors`, keyed by the canonical `at:space/` form; a legacy
    /// `at://{did}/space/...` key and its canonical spelling merge to the maximum revision.
    pub fn seed(&self, floors: &BTreeMap<(String, String), String>) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        for ((space, author), rev) in floors {
            if crate::store::validate_writer_rev_floor(space, author, rev).is_err() {
                continue;
            }
            crate::store::merge_writer_floor_max(&mut guard, space, author, rev);
        }
    }

    /// Replaces the table with `floors`, keyed by the canonical `at:space/` form; a legacy
    /// `at://{did}/space/...` key and its canonical spelling merge to the maximum revision.
    pub fn replace(&self, floors: &BTreeMap<(String, String), String>) {
        let mut next = BTreeMap::new();
        for ((space, author), rev) in floors {
            if crate::store::validate_writer_rev_floor(space, author, rev).is_err() {
                continue;
            }
            crate::store::merge_writer_floor_max(&mut next, space, author, rev);
        }
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        *guard = next;
    }

    pub fn snapshot(&self) -> BTreeMap<(String, String), String> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Every author with an authenticated revision floor in `space`.
    pub fn authors_in(&self, space: &str) -> Vec<String> {
        let space = crate::store::canonical_writer_floor_space(space);
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .keys()
            .filter(|(s, _)| *s == space)
            .map(|(_, author)| author.clone())
            .collect()
    }

    pub fn get(&self, space: &str, author: &str) -> Option<String> {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&(
                crate::store::canonical_writer_floor_space(space),
                author.to_owned(),
            ))
            .cloned()
    }
}

/// Monotonic per-`(collection, logical_id)` CAS version floors for account-private
/// owner-state records (`readState` and `circleOwnerState`).
#[derive(Clone, Default, Debug)]
pub struct OwnerStateVersionFloors {
    inner: Arc<Mutex<BTreeMap<(String, String), u64>>>,
}

impl OwnerStateVersionFloors {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn pinned(&self, collection: &str, logical_id: &str) -> Option<u64> {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&(collection.to_owned(), logical_id.to_owned()))
            .copied()
    }

    /// Read-only check that `ver` is well formed and not below the pinned
    /// floor for `(collection, logical_id)`; never raises the floor.
    pub fn check(&self, collection: &str, logical_id: &str, ver: u64) -> Result<()> {
        crate::store::validate_owner_state_version_floor(collection, logical_id, ver)?;
        if self
            .pinned(collection, logical_id)
            .is_some_and(|pinned| ver < pinned)
        {
            return Err(Error::Malformed("owner state version rollback"));
        }
        Ok(())
    }

    pub fn observe(&self, collection: &str, logical_id: &str, ver: u64) -> Result<()> {
        crate::store::validate_owner_state_version_floor(collection, logical_id, ver)?;
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let key = (collection.to_owned(), logical_id.to_owned());
        if let Some(&pinned) = guard.get(&key) {
            if ver < pinned {
                return Err(Error::Malformed("owner state version rollback"));
            }
            if ver > pinned {
                guard.insert(key, ver);
            }
            return Ok(());
        }
        if guard.len() >= crate::store::MAX_WRITER_FLOOR_ENTRIES {
            return Err(Error::Malformed("owner state version floor table full"));
        }
        guard.insert(key, ver);
        Ok(())
    }

    pub fn seed(&self, floors: &BTreeMap<(String, String), u64>) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        for ((collection, logical_id), &ver) in floors {
            if crate::store::validate_owner_state_version_floor(collection, logical_id, ver)
                .is_err()
            {
                continue;
            }
            let key = (collection.clone(), logical_id.clone());
            match guard.get(&key) {
                Some(&cur) if cur >= ver => {}
                Some(_) => {
                    guard.insert(key, ver);
                }
                None if guard.len() < crate::store::MAX_WRITER_FLOOR_ENTRIES => {
                    guard.insert(key, ver);
                }
                None => {}
            }
        }
    }

    pub fn replace(&self, floors: &BTreeMap<(String, String), u64>) {
        let mut next = BTreeMap::new();
        for ((collection, logical_id), &ver) in floors {
            if crate::store::validate_owner_state_version_floor(collection, logical_id, ver)
                .is_err()
            {
                continue;
            }
            let key = (collection.clone(), logical_id.clone());
            if next.len() >= crate::store::MAX_WRITER_FLOOR_ENTRIES && !next.contains_key(&key) {
                continue;
            }
            next.insert(key, ver);
        }
        *self.inner.lock().unwrap_or_else(|e| e.into_inner()) = next;
    }

    pub fn snapshot(&self) -> BTreeMap<(String, String), u64> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    pub fn clear(&self) {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).clear();
    }
}

/// Member access entry in `com.atproto.memberspace.{putMembers,listMembers}`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MemberAccess {
    pub did: String,
    pub read: bool,
    pub write: bool,
}

/// Output of `com.atproto.space.authorizeSpaceSync`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AuthorizeSpaceSyncOut {
    pub credential: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub space_rev: Option<String>,
}

/// Union item of `com.atproto.space.listWriters` (`#repoWrite` / `#repoRemoved`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "$type")]
pub enum WriterUpdate {
    #[serde(rename = "com.atproto.space.defs#repoWrite", rename_all = "camelCase")]
    RepoWrite {
        repo: String,
        repo_rev: String,
        data: Bytes,
        space_rev: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        prev_space_rev: Option<String>,
    },
    #[serde(
        rename = "com.atproto.space.defs#repoRemoved",
        rename_all = "camelCase"
    )]
    RepoRemoved {
        repo: String,
        space_rev: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        prev_space_rev: Option<String>,
    },
}

/// Transport-level error from a `com.atproto.space.*` or blob endpoint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpaceError {
    pub status: u16,
    pub error: Option<String>,
    pub message: Option<String>,
}

impl SpaceError {
    pub fn named(status: u16, name: &str, msg: impl Into<String>) -> Self {
        Self {
            status,
            error: Some(name.to_owned()),
            message: Some(msg.into()),
        }
    }
}

/// Async transport for `com.atproto.space.*` and Space-scoped blobs (`?Send` on `wasm32`).
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
pub trait SpaceRpc: MaybeSend + MaybeSync {
    async fn query(
        &self,
        nsid: &str,
        params: &[(&str, String)],
    ) -> core::result::Result<Vec<u8>, SpaceError>;

    /// Bounded [`Self::query`] rejecting responses strictly larger than `max_bytes`.
    async fn query_bounded(
        &self,
        nsid: &str,
        params: &[(&str, String)],
        max_bytes: usize,
    ) -> core::result::Result<Vec<u8>, SpaceError> {
        let body = self.query(nsid, params).await?;
        if body.len() > max_bytes {
            return Err(SpaceError::named(
                502,
                "ResponseTooLarge",
                format!("space response exceeds {max_bytes} bytes"),
            ));
        }
        Ok(body)
    }

    /// Query carrying request headers (such as `Accept-Signature` for RFC 9421 + HPKE
    /// `0xFFFF` Export MAC negotiation) and returning `(response_headers, body)`.
    async fn query_with_headers(
        &self,
        nsid: &str,
        params: &[(&str, String)],
        _headers: &[(String, String)],
    ) -> core::result::Result<(Vec<(String, String)>, Vec<u8>), SpaceError> {
        let body = self.query(nsid, params).await?;
        Ok((Vec::new(), body))
    }

    /// Bounded [`Self::query_with_headers`] capping response headers and body size.
    async fn query_with_headers_bounded(
        &self,
        nsid: &str,
        params: &[(&str, String)],
        headers: &[(String, String)],
        max_bytes: usize,
    ) -> core::result::Result<(Vec<(String, String)>, Vec<u8>), SpaceError> {
        let (resp_headers, body) = self.query_with_headers(nsid, params, headers).await?;
        let header_bytes = resp_headers.iter().try_fold(0usize, |acc, (k, v)| {
            acc.checked_add(k.len())?.checked_add(v.len())
        });
        if header_bytes.is_none_or(|n| n > MAX_SPACE_HEADER_BYTES) {
            return Err(SpaceError::named(
                502,
                "ResponseTooLarge",
                format!("space response headers exceed {MAX_SPACE_HEADER_BYTES} bytes"),
            ));
        }
        if body.len() > max_bytes {
            return Err(SpaceError::named(
                502,
                "ResponseTooLarge",
                format!("space response exceeds {max_bytes} bytes"),
            ));
        }
        Ok((resp_headers, body))
    }

    async fn procedure(
        &self,
        nsid: &str,
        payload: &[u8],
    ) -> core::result::Result<Vec<u8>, SpaceError>;

    /// Bounded [`Self::procedure`] rejecting responses strictly larger than `max_bytes`.
    async fn procedure_bounded(
        &self,
        nsid: &str,
        payload: &[u8],
        max_bytes: usize,
    ) -> core::result::Result<Vec<u8>, SpaceError> {
        let body = self.procedure(nsid, payload).await?;
        if body.len() > max_bytes {
            return Err(SpaceError::named(
                502,
                "ResponseTooLarge",
                format!("space response exceeds {max_bytes} bytes"),
            ));
        }
        Ok(body)
    }

    async fn upload_blob(
        &self,
        _bytes: &[u8],
        _mime_type: &str,
    ) -> core::result::Result<String, SpaceError> {
        Err(SpaceError::named(
            501,
            "MethodNotImplemented",
            "uploadBlob not configured",
        ))
    }

    async fn get_blob(
        &self,
        _space: &str,
        _did: &str,
        _cid: &str,
    ) -> core::result::Result<Vec<u8>, SpaceError> {
        Err(SpaceError::named(
            501,
            "MethodNotImplemented",
            "space.getBlob not configured",
        ))
    }

    /// Bounded [`Self::get_blob`] rejecting blobs strictly larger than `max_bytes`.
    async fn get_blob_bounded(
        &self,
        space: &str,
        did: &str,
        cid: &str,
        max_bytes: usize,
    ) -> core::result::Result<Vec<u8>, SpaceError> {
        let bytes = self.get_blob(space, did, cid).await?;
        if bytes.len() > max_bytes {
            return Err(SpaceError::named(
                502,
                "ResponseTooLarge",
                format!("space response exceeds {max_bytes} bytes"),
            ));
        }
        Ok(bytes)
    }

    /// Optional host `#atproto_kem` P-256 `did:key:zDn...` for RFC 9421 + HPKE `0xFFFF`
    /// Export MAC negotiation on `com.atproto.space.{getRecord,getRepo}`.
    async fn host_kem_did_key(
        &self,
        _space: &str,
    ) -> core::result::Result<Option<String>, SpaceError> {
        Ok(None)
    }

    /// `true` only when this transport itself verifies every Space read
    /// response (RFC 9421 + HPKE `0xFFFF` Export MAC on `getRecord`/`getRepo`,
    /// writer-inventory commitment on `listWriters`) and fails closed. When
    /// no host KEM key is known, readers accept plain responses only from a
    /// transport that returns `true`; otherwise they refuse with
    /// [`Error::Unauthenticated`].
    fn authenticates_responses(&self) -> bool {
        false
    }

    /// `true` only when the underlying `com.atproto.space.listRecords` backend
    /// explicitly guarantees strictly descending `rkey` order across all pages
    /// of a collection listing.
    ///
    /// The pinned `com.atproto.space.listRecords` lexicon makes no sort-order
    /// guarantee, so this defaults to `false` and [`SpaceMailboxStore`] scans
    /// all pages before filtering. Backends that explicitly guarantee strictly
    /// descending `rkey` pagination (such as [`host::SpaceClient`]) may return
    /// `true` to enable bounded early termination; even then,
    /// [`SpaceMailboxStore`] falls back to a full scan if any out-of-order key
    /// is observed.
    fn guarantees_descending_rkey_order(&self) -> bool {
        false
    }
}

/// A Space reference, `at:space/{spaceDid}/{spaceType}/{skey}`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct SpaceRef {
    pub space_did: String,
    pub space_type: String,
    pub skey: String,
}

impl SpaceRef {
    /// The personal mailbox Space of `did`.
    pub fn mailbox(did: &str) -> Self {
        Self {
            space_did: did.to_owned(),
            space_type: MAILBOX_SPACE_TYPE.to_owned(),
            skey: MAILBOX_SKEY.to_owned(),
        }
    }

    /// Conversation Space `at:space/{authority_did}/blue.catbird.partridge.conversation/{skey}`.
    pub fn conversation(authority_did: &str, skey: &str) -> Self {
        Self {
            space_did: authority_did.to_owned(),
            space_type: CONVERSATION_SPACE_TYPE.to_owned(),
            skey: skey.to_owned(),
        }
    }

    /// Parses the canonical `at:space/{did}/{type}/{skey}` form via
    /// [`petrel_spaces::SpaceRef::parse`]; a record URI inside a Space is refused.
    pub fn parse(s: &str) -> Result<Self> {
        petrel_spaces::SpaceRef::parse(s)
            .map(Self::from)
            .map_err(|_| Error::Malformed("space ref"))
    }

    /// Parses canonical `at:space/{did}/{type}/{skey}` or, leniently for values read back from
    /// storage, the alpha `at://{did}/space/{type}/{skey}` form via
    /// [`petrel_spaces::AtUri::from_legacy_space_uri`] (TODO: remove before beta).
    pub fn parse_hedged(s: &str) -> Result<Self> {
        let canonical = petrel_spaces::AtUri::from_legacy_space_uri(s);
        Self::parse(canonical.as_deref().unwrap_or(s))
    }

    /// Converts to a validated [`petrel_spaces::SpaceRef`].
    pub fn to_space_uri(&self) -> Result<petrel_spaces::SpaceRef> {
        petrel_spaces::SpaceRef::parse(self.to_string()).map_err(|_| Error::Malformed("space ref"))
    }
}

impl From<petrel_spaces::SpaceRef> for SpaceRef {
    fn from(uri: petrel_spaces::SpaceRef) -> Self {
        Self {
            space_did: uri.space_did().to_string(),
            space_type: uri.space_type().to_string(),
            skey: uri.skey().to_string(),
        }
    }
}

impl core::fmt::Display for SpaceRef {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "at:space/{}/{}/{}",
            self.space_did, self.space_type, self.skey
        )
    }
}

#[cfg(feature = "sim")]
thread_local! {
    static FORBID_MEMBER_REPO_SPACE_NOT_FOUND: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
}

/// Set the simulation-only P16 regression and return its previous scoped value.
#[doc(hidden)]
#[inline]
pub fn set_sim_member_repo_space_not_found_as_forbidden(enabled: bool) -> bool {
    #[cfg(feature = "sim")]
    {
        FORBID_MEMBER_REPO_SPACE_NOT_FOUND.with(|active| active.replace(enabled))
    }
    #[cfg(not(feature = "sim"))]
    {
        let _ = enabled;
        false
    }
}

#[inline(always)]
fn forbid_member_repo_space_not_found() -> bool {
    #[cfg(feature = "sim")]
    {
        FORBID_MEMBER_REPO_SPACE_NOT_FOUND.with(std::cell::Cell::get)
    }
    #[cfg(not(feature = "sim"))]
    {
        false
    }
}

/// Map a member-repository response without treating an unsigned missing Space as removal proof.
///
/// Only an authenticated denial reaches this boundary as `401`/`403`. A relay's unsigned
/// `400`/`404 SpaceNotFound` remains `NotFound`, so read callers cannot enter owner-history
/// fallback and write callers cannot mistake it for permission to dequeue shared-archive work.
pub fn map_member_repo_space_error(e: SpaceError) -> Error {
    let missing_space =
        matches!(e.status, 400 | 404) && e.error.as_deref() == Some("SpaceNotFound");
    if missing_space && forbid_member_repo_space_not_found() {
        Error::Forbidden
    } else {
        map_space_error(e)
    }
}

/// Maps a `com.atproto.space.*` error to the store error.
pub fn map_space_error(e: SpaceError) -> Error {
    let is_not_found_status = e.status == 404 || e.status == 400;
    match e.error.as_deref() {
        Some("MethodNotImplemented") if e.status == 501 => Error::NotSupported("Space endpoint"),
        Some("ResponseTooLarge") => Error::Backend(
            e.message
                .unwrap_or_else(|| "space response exceeds limit".to_owned()),
        ),
        Some("StorageLimitExceeded") => Error::StorageLimitExceeded(
            e.message
                .unwrap_or_else(|| "account storage limit exceeded".to_owned()),
        ),
        Some("HostStorageFull") => Error::HostStorageFull(
            e.message
                .unwrap_or_else(|| "space host storage full".to_owned()),
        ),
        _ if e.status == 507 => Error::HostStorageFull(
            e.message
                .unwrap_or_else(|| "space host storage full".to_owned()),
        ),
        Some("RecordAlreadyExists" | "InvalidSwap" | "ConcurrentWrite") => Error::Conflict,
        _ if e.status == 409 => Error::Conflict,
        Some("RecordNotFound" | "BlobNotFound") if is_not_found_status => Error::NotFound("record"),
        Some("SpaceNotFound") if is_not_found_status => Error::NotFound("space"),
        Some("SpaceDeleted" | "AccountNotAuthorized" | "NotAuthorized" | "CredentialRevoked") => {
            Error::Forbidden
        }
        Some("RepoNotFound") if is_not_found_status => Error::NotFound("repo"),
        _ if e.status == 403 || e.status == 401 => Error::Forbidden,
        name => Error::Backend(format!(
            "space {}: {}: {}",
            e.status,
            name.unwrap_or("no error name"),
            e.message.as_deref().unwrap_or("")
        )),
    }
}

// ---- wire shapes (com.atproto.space lexicons) ----

#[derive(Serialize)]
#[serde(tag = "$type")]
pub(super) enum WriteOp {
    #[serde(rename = "com.atproto.space.applyWrites#create")]
    Create {
        collection: &'static str,
        #[serde(skip_serializing_if = "Option::is_none")]
        rkey: Option<String>,
        value: Value,
    },
    #[serde(rename = "com.atproto.space.applyWrites#update")]
    Update {
        collection: &'static str,
        rkey: String,
        value: Value,
    },
    #[serde(rename = "com.atproto.space.applyWrites#delete")]
    Delete {
        collection: &'static str,
        rkey: String,
    },
}

#[derive(Serialize)]
pub(super) struct ApplyWritesIn<'a> {
    pub space: String,
    pub repo: &'a str,
    pub validate: bool,
    pub writes: &'a [WriteOp],
}

#[derive(Deserialize)]
pub(super) struct ApplyWritesOut {
    #[serde(default)]
    pub results: Vec<WriteResult>,
}

#[derive(Deserialize)]
pub(super) struct WriteResult {
    pub uri: Option<String>,
    #[serde(default)]
    pub cid: Option<String>,
}

#[derive(Serialize)]
struct DeleteRecordIn<'a> {
    space: String,
    repo: &'a str,
    collection: &'static str,
    rkey: String,
}

#[derive(Deserialize)]
pub(super) struct GetRecordOut {
    #[serde(default)]
    pub uri: Option<String>,
    #[serde(default)]
    pub cid: Option<String>,
    pub value: Value,
}

#[derive(Deserialize)]
pub(super) struct ListRecordsOut {
    pub cursor: Option<String>,
    pub records: Vec<ListedRecord>,
}

#[derive(Deserialize)]
pub(super) struct ListedRecord {
    pub rkey: String,
    #[serde(default)]
    pub cid: Option<String>,
    pub value: Option<Value>,
}

pub(super) fn encode<T: Serialize>(v: &T) -> Result<Value> {
    serde_json::to_value(v).map_err(|e| Error::Backend(format!("encode: {e}")))
}

pub(super) fn decode<T: DeserializeOwned>(v: Value) -> Result<T> {
    serde_json::from_value(v).map_err(|_| Error::Malformed("space record"))
}

pub(super) fn decode_body<T: DeserializeOwned>(body: &[u8]) -> Result<T> {
    serde_json::from_slice(body).map_err(|e| Error::Backend(format!("bad space response: {e}")))
}

pub(super) fn uri_rkey(uri: &str) -> Result<String> {
    uri.rsplit('/')
        .next()
        .filter(|r| !r.is_empty())
        .map(str::to_owned)
        .ok_or(Error::Backend("space write result without rkey".into()))
}

fn system_now_ms() -> u64 {
    web_time::SystemTime::now()
        .duration_since(web_time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[derive(Default)]
struct NoopKeyPublisher;

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl KeyPublisher for NoopKeyPublisher {
    async fn publish(&self, _record: &MailboxKeysRecord) -> Result<()> {
        Ok(())
    }

    async fn retract(&self) -> Result<()> {
        Ok(())
    }
}

#[derive(Default)]
struct OwnerBatchCache {
    /// Mailbox commit revision (`repoRev`) observed when `by_thread` was populated.
    rev: Option<String>,
    /// Monotonic local invalidation counter to prevent concurrent writes from
    /// being overwritten by an in-flight cache fill.
    generation: u64,
    by_thread: HashMap<String, Vec<Stored<OwnerBatch>>>,
}

impl OwnerBatchCache {
    fn invalidate(&mut self) {
        self.rev = None;
        self.generation = self.generation.wrapping_add(1);
        self.by_thread.clear();
    }

    fn get(&self, thread_id: Option<&str>) -> Vec<Stored<OwnerBatch>> {
        match thread_id {
            Some(tid) => self.by_thread.get(tid).cloned().unwrap_or_default(),
            None => {
                let mut all: Vec<Stored<OwnerBatch>> =
                    self.by_thread.values().flatten().cloned().collect();
                all.sort_by(|a, b| a.rkey.cmp(&b.rkey));
                all
            }
        }
    }
}

/// A personal mailbox in the owner's own Space on its PDS.
pub struct SpaceMailboxStore {
    did: String,
    space: SpaceRef,
    t: Arc<dyn SpaceRpc>,
    keys: Box<dyn KeyPublisher>,
    now_ms: crate::store::ClockFn,
    tid_counter: std::sync::atomic::AtomicU64,
    page: usize,
    floors: WriterRevFloors,
    version_floors: OwnerStateVersionFloors,
    owner_batch_cache: Mutex<OwnerBatchCache>,
}

impl SpaceMailboxStore {
    /// Constructs a [`SpaceMailboxStore`] bound to `space` and `did`.
    /// Attach a public `mailboxKeys` publisher via [`Self::with_key_publisher`].
    pub fn new(
        transport: impl Into<Arc<dyn SpaceRpc>>,
        space: SpaceRef,
        did: impl Into<String>,
    ) -> Self {
        Self {
            did: did.into(),
            space,
            t: transport.into(),
            keys: Box::new(NoopKeyPublisher),
            now_ms: Arc::new(system_now_ms),
            tid_counter: std::sync::atomic::AtomicU64::new(1),
            page: LIST_LIMIT,
            floors: WriterRevFloors::new(),
            version_floors: OwnerStateVersionFloors::new(),
            owner_batch_cache: Mutex::new(OwnerBatchCache::default()),
        }
    }

    /// Convenience constructor for `did`'s canonical [`SpaceRef::mailbox`] with an explicit publisher.
    pub fn for_owner(
        did: &str,
        transport: impl Into<Arc<dyn SpaceRpc>>,
        mailbox_keys: Box<dyn KeyPublisher>,
    ) -> Self {
        Self::new(transport, SpaceRef::mailbox(did), did.to_owned())
            .with_key_publisher(mailbox_keys)
    }

    /// Validated constructor checking `space` is `blue.catbird.partridge.mailbox` owned by `owner_did`.
    pub fn in_space(
        owner_did: &str,
        space: SpaceRef,
        transport: impl Into<Arc<dyn SpaceRpc>>,
        mailbox_keys: Box<dyn KeyPublisher>,
    ) -> Result<Self> {
        if space.space_type != MAILBOX_SPACE_TYPE {
            return Err(Error::Malformed("mailbox Space type"));
        }
        if space.space_did != owner_did || !owner_did.starts_with("did:") || owner_did.contains('/')
        {
            return Err(Error::Malformed("mailbox Space owner"));
        }
        Ok(Self::new(transport, space, owner_did.to_owned()).with_key_publisher(mailbox_keys))
    }

    #[doc(hidden)]
    pub fn in_space_unchecked_for_test(
        space: SpaceRef,
        transport: impl Into<Arc<dyn SpaceRpc>>,
        mailbox_keys: Box<dyn KeyPublisher>,
    ) -> Self {
        let did = space.space_did.clone();
        Self::new(transport, space, did).with_key_publisher(mailbox_keys)
    }

    pub fn with_key_publisher(mut self, keys: Box<dyn KeyPublisher>) -> Self {
        self.keys = keys;
        self
    }

    /// Records per `listRecords` page (`1..=1000`; default [`LIST_LIMIT`]).
    pub fn with_page_size(mut self, n: usize) -> Self {
        self.page = n.clamp(1, 1_000);
        self
    }

    /// Replaces the clock that stamps `lastUsedAt`.
    pub fn with_clock(mut self, now_ms: crate::store::ClockFn) -> Self {
        self.now_ms = now_ms;
        self
    }

    /// Attaches a shared [`WriterRevFloors`] tracker.
    pub fn with_writer_rev_floors(mut self, floors: WriterRevFloors) -> Self {
        self.floors = floors;
        self
    }

    /// Returns the attached [`WriterRevFloors`] tracker.
    pub fn writer_rev_floors(&self) -> &WriterRevFloors {
        &self.floors
    }

    /// Queries `listSpaces` for this mailbox's authority and checks the
    /// owner's `(space_uri, owner_did)` commit revision against the pinned
    /// floor. The listing is not authenticated, so it never raises the floor;
    /// only an authenticated commit does.
    pub async fn observe_space_revision(&self) -> Result<Option<String>> {
        let p = [
            ("spaceDid", self.space.space_did.clone()),
            ("spaceType", self.space.space_type.clone()),
            ("limit", "100".to_owned()),
        ];
        let body = self
            .t
            .query_bounded(endpoint::LIST_SPACES, &p, MAX_SPACE_SMALL_RESPONSE_BYTES)
            .await
            .map_err(map_space_error)?;
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct SpaceView {
            space: String,
            #[serde(default)]
            repo_rev: Option<String>,
        }
        #[derive(Deserialize)]
        struct Out {
            #[serde(default)]
            spaces: Vec<SpaceView>,
        }
        let out: Out = decode_body(&body)?;
        let target = self.space.to_string();
        for s in out.spaces {
            if s.space == target
                && let Some(rev) = s.repo_rev
            {
                self.floors
                    .check_not_rolled_back(&target, &self.did, &rev)?;
                return Ok(Some(rev));
            }
        }
        Ok(None)
    }

    pub fn space(&self) -> &SpaceRef {
        &self.space
    }

    async fn apply_results(&self, writes: &[WriteOp]) -> Result<Vec<WriteResult>> {
        if writes.is_empty() {
            return Ok(Vec::new());
        }
        if writes.len() > MAX_WRITES {
            return Err(Error::Backend(format!(
                "space applyWrites: {} writes, max {MAX_WRITES}",
                writes.len()
            )));
        }
        let input = ApplyWritesIn {
            space: self.space.to_string(),
            repo: &self.did,
            validate: false,
            writes,
        };
        let payload =
            serde_json::to_vec(&input).map_err(|e| Error::Backend(format!("encode: {e}")))?;
        let body = self
            .t
            .procedure_bounded(
                endpoint::APPLY_WRITES,
                &payload,
                MAX_SPACE_SMALL_RESPONSE_BYTES,
            )
            .await
            .map_err(map_space_error)?;
        let out: ApplyWritesOut = decode_body(&body)?;
        Ok(out.results)
    }

    async fn apply(&self, writes: &[WriteOp]) -> Result<Vec<Option<String>>> {
        Ok(self
            .apply_results(writes)
            .await?
            .into_iter()
            .map(|r| r.uri)
            .collect())
    }

    async fn get_with_cid_raw<T: DeserializeOwned>(
        &self,
        collection: &str,
        rkey: &str,
    ) -> Result<Option<(T, Option<String>, Value)>> {
        let p = [
            ("space", self.space.to_string()),
            ("repo", self.did.clone()),
            ("collection", collection.to_owned()),
            ("rkey", rkey.to_owned()),
        ];
        match self
            .t
            .query_bounded(
                endpoint::GET_RECORD,
                &p,
                max_record_response_bytes(collection),
            )
            .await
            .map_err(map_space_error)
        {
            Ok(body) => {
                let out: GetRecordOut = decode_body(&body)?;
                let raw = out.value.clone();
                Ok(Some((decode(out.value)?, out.cid, raw)))
            }
            Err(Error::NotFound("record" | "repo")) => Ok(None),
            Err(e) => Err(e),
        }
    }

    async fn get_with_cid<T: DeserializeOwned>(
        &self,
        collection: &str,
        rkey: &str,
    ) -> Result<Option<(T, Option<String>)>> {
        Ok(self
            .get_with_cid_raw(collection, rkey)
            .await?
            .map(|(value, cid, _)| (value, cid)))
    }

    async fn get<T: DeserializeOwned>(&self, collection: &str, rkey: &str) -> Result<Option<T>> {
        Ok(self
            .get_with_cid(collection, rkey)
            .await?
            .map(|(value, _)| value))
    }

    async fn delete_record_idempotent(&self, collection: &'static str, rkey: &str) -> Result<()> {
        let input = DeleteRecordIn {
            space: self.space.to_string(),
            repo: &self.did,
            collection,
            rkey: rkey.to_owned(),
        };
        let payload =
            serde_json::to_vec(&input).map_err(|e| Error::Backend(format!("encode: {e}")))?;
        match self
            .t
            .procedure_bounded(
                endpoint::DELETE_RECORD,
                &payload,
                MAX_SPACE_SMALL_RESPONSE_BYTES,
            )
            .await
            .map_err(map_space_error)
        {
            Ok(_) | Err(Error::NotFound("record" | "repo")) => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// Every `(rkey, cid, value)` of `collection`, ascending by `rkey`.
    async fn list_raw_with_cid(
        &self,
        collection: &str,
        values: bool,
    ) -> Result<Vec<(String, Option<String>, Value)>> {
        self.list_raw_with_cid_bounded(collection, values, None, None)
            .await
    }

    /// Every `(rkey, cid, value)` of `collection` whose `rkey` falls within
    /// `[min_rkey, max_rkey_exclusive)`, ascending by `rkey`.
    ///
    /// Because the pinned `com.atproto.space.listRecords` lexicon makes no
    /// sort-order guarantee, early pagination termination is enabled only when
    /// the transport explicitly reports
    /// [`SpaceRpc::guarantees_descending_rkey_order`]. When that guarantee is
    /// present and `min_rkey` is set, pagination stops after the first page
    /// that drops below `min_rkey`, while still disabling early termination if
    /// any two consecutive keys (within a page or across page boundaries) are
    /// not strictly descending.
    async fn list_raw_with_cid_bounded(
        &self,
        collection: &str,
        values: bool,
        min_rkey: Option<&str>,
        max_rkey_exclusive: Option<&str>,
    ) -> Result<Vec<(String, Option<String>, Value)>> {
        let mut out: Vec<(String, Option<String>, Value)> = Vec::new();
        let mut cursor: Option<String> = None;
        let mut seen_cursors = std::collections::BTreeSet::new();
        let mut response_bytes = 0usize;
        let mut total_records = 0usize;
        let mut strictly_descending = self.t.guarantees_descending_rkey_order();
        let mut prev_rkey: Option<String> = None;
        let mut saw_below_min = false;
        for _ in 0..MAX_SPACE_PAGES {
            let mut p = vec![
                ("space", self.space.to_string()),
                ("repo", self.did.clone()),
                ("collection", collection.to_owned()),
                ("limit", self.page.to_string()),
            ];
            if !values {
                p.push(("excludeValues", "true".to_owned()));
            }
            if let Some(c) = &cursor {
                p.push(("cursor", c.clone()));
            }
            let body = match self
                .t
                .query_bounded(endpoint::LIST_RECORDS, &p, MAX_SPACE_RESPONSE_BYTES)
                .await
                .map_err(map_space_error)
            {
                Ok(body) => body,
                Err(Error::NotFound("repo")) => {
                    out.sort_by(|a, b| a.0.cmp(&b.0));
                    return Ok(out);
                }
                Err(e) => return Err(e),
            };
            if body.len() > MAX_SPACE_RESPONSE_BYTES {
                return Err(Error::Backend(format!(
                    "space response exceeds {MAX_SPACE_RESPONSE_BYTES} bytes"
                )));
            }
            response_bytes = response_bytes.checked_add(body.len()).ok_or_else(|| {
                Error::Backend("space listing response byte count overflow".into())
            })?;
            if response_bytes > MAX_SPACE_LIST_RESPONSE_BYTES {
                return Err(Error::Backend(format!(
                    "space listing responses exceed {MAX_SPACE_LIST_RESPONSE_BYTES} bytes"
                )));
            }
            let page: ListRecordsOut = decode_body(&body)?;
            if page.records.len() > self.page {
                return Err(Error::Backend(format!(
                    "space page exceeds {} records",
                    self.page
                )));
            }
            total_records = total_records
                .checked_add(page.records.len())
                .ok_or_else(|| Error::Backend("space listing item count overflow".into()))?;
            if total_records > MAX_SPACE_LIST_ITEMS {
                return Err(Error::Backend(format!(
                    "space listing exceeds {MAX_SPACE_LIST_ITEMS} records"
                )));
            }
            for r in page.records {
                if let Some(prev) = &prev_rkey
                    && r.rkey.as_str() >= prev.as_str()
                {
                    strictly_descending = false;
                }
                let below_min = min_rkey.is_some_and(|min| r.rkey.as_str() < min);
                if below_min {
                    saw_below_min = true;
                }
                let above_max = max_rkey_exclusive.is_some_and(|max| r.rkey.as_str() >= max);
                prev_rkey = Some(r.rkey.clone());
                if !below_min && !above_max {
                    out.push((r.rkey, r.cid, r.value.unwrap_or(Value::Null)));
                }
            }
            if min_rkey.is_some() && strictly_descending && saw_below_min {
                out.sort_by(|a, b| a.0.cmp(&b.0));
                return Ok(out);
            }
            match page.cursor {
                Some(c) if c.len() > MAX_SPACE_CURSOR_BYTES => {
                    return Err(Error::Backend(format!(
                        "space cursor exceeds {MAX_SPACE_CURSOR_BYTES} bytes"
                    )));
                }
                Some(c) if seen_cursors.insert(c.clone()) => cursor = Some(c),
                Some(_) => return Err(Error::Backend("space cursor cycle".into())),
                None => {
                    out.sort_by(|a, b| a.0.cmp(&b.0));
                    return Ok(out);
                }
            }
        }
        Err(Error::Backend("space listing too long".into()))
    }

    /// Every `(rkey, value)` of `collection`, ascending by `rkey`.
    async fn list_raw(&self, collection: &str, values: bool) -> Result<Vec<(String, Value)>> {
        Ok(self
            .list_raw_with_cid(collection, values)
            .await?
            .into_iter()
            .map(|(k, _, v)| (k, v))
            .collect())
    }

    async fn list_with_cid<T: DeserializeOwned>(
        &self,
        collection: &str,
    ) -> Result<Vec<(String, T, Option<String>)>> {
        self.list_raw_with_cid(collection, true)
            .await?
            .into_iter()
            .map(|(k, cid, v)| Ok((k, decode(v)?, cid)))
            .collect()
    }

    async fn list<T: DeserializeOwned>(&self, collection: &str) -> Result<Vec<(String, T)>> {
        self.list_raw(collection, true)
            .await?
            .into_iter()
            .map(|(k, v)| Ok((k, decode(v)?)))
            .collect()
    }

    async fn create(
        &self,
        collection: &'static str,
        rkey: String,
        value: &impl Serialize,
    ) -> Result<()> {
        self.apply(&[WriteOp::Create {
            collection,
            rkey: Some(rkey),
            value: encode(value)?,
        }])
        .await?;
        Ok(())
    }

    async fn update(
        &self,
        collection: &'static str,
        rkey: String,
        value: &impl Serialize,
    ) -> Result<()> {
        self.apply(&[WriteOp::Update {
            collection,
            rkey,
            value: encode(value)?,
        }])
        .await?;
        Ok(())
    }

    fn is_hyphenated_uuid_36(s: &str) -> bool {
        let b = s.as_bytes();
        if b.len() != 36 {
            return false;
        }
        for (i, &ch) in b.iter().enumerate() {
            if matches!(i, 8 | 13 | 18 | 23) {
                if ch != b'-' {
                    return false;
                }
            } else if !ch.is_ascii_hexdigit() {
                return false;
            }
        }
        true
    }

    fn versioned_cas_rkey(logical_id: &str, version: u64) -> String {
        format!("{logical_id}-{version:012}")
    }

    fn match_versioned_rkey(logical_id: &str, rkey: &str) -> Option<u64> {
        if rkey == logical_id {
            return Some(0);
        }
        let suffix = rkey.strip_prefix(logical_id)?.strip_prefix('-')?;
        if suffix.len() != 12 || !suffix.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        suffix.parse::<u64>().ok().filter(|&v| v >= 1)
    }

    fn split_versioned_rkey(rkey: &str) -> (&str, u64) {
        if !Self::is_hyphenated_uuid_36(rkey)
            && let Some((prefix, suffix)) = rkey.rsplit_once('-')
            && !prefix.is_empty()
            && suffix.len() == 12
            && suffix.bytes().all(|b| b.is_ascii_digit())
            && let Ok(ver) = suffix.parse::<u64>()
            && ver >= 1
        {
            return (prefix, ver);
        }
        (rkey, 0)
    }

    async fn get_versioned_cas<T: DeserializeOwned>(
        &self,
        collection: &'static str,
        logical_id: &str,
    ) -> Result<Option<(T, Option<String>, u64)>> {
        const MAX_ATTEMPTS: usize = 4;

        for _ in 0..MAX_ATTEMPTS {
            let best = self
                .list_raw_with_cid(collection, false)
                .await?
                .into_iter()
                .filter_map(|(rkey, cid, _)| {
                    Self::match_versioned_rkey(logical_id, &rkey).map(|ver| (ver, rkey, cid))
                })
                .max_by_key(|(ver, _, _)| *ver);
            let Some((ver, rkey, list_cid)) = best else {
                if self
                    .version_floors
                    .pinned(collection, logical_id)
                    .is_some_and(|pinned| pinned > 0)
                {
                    return Err(Error::Malformed("owner state version rollback"));
                }
                return Ok(None);
            };
            // Check only: the record is not authenticated until the client opens
            // it, so the floor is raised by the client after decryption.
            self.version_floors.check(collection, logical_id, ver)?;
            if let Some((rec, get_cid, _)) = self.get_with_cid_raw::<T>(collection, &rkey).await? {
                return Ok(Some((rec, get_cid.or(list_cid), ver)));
            }
            // The selected version was concurrently compacted between `listRecords`
            // and `getRecord`; retry the lookup up to `MAX_ATTEMPTS`.
        }

        // Every listing observed a current record, but each subsequent fetch lost
        // a concurrent compaction race; surface a retryable conflict rather than
        // misreporting absence or version rollback.
        Err(Error::Conflict)
    }

    async fn list_versioned_cas<T: DeserializeOwned>(
        &self,
        collection: &'static str,
    ) -> Result<Vec<(String, T, Option<String>, u64)>> {
        let mut by_logical: BTreeMap<String, (u64, T, Option<String>)> = BTreeMap::new();
        for (rkey, rec, cid) in self.list_with_cid::<T>(collection).await? {
            let (logical_id, ver) = Self::split_versioned_rkey(&rkey);
            match by_logical.get(logical_id) {
                Some((cur_ver, _, _)) if *cur_ver > ver => {}
                _ => {
                    by_logical.insert(logical_id.to_owned(), (ver, rec, cid));
                }
            }
        }
        for ((pinned_col, pinned_id), pinned_ver) in self.version_floors.snapshot() {
            if pinned_col == collection
                && pinned_ver > 0
                && by_logical
                    .get(&pinned_id)
                    .is_none_or(|(ver, _, _)| *ver < pinned_ver)
            {
                return Err(Error::Malformed("owner state version rollback"));
            }
        }
        for (logical_id, (ver, _, _)) in &by_logical {
            self.version_floors.check(collection, logical_id, *ver)?;
        }
        Ok(by_logical
            .into_iter()
            .map(|(logical_id, (ver, rec, cid))| (logical_id, rec, cid, ver))
            .collect())
    }

    async fn put_versioned_cas(
        &self,
        collection: &'static str,
        logical_id: &str,
        value: &impl Serialize,
        expected_cid: Option<&str>,
    ) -> Result<String> {
        let encoded = encode(value)?;
        let existing: Vec<(u64, String, Option<String>)> = self
            .list_raw_with_cid(collection, false)
            .await?
            .into_iter()
            .filter_map(|(rkey, cid, _)| {
                Self::match_versioned_rkey(logical_id, &rkey).map(|ver| (ver, rkey, cid))
            })
            .collect();
        let pinned = self
            .version_floors
            .pinned(collection, logical_id)
            .unwrap_or(0);

        let (next_ver, prev_rkey) = match expected_cid {
            None => {
                if !existing.is_empty() {
                    return Err(Error::Conflict);
                }
                if pinned > 0 {
                    return Err(Error::Malformed("owner state version rollback"));
                }
                (1, None)
            }
            Some(expected) => {
                let Some((max_ver, max_rkey, max_cid)) =
                    existing.iter().max_by_key(|(ver, _, _)| *ver)
                else {
                    if pinned > 0 {
                        return Err(Error::Malformed("owner state version rollback"));
                    }
                    return Err(Error::Conflict);
                };
                if *max_ver < pinned {
                    return Err(Error::Malformed("owner state version rollback"));
                }
                if max_cid.as_deref() != Some(expected) {
                    return Err(Error::Conflict);
                }
                let next_ver = max_ver
                    .checked_add(1)
                    .ok_or_else(|| Error::Backend("cas version overflow".into()))?;
                (next_ver, Some(max_rkey.clone()))
            }
        };

        let target_rkey = Self::versioned_cas_rkey(logical_id, next_ver);
        // Put `Create` first so concurrent writers racing on `next_ver` still
        // fail atomically on `RecordAlreadyExists`, and readers never observe a
        // missing-record gap while the immediate predecessor is compacted.
        let mut writes = Vec::with_capacity(if prev_rkey.is_some() { 2 } else { 1 });
        writes.push(WriteOp::Create {
            collection,
            rkey: Some(target_rkey),
            value: encoded,
        });
        if let Some(prev) = &prev_rkey {
            writes.push(WriteOp::Delete {
                collection,
                rkey: prev.clone(),
            });
        }
        let results = match self.apply_results(&writes).await {
            Ok(results) => results,
            Err(Error::NotFound("record")) if prev_rkey.is_some() => return Err(Error::Conflict),
            Err(err) => return Err(err),
        };
        let written_cid = results
            .into_iter()
            .next()
            .and_then(|r| r.cid)
            .ok_or_else(|| Error::Backend("space create result missing cid".into()))?;
        self.version_floors
            .observe(collection, logical_id, next_ver)?;

        // Best-effort cleanup of any remaining older versions (e.g. legacy
        // unversioned records or pre-compaction history) in `MAX_WRITES` chunks.
        let stale_rkeys: Vec<String> = existing
            .into_iter()
            .filter_map(|(_, rkey, _)| (Some(&rkey) != prev_rkey.as_ref()).then_some(rkey))
            .collect();
        for chunk in stale_rkeys.chunks(MAX_WRITES) {
            if chunk.len() == 1 {
                let _ = self.delete_record_idempotent(collection, &chunk[0]).await;
                continue;
            }
            let deletes: Vec<WriteOp> = chunk
                .iter()
                .map(|rkey| WriteOp::Delete {
                    collection,
                    rkey: rkey.clone(),
                })
                .collect();
            match self.apply(&deletes).await {
                Ok(_) => {}
                Err(Error::NotFound("record" | "repo")) => {
                    for rkey in chunk {
                        let _ = self.delete_record_idempotent(collection, rkey).await;
                    }
                }
                Err(_) => break,
            }
        }
        Ok(written_cid)
    }

    fn stored<T>(&self, rkey: String, value: T) -> Stored<T> {
        Stored {
            author: self.did.clone(),
            rkey,
            value,
            order: None,
        }
    }

    fn invalidate_owner_batch_cache(&self) {
        self.owner_batch_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .invalidate();
    }

    async fn owner_batches(&self, thread_id: Option<&str>) -> Result<Vec<Stored<OwnerBatch>>> {
        let gen_before = self
            .owner_batch_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .generation;
        let observed_rev = match self.observe_space_revision().await {
            Ok(rev) => rev,
            Err(err @ Error::WriterRollback { .. }) => return Err(err),
            Err(_) => None,
        };
        if let Some(ref rev) = observed_rev {
            let guard = self
                .owner_batch_cache
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if guard.rev.as_deref() == Some(rev.as_str()) {
                return Ok(guard.get(thread_id));
            }
        }
        let listed = self.list::<OwnerBatch>(nsid::OWNER_BATCH).await?;
        if let Some(rev) = observed_rev {
            let mut by_thread: HashMap<String, Vec<Stored<OwnerBatch>>> = HashMap::new();
            for (k, b) in listed {
                let stored = self.stored(k, b);
                by_thread
                    .entry(stored.value.thread_id.clone())
                    .or_default()
                    .push(stored);
            }
            let mut guard = self
                .owner_batch_cache
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if guard.generation == gen_before {
                guard.rev = Some(rev);
                guard.by_thread = by_thread;
                return Ok(guard.get(thread_id));
            }
            return Ok(match thread_id {
                Some(tid) => by_thread.remove(tid).unwrap_or_default(),
                None => {
                    let mut all: Vec<Stored<OwnerBatch>> =
                        by_thread.into_values().flatten().collect();
                    all.sort_by(|a, b| a.rkey.cmp(&b.rkey));
                    all
                }
            });
        }
        Ok(listed
            .into_iter()
            .filter(|(_, b)| thread_id.is_none_or(|t| b.thread_id == t))
            .map(|(k, b)| self.stored(k, b))
            .collect())
    }
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl MailboxStore for SpaceMailboxStore {
    fn owner(&self) -> &str {
        &self.did
    }

    async fn create_device(&self, device: &Device) -> Result<()> {
        self.create(
            nsid::DEVICE,
            hex::encode(&device.device_key_pubkey.0),
            device,
        )
        .await
    }

    async fn set_device_revoked(&self, device_key: &XVerifyingKey, revoked_at: &str) -> Result<()> {
        let rkey = hex::encode(device_key.0);
        let mut d: Device = self
            .get(nsid::DEVICE, &rkey)
            .await?
            .ok_or(Error::NotFound("device"))?;
        if d.revoked_at.is_some() {
            return Ok(());
        }
        d.revoked_at = Some(revoked_at.to_owned());
        self.update(nsid::DEVICE, rkey, &d).await
    }

    async fn set_device_revocation(
        &self,
        device_key: &XVerifyingKey,
        revoked_at: &str,
        revocation: &crate::records::DeviceRevocationDef,
    ) -> Result<()> {
        let rkey = hex::encode(device_key.0);
        let mut d: Device = self
            .get(nsid::DEVICE, &rkey)
            .await?
            .ok_or(Error::NotFound("device"))?;
        let all_devices = self.list_devices().await?;
        if !crate::records::should_replace_device_revocation(
            self.owner(),
            device_key,
            &d,
            &all_devices,
            revoked_at,
            revocation,
        ) {
            return Ok(());
        }
        d.revoked_at = Some(revoked_at.to_owned());
        d.revocation = Some(revocation.clone());
        self.update(nsid::DEVICE, rkey, &d).await
    }

    async fn get_device(&self, device_key: &XVerifyingKey) -> Result<Option<Device>> {
        self.get(nsid::DEVICE, &hex::encode(device_key.0)).await
    }

    async fn list_devices(&self) -> Result<Vec<Device>> {
        Ok(self
            .list(nsid::DEVICE)
            .await?
            .into_iter()
            .map(|(_, d)| d)
            .collect())
    }

    async fn create_epoch(&self, epoch: &Epoch, members: &[EpochMember]) -> Result<String> {
        let id = space_epoch_id(epoch.seq());
        if members.iter().any(|m| m.epoch_number != epoch.seq()) {
            return Err(Error::Conflict);
        }
        let mut writes = vec![WriteOp::Create {
            collection: nsid::EPOCH,
            rkey: Some(id.clone()),
            value: encode(epoch)?,
        }];
        for m in members {
            writes.push(WriteOp::Create {
                collection: nsid::EPOCH_MEMBER,
                rkey: Some(m.rkey()),
                value: encode(m)?,
            });
        }
        self.apply(&writes).await?;
        Ok(id)
    }

    async fn atomic_enroll(&self, bundle: &AtomicEnrollBundle) -> Result<String> {
        let seq = bundle.epoch.seq();
        let id = space_epoch_id(seq);
        if bundle.members.iter().any(|m| m.epoch_number != seq) {
            return Err(Error::Conflict);
        }
        let mut writes = Vec::with_capacity(3 + bundle.members.len());
        if let Some(cleanup) = &bundle.cleanup {
            match cleanup {
                EnrollCleanup::ConsumeOtcSession { rkey } => {
                    if self
                        .get::<OtcSession>(nsid::OTC_SESSION, rkey)
                        .await?
                        .is_none()
                    {
                        return Err(Error::Conflict);
                    }
                    writes.push(WriteOp::Delete {
                        collection: nsid::OTC_SESSION,
                        rkey: rkey.clone(),
                    });
                }
                EnrollCleanup::TouchVirtualDevice { updated } => {
                    let vkey = updated.rkey();
                    if self
                        .get::<VirtualDevice>(nsid::VIRTUAL_DEVICE, &vkey)
                        .await?
                        .is_none()
                    {
                        return Err(Error::NotFound("virtual device"));
                    }
                    writes.push(WriteOp::Update {
                        collection: nsid::VIRTUAL_DEVICE,
                        rkey: vkey,
                        value: encode(updated)?,
                    });
                }
            }
        }
        writes.push(WriteOp::Create {
            collection: nsid::DEVICE,
            rkey: Some(hex::encode(&bundle.device.device_key_pubkey.0)),
            value: encode(&bundle.device)?,
        });
        writes.push(WriteOp::Create {
            collection: nsid::EPOCH,
            rkey: Some(id.clone()),
            value: encode(&bundle.epoch)?,
        });
        for m in &bundle.members {
            writes.push(WriteOp::Create {
                collection: nsid::EPOCH_MEMBER,
                rkey: Some(m.rkey()),
                value: encode(m)?,
            });
        }
        match self.apply(&writes).await {
            Ok(_) => Ok(id),
            Err(Error::NotFound("record")) => Err(Error::Conflict),
            Err(e) => Err(e),
        }
    }

    async fn get_epoch(&self, seq: u64) -> Result<Option<Stored<Epoch>>> {
        let id = space_epoch_id(seq);
        Ok(self
            .get::<Epoch>(nsid::EPOCH, &id)
            .await?
            .map(|e| self.stored(id, e)))
    }

    async fn list_epochs(&self) -> Result<Vec<Stored<Epoch>>> {
        Ok(self
            .list::<Epoch>(nsid::EPOCH)
            .await?
            .into_iter()
            .map(|(k, e)| self.stored(k, e))
            .collect())
    }

    async fn create_epoch_member(&self, member: &EpochMember) -> Result<()> {
        if self.get_epoch(member.epoch_number).await?.is_none() {
            return Err(Error::NotFound("epoch"));
        }
        self.create(nsid::EPOCH_MEMBER, member.rkey(), member).await
    }

    async fn list_epoch_members(&self, seq: u64) -> Result<Vec<EpochMember>> {
        Ok(self
            .list_epoch_members_in_range(seq, seq)
            .await?
            .remove(&seq)
            .unwrap_or_default())
    }

    async fn list_epoch_members_in_range(
        &self,
        from_seq: u64,
        to_seq_inclusive: u64,
    ) -> Result<BTreeMap<u64, Vec<EpochMember>>> {
        if from_seq > to_seq_inclusive {
            return Ok(BTreeMap::new());
        }
        let min_rkey = format!("{}-", space_epoch_id(from_seq));
        let max_rkey_exclusive = (to_seq_inclusive <= 999_999_999_999)
            .then(|| format!("{}.", space_epoch_id(to_seq_inclusive)));
        // Filter by epoch prefix before decoding so a malformed or squatted member record in
        // another epoch cannot DoS auditing or restoring the requested epoch range.
        let mut out: BTreeMap<u64, Vec<EpochMember>> = BTreeMap::new();
        for (k, _, v) in self
            .list_raw_with_cid_bounded(
                nsid::EPOCH_MEMBER,
                true,
                Some(&min_rkey),
                max_rkey_exclusive.as_deref(),
            )
            .await?
        {
            if let Some(seq) = super::parse_epoch_member_rkey_seq(&k)
                && (from_seq..=to_seq_inclusive).contains(&seq)
            {
                out.entry(seq).or_default().push(decode(v)?);
            }
        }
        Ok(out)
    }

    async fn get_epoch_member(
        &self,
        seq: u64,
        device_key: &XVerifyingKey,
    ) -> Result<Option<EpochMember>> {
        let rkey = format!("{}-{}", space_epoch_id(seq), hex::encode(device_key.0));
        self.get(nsid::EPOCH_MEMBER, &rkey).await
    }

    async fn create_virtual_device(&self, vdevice: &VirtualDevice) -> Result<()> {
        self.create(nsid::VIRTUAL_DEVICE, vdevice.rkey(), vdevice)
            .await
    }

    async fn create_recovery_bundle(
        &self,
        device: &Device,
        vdevice: &VirtualDevice,
        member: &EpochMember,
    ) -> Result<()> {
        if self.get_epoch(member.epoch_number).await?.is_none() {
            return Err(Error::NotFound("epoch"));
        }
        let writes = [
            WriteOp::Create {
                collection: nsid::DEVICE,
                rkey: Some(hex::encode(&device.device_key_pubkey.0)),
                value: encode(device)?,
            },
            WriteOp::Create {
                collection: nsid::VIRTUAL_DEVICE,
                rkey: Some(vdevice.rkey()),
                value: encode(vdevice)?,
            },
            WriteOp::Create {
                collection: nsid::EPOCH_MEMBER,
                rkey: Some(member.rkey()),
                value: encode(member)?,
            },
        ];
        self.apply(&writes).await?;
        Ok(())
    }

    async fn get_virtual_device(&self, vdevice_id: &[u8; 16]) -> Result<Option<VirtualDevice>> {
        self.get(nsid::VIRTUAL_DEVICE, &hex::encode(vdevice_id))
            .await
    }

    async fn list_virtual_devices(&self) -> Result<Vec<VirtualDevice>> {
        Ok(self
            .list(nsid::VIRTUAL_DEVICE)
            .await?
            .into_iter()
            .map(|(_, v)| v)
            .collect())
    }

    async fn list_virtual_device_records(&self) -> Result<Vec<Result<VirtualDevice>>> {
        Ok(self
            .list_raw(nsid::VIRTUAL_DEVICE, true)
            .await?
            .into_iter()
            .map(|(rkey, v)| {
                let vd = decode::<VirtualDevice>(v)?;
                if vd.rkey() != rkey {
                    return Err(Error::Malformed("virtualDevice filed under wrong rkey"));
                }
                Ok(vd)
            })
            .collect())
    }

    async fn put_otc_session(&self, session: &OtcSession) -> Result<()> {
        session.check()?;
        let rkey = session.rkey().to_owned();
        if self
            .get::<OtcSession>(nsid::OTC_SESSION, &rkey)
            .await?
            .is_some()
        {
            self.update(nsid::OTC_SESSION, rkey, session).await
        } else {
            self.create(nsid::OTC_SESSION, rkey, session).await
        }
    }

    async fn get_otc_session(&self, session_id: &str) -> Result<Option<OtcSession>> {
        self.get(nsid::OTC_SESSION, session_id).await
    }

    async fn list_otc_sessions(&self) -> Result<Vec<OtcSession>> {
        let mut out = Vec::new();
        for (rkey, value) in self.list_raw(nsid::OTC_SESSION, true).await? {
            let Ok(session) = decode::<OtcSession>(value) else {
                continue;
            };
            if session.rkey() != rkey || session.check().is_err() {
                continue;
            }
            out.push(session);
        }
        Ok(out)
    }

    async fn append_owner_batch(&self, batch: &OwnerBatch) -> Result<String> {
        let space_str = self.space.to_string();
        let rkey = next_tid_from((self.now_ms)(), &self.tid_counter);
        let encoded = encode(batch)?;
        let results = self
            .apply_results(&[WriteOp::Create {
                collection: nsid::OWNER_BATCH,
                rkey: Some(rkey.clone()),
                value: encoded.clone(),
            }])
            .await?;
        self.invalidate_owner_batch_cache();
        let [
            WriteResult {
                uri: Some(uri),
                cid: Some(cid_str),
            },
        ] = results.as_slice()
        else {
            return Err(Error::Backend(
                "space applyWrites returned no create result".into(),
            ));
        };
        let expected_uri = format!("{space_str}/{}/{}/{rkey}", self.did, nsid::OWNER_BATCH);
        if uri != &expected_uri {
            return Err(Error::BadSignature);
        }
        let parsed_cid: petrel_spaces::Cid = cid_str.parse().map_err(|_| Error::BadSignature)?;
        petrel_spaces::verify_record_cid(&encoded, &parsed_cid).map_err(|_| Error::BadSignature)?;

        if let Some(kem_key) = self
            .t
            .host_kem_did_key(&space_str)
            .await
            .map_err(map_space_error)?
        {
            let (read_cid, read_batch): (String, OwnerBatch) =
                SpaceThreadStore::get_record_authenticated_raw(
                    self.t.as_ref(),
                    &self.space,
                    &self.did,
                    nsid::OWNER_BATCH,
                    &rkey,
                    &kem_key,
                    map_space_error,
                )
                .await?
                .ok_or(Error::NotFound("record"))?;
            if &read_cid != cid_str || &read_batch != batch {
                return Err(Error::BadSignature);
            }
        } else {
            let (read_batch, read_cid, raw_json): (OwnerBatch, Option<String>, Value) = self
                .get_with_cid_raw(nsid::OWNER_BATCH, &rkey)
                .await?
                .ok_or(Error::NotFound("record"))?;
            if read_cid.as_deref() != Some(cid_str.as_str()) || &read_batch != batch {
                return Err(Error::BadSignature);
            }
            petrel_spaces::verify_record_cid(&raw_json, &parsed_cid)
                .map_err(|_| Error::BadSignature)?;
        }
        Ok(rkey)
    }

    async fn list_owner_batches(
        &self,
        thread_id: &str,
        range: TimeRange,
    ) -> Result<Vec<Stored<OwnerBatch>>> {
        let mut v = self.owner_batches(Some(thread_id)).await?;
        v.retain(|b| b.value.items.iter().any(|i| range.contains(i.timestamp)));
        Ok(v)
    }

    async fn upload_and_commit_owner_attachment(
        &self,
        rkey: &str,
        ciphertext: &[u8],
        meta: &AttachmentCiphertextMeta,
        created_at: &str,
    ) -> Result<String> {
        verify_attachment_ciphertext(ciphertext, meta)?;
        let mime = meta
            .mime_type_hint
            .as_deref()
            .unwrap_or("application/octet-stream");
        let cid = self
            .t
            .upload_blob(ciphertext, mime)
            .await
            .map_err(map_space_error)?;
        let manifest = AttachmentManifest::from_meta(&cid, meta, created_at.to_owned());
        self.create(nsid::ATTACHMENT_MANIFEST, rkey.to_owned(), &manifest)
            .await?;
        Ok(cid)
    }

    async fn get_owner_attachment_manifest(
        &self,
        rkey: &str,
    ) -> Result<Option<AttachmentManifest>> {
        self.get(nsid::ATTACHMENT_MANIFEST, rkey).await
    }

    async fn get_owner_attachment_verified(&self, rkey: &str) -> Result<Vec<u8>> {
        let manifest: AttachmentManifest = self
            .get(nsid::ATTACHMENT_MANIFEST, rkey)
            .await?
            .ok_or(Error::NotFound("attachmentManifest"))?;
        let (cid, meta) = manifest.to_meta()?;
        if meta.ciphertext_size == 0
            || meta.ciphertext_size > crate::attachment::MAX_ATTACHMENT_CIPHERTEXT_SIZE
        {
            return Err(Error::Malformed("attachment ciphertext size out of bounds"));
        }
        let max_bytes = usize::try_from(meta.ciphertext_size)
            .map_err(|_| Error::Malformed("attachment ciphertext size out of bounds"))?;
        let bytes = self
            .t
            .get_blob_bounded(&self.space.to_string(), &self.did, &cid, max_bytes)
            .await
            .map_err(map_space_error)?;
        verify_attachment_ciphertext(&bytes, &meta)?;
        Ok(bytes)
    }

    async fn publish_mailbox_keys(&self, record: &MailboxKeysRecord) -> Result<()> {
        self.keys.publish(record).await
    }

    async fn list_owner_threads(&self) -> Result<Vec<String>> {
        let mut v: Vec<String> = self
            .owner_batches(None)
            .await?
            .into_iter()
            .map(|b| b.value.thread_id)
            .collect();
        v.sort();
        v.dedup();
        Ok(v)
    }

    async fn touch_virtual_device(&self, vdevice_id: &[u8; 16]) -> Result<()> {
        let rkey = hex::encode(vdevice_id);
        let mut v: VirtualDevice = self
            .get(nsid::VIRTUAL_DEVICE, &rkey)
            .await?
            .ok_or(Error::NotFound("virtual device"))?;
        v.last_used_at = Some(datetime_from_ms((self.now_ms)()));
        self.update(nsid::VIRTUAL_DEVICE, rkey, &v).await
    }

    async fn delete_virtual_device(&self, vdevice_id: &[u8; 16]) -> Result<()> {
        self.delete_record_idempotent(nsid::VIRTUAL_DEVICE, &hex::encode(vdevice_id))
            .await
    }

    async fn delete_squatted_epoch(&self, seq: u64) -> Result<()> {
        let epoch_rkey = space_epoch_id(seq);
        let member_prefix = format!("{seq:012}-");
        let max_rkey_exclusive = (seq <= 999_999_999_999).then(|| format!("{epoch_rkey}."));
        let mut writes: Vec<WriteOp> = self
            .list_raw_with_cid_bounded(
                nsid::EPOCH_MEMBER,
                false,
                Some(&member_prefix),
                max_rkey_exclusive.as_deref(),
            )
            .await?
            .into_iter()
            .filter(|(rkey, _, _)| rkey.starts_with(&member_prefix))
            .map(|(rkey, _, _)| WriteOp::Delete {
                collection: nsid::EPOCH_MEMBER,
                rkey,
            })
            .collect();
        if self.get::<Value>(nsid::EPOCH, &epoch_rkey).await?.is_some() {
            writes.push(WriteOp::Delete {
                collection: nsid::EPOCH,
                rkey: epoch_rkey,
            });
        }
        for chunk in writes.chunks(MAX_WRITES) {
            self.apply(chunk).await?;
        }
        Ok(())
    }

    async fn purge_mailbox(&self) -> Result<()> {
        for collection in MAILBOX_COLLECTIONS {
            let rkeys: Vec<String> = self
                .list_raw(collection, false)
                .await?
                .into_iter()
                .map(|(k, _)| k)
                .collect();
            for chunk in rkeys.chunks(MAX_WRITES) {
                let writes: Vec<WriteOp> = chunk
                    .iter()
                    .map(|rkey| WriteOp::Delete {
                        collection,
                        rkey: rkey.clone(),
                    })
                    .collect();
                self.apply(&writes).await?;
            }
        }
        self.invalidate_owner_batch_cache();
        self.version_floors.clear();
        self.keys.retract().await
    }

    async fn get_read_state_versioned(
        &self,
        conversation_id: &str,
    ) -> Result<Option<(ReadStateRecord, Option<String>, u64)>> {
        let Some((rec, cid, ver)) = self
            .get_versioned_cas::<ReadStateRecord>(nsid::READ_STATE, conversation_id)
            .await?
        else {
            return Ok(None);
        };
        rec.check()?;
        Ok(Some((rec, cid, ver)))
    }

    async fn get_read_state(
        &self,
        conversation_id: &str,
    ) -> Result<Option<(ReadStateRecord, Option<String>)>> {
        Ok(self
            .get_read_state_versioned(conversation_id)
            .await?
            .map(|(rec, cid, _)| (rec, cid)))
    }

    async fn put_read_state(
        &self,
        conversation_id: &str,
        record: &ReadStateRecord,
        expected_cid: Option<&str>,
    ) -> Result<String> {
        record.check()?;
        self.put_versioned_cas(nsid::READ_STATE, conversation_id, record, expected_cid)
            .await
    }

    async fn list_read_states_versioned(
        &self,
    ) -> Result<Vec<(String, ReadStateRecord, Option<String>, u64)>> {
        let rows = self
            .list_versioned_cas::<ReadStateRecord>(nsid::READ_STATE)
            .await?;
        for (_, rec, _, _) in &rows {
            rec.check()?;
        }
        Ok(rows)
    }

    async fn list_read_states(&self) -> Result<Vec<(String, ReadStateRecord, Option<String>)>> {
        Ok(self
            .list_read_states_versioned()
            .await?
            .into_iter()
            .map(|(id, rec, cid, _)| (id, rec, cid))
            .collect())
    }

    async fn get_circle_owner_state_versioned(
        &self,
        circle_id: &str,
    ) -> Result<Option<(CircleOwnerStateRecord, Option<String>, u64)>> {
        let Some((rec, cid, ver)) = self
            .get_versioned_cas::<CircleOwnerStateRecord>(nsid::CIRCLE_OWNER_STATE, circle_id)
            .await?
        else {
            return Ok(None);
        };
        rec.check()?;
        Ok(Some((rec, cid, ver)))
    }

    async fn get_circle_owner_state(
        &self,
        circle_id: &str,
    ) -> Result<Option<(CircleOwnerStateRecord, Option<String>)>> {
        Ok(self
            .get_circle_owner_state_versioned(circle_id)
            .await?
            .map(|(rec, cid, _)| (rec, cid)))
    }

    async fn put_circle_owner_state(
        &self,
        circle_id: &str,
        record: &CircleOwnerStateRecord,
        expected_cid: Option<&str>,
    ) -> Result<String> {
        record.check()?;
        self.put_versioned_cas(nsid::CIRCLE_OWNER_STATE, circle_id, record, expected_cid)
            .await
    }

    async fn list_circle_owner_states_versioned(
        &self,
    ) -> Result<Vec<(String, CircleOwnerStateRecord, Option<String>, u64)>> {
        let rows = self
            .list_versioned_cas::<CircleOwnerStateRecord>(nsid::CIRCLE_OWNER_STATE)
            .await?;
        for (_, rec, _, _) in &rows {
            rec.check()?;
        }
        Ok(rows)
    }

    async fn list_circle_owner_states(
        &self,
    ) -> Result<Vec<(String, CircleOwnerStateRecord, Option<String>)>> {
        Ok(self
            .list_circle_owner_states_versioned()
            .await?
            .into_iter()
            .map(|(id, rec, cid, _)| (id, rec, cid))
            .collect())
    }

    async fn get_channel_keyring_versioned(
        &self,
        rkey: &str,
    ) -> Result<Option<(ChannelKeyringRecord, Option<String>, u64)>> {
        let Some((rec, cid, ver)) = self
            .get_versioned_cas::<ChannelKeyringRecord>(nsid::CHANNEL_KEYRING, rkey)
            .await?
        else {
            return Ok(None);
        };
        rec.check()?;
        if rec.rkey() != rkey {
            return Err(Error::Malformed("channelKeyring rkey mismatch"));
        }
        Ok(Some((rec, cid, ver)))
    }

    async fn get_channel_keyring(
        &self,
        rkey: &str,
    ) -> Result<Option<(ChannelKeyringRecord, Option<String>)>> {
        Ok(self
            .get_channel_keyring_versioned(rkey)
            .await?
            .map(|(rec, cid, _)| (rec, cid)))
    }

    async fn put_channel_keyring(
        &self,
        rkey: &str,
        record: &ChannelKeyringRecord,
        expected_cid: Option<&str>,
    ) -> Result<String> {
        record.check()?;
        if record.rkey() != rkey {
            return Err(Error::Malformed("channelKeyring rkey mismatch"));
        }
        self.put_versioned_cas(nsid::CHANNEL_KEYRING, rkey, record, expected_cid)
            .await
    }

    async fn list_channel_keyrings_versioned(
        &self,
    ) -> Result<Vec<(String, ChannelKeyringRecord, Option<String>, u64)>> {
        let rows = self
            .list_versioned_cas::<ChannelKeyringRecord>(nsid::CHANNEL_KEYRING)
            .await?;
        for (rkey, rec, _, _) in &rows {
            rec.check()?;
            if rec.rkey() != *rkey {
                return Err(Error::Malformed("channelKeyring rkey mismatch"));
            }
        }
        Ok(rows)
    }

    async fn list_channel_keyrings(
        &self,
    ) -> Result<Vec<(String, ChannelKeyringRecord, Option<String>)>> {
        Ok(self
            .list_channel_keyrings_versioned()
            .await?
            .into_iter()
            .map(|(id, rec, cid, _)| (id, rec, cid))
            .collect())
    }

    fn seed_writer_rev_floors(&self, floors: &BTreeMap<(String, String), String>) {
        self.floors.seed(floors);
    }

    fn replace_writer_rev_floors(&self, floors: &BTreeMap<(String, String), String>) {
        self.floors.replace(floors);
    }

    fn export_writer_rev_floors(&self) -> BTreeMap<(String, String), String> {
        self.floors.snapshot()
    }

    fn seed_owner_state_version_floors(&self, floors: &BTreeMap<(String, String), u64>) {
        self.version_floors.seed(floors);
    }

    fn replace_owner_state_version_floors(&self, floors: &BTreeMap<(String, String), u64>) {
        self.version_floors.replace(floors);
    }

    fn export_owner_state_version_floors(&self) -> BTreeMap<(String, String), u64> {
        self.version_floors.snapshot()
    }
}

#[cfg(test)]
mod bounded_tests {
    use std::collections::VecDeque;
    use std::sync::Mutex;

    use futures::executor::block_on;
    use serde_json::json;

    use super::*;

    #[test]
    fn unsigned_member_repo_space_not_found_remains_not_found() {
        for status in [400, 404] {
            let missing = || SpaceError::named(status, "SpaceNotFound", "gone");
            assert_eq!(
                map_member_repo_space_error(missing()),
                Error::NotFound("space")
            );
            assert_eq!(map_space_error(missing()), Error::NotFound("space"));
        }
    }

    #[test]
    fn map_space_error_maps_storage_quota_errors_to_typed_variants() {
        let account_full = SpaceError::named(
            400,
            "StorageLimitExceeded",
            "this account stores 100 bytes and may store 100; delete records to make room",
        );
        assert_eq!(
            map_space_error(account_full.clone()),
            Error::StorageLimitExceeded(
                "this account stores 100 bytes and may store 100; delete records to make room"
                    .to_owned()
            )
        );
        assert_eq!(
            map_member_repo_space_error(account_full),
            Error::StorageLimitExceeded(
                "this account stores 100 bytes and may store 100; delete records to make room"
                    .to_owned()
            )
        );

        let host_full = SpaceError::named(
            507,
            "HostStorageFull",
            "this Space host has no storage left",
        );
        assert_eq!(
            map_space_error(host_full.clone()),
            Error::HostStorageFull("this Space host has no storage left".to_owned())
        );
        assert_eq!(
            map_member_repo_space_error(host_full),
            Error::HostStorageFull("this Space host has no storage left".to_owned())
        );

        let bare_507 = SpaceError {
            status: 507,
            error: None,
            message: None,
        };
        assert_eq!(
            map_space_error(bare_507),
            Error::HostStorageFull("space host storage full".to_owned())
        );
    }

    #[cfg(feature = "sim")]
    #[test]
    fn p16_restores_the_unsigned_member_repo_denial_bug() {
        let previous = set_sim_member_repo_space_not_found_as_forbidden(true);
        assert_eq!(
            map_member_repo_space_error(SpaceError::named(404, "SpaceNotFound", "gone")),
            Error::Forbidden
        );
        set_sim_member_repo_space_not_found_as_forbidden(previous);
    }

    struct Scripted {
        replies: Mutex<VecDeque<Vec<u8>>>,
    }

    impl Scripted {
        fn new(replies: impl IntoIterator<Item = Value>) -> Arc<Self> {
            Arc::new(Self {
                replies: Mutex::new(
                    replies
                        .into_iter()
                        .map(|value| serde_json::to_vec(&value).unwrap())
                        .collect(),
                ),
            })
        }

        fn raw(replies: impl IntoIterator<Item = Vec<u8>>) -> Arc<Self> {
            Arc::new(Self {
                replies: Mutex::new(replies.into_iter().collect()),
            })
        }
    }

    #[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
    #[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
    impl SpaceRpc for Scripted {
        async fn query(
            &self,
            _: &str,
            _: &[(&str, String)],
        ) -> core::result::Result<Vec<u8>, SpaceError> {
            self.replies.lock().unwrap().pop_front().ok_or(SpaceError {
                status: 599,
                error: Some("ScriptExhausted".into()),
                message: None,
            })
        }

        async fn procedure(&self, _: &str, _: &[u8]) -> core::result::Result<Vec<u8>, SpaceError> {
            unreachable!("listing tests never write")
        }
    }

    fn store(transport: Arc<dyn SpaceRpc>) -> SpaceMailboxStore {
        SpaceMailboxStore::new(
            transport,
            SpaceRef::mailbox("did:plc:alice"),
            "did:plc:alice",
        )
        .with_page_size(100)
    }

    #[test]
    fn personal_listing_rejects_a_non_adjacent_cursor_cycle() {
        let transport = Scripted::new([
            json!({"records": [], "cursor": "a"}),
            json!({"records": [], "cursor": "b"}),
            json!({"records": [], "cursor": "a"}),
        ]);
        assert_eq!(
            block_on(store(transport).list_raw(nsid::DEVICE, false)).unwrap_err(),
            Error::Backend("space cursor cycle".into())
        );
    }

    #[test]
    fn personal_listing_rejects_more_than_ten_thousand_records() {
        let replies = (0..101).map(|page| {
            let records = (0..100)
                .map(|item| json!({"rkey": format!("r{page:03}-{item:03}")}))
                .collect::<Vec<_>>();
            json!({
                "records": records,
                "cursor": (page < 100).then(|| format!("c{page}")),
            })
        });
        assert_eq!(
            block_on(store(Scripted::new(replies)).list_raw(nsid::DEVICE, false)).unwrap_err(),
            Error::Backend("space listing exceeds 10000 records".into())
        );
    }

    #[test]
    fn personal_listing_rejects_an_oversized_response_before_decoding() {
        assert_eq!(
            block_on(
                store(Scripted::raw([vec![b' '; 16 * 1024 * 1024 + 1]]))
                    .list_raw(nsid::DEVICE, false)
            )
            .unwrap_err(),
            Error::Backend("space response exceeds 16777216 bytes".into())
        );
    }

    #[test]
    fn personal_listing_rejects_more_than_sixty_four_mebibytes_across_pages() {
        let replies = (0..5).map(|page| {
            json!({
                "records": [],
                "cursor": (page < 4).then(|| format!("c{page}")),
                "padding": "x".repeat(if page < 4 { 15 * 1024 * 1024 } else { 5 * 1024 * 1024 }),
            })
        });
        assert_eq!(
            block_on(store(Scripted::new(replies)).list_raw(nsid::DEVICE, false)).unwrap_err(),
            Error::Backend("space listing responses exceed 67108864 bytes".into())
        );
    }

    #[test]
    fn personal_listing_rejects_page_and_cursor_width_overflow() {
        let records = (0..101)
            .map(|item| json!({"rkey": format!("r{item}")}))
            .collect::<Vec<_>>();
        assert_eq!(
            block_on(
                store(Scripted::new([json!({"records": records})])).list_raw(nsid::DEVICE, false)
            )
            .unwrap_err(),
            Error::Backend("space page exceeds 100 records".into())
        );

        assert_eq!(
            block_on(
                store(Scripted::new([json!({
                    "records": [],
                    "cursor": "x".repeat(1025),
                })]))
                .list_raw(nsid::DEVICE, false)
            )
            .unwrap_err(),
            Error::Backend("space cursor exceeds 1024 bytes".into())
        );
    }

    #[test]
    fn checked_mailbox_space_constructor_binds_type_and_owner() {
        let transport: Arc<dyn SpaceRpc> = Scripted::raw(std::iter::empty());
        let wrong_type = SpaceRef {
            space_did: "did:plc:alice".into(),
            space_type: "blue.catbird.partridge.conversation".into(),
            skey: "self".into(),
        };
        assert_eq!(
            SpaceMailboxStore::in_space(
                "did:plc:alice",
                wrong_type,
                transport.clone(),
                Box::new(NoopKeyPublisher),
            )
            .err(),
            Some(Error::Malformed("mailbox Space type"))
        );

        assert_eq!(
            SpaceMailboxStore::in_space(
                "did:plc:bob",
                SpaceRef::mailbox("did:plc:alice"),
                transport,
                Box::new(NoopKeyPublisher),
            )
            .err(),
            Some(Error::Malformed("mailbox Space owner"))
        );
    }

    fn epoch_member_json(seq: u64, dev_byte: u8) -> Value {
        let member = EpochMember {
            type_: nsid::EPOCH_MEMBER.to_owned(),
            epoch_number: seq,
            device_key_pubkey: Bytes::from_slice(&[dev_byte; 32]),
            device_mac: Bytes::from_slice(&[dev_byte; 32]),
            encrypted_entropy: None,
            created_at: "2026-01-01T00:00:00Z".to_owned(),
        };
        json!({
            "rkey": member.rkey(),
            "value": serde_json::to_value(&member).unwrap(),
        })
    }

    struct DescendingScripted(Arc<Scripted>);

    #[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
    #[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
    impl SpaceRpc for DescendingScripted {
        async fn query(
            &self,
            nsid: &str,
            params: &[(&str, String)],
        ) -> core::result::Result<Vec<u8>, SpaceError> {
            self.0.query(nsid, params).await
        }

        async fn procedure(
            &self,
            nsid: &str,
            payload: &[u8],
        ) -> core::result::Result<Vec<u8>, SpaceError> {
            self.0.procedure(nsid, payload).await
        }

        fn guarantees_descending_rkey_order(&self) -> bool {
            true
        }
    }

    #[test]
    fn epoch_member_listing_without_order_guarantee_reads_page_two_after_below_range_page_one() {
        // The pinned `com.atproto.space.listRecords` lexicon has no sort
        // guarantee: page 1 can contain only epoch 4 while page 2 holds epoch 5.
        let transport = Scripted::new([
            json!({
                "records": [epoch_member_json(4, 0x44)],
                "cursor": "c1",
            }),
            json!({
                "records": [epoch_member_json(5, 0x55)],
            }),
        ]);
        let members = block_on(store(transport.clone()).list_epoch_members(5)).unwrap();
        assert_eq!(members.len(), 1);
        assert_eq!(members[0].device_key_pubkey.0, [0x55; 32]);
        assert_eq!(
            transport.replies.lock().unwrap().len(),
            0,
            "without a backend sort guarantee, page 2 must still be fetched"
        );
    }

    #[test]
    fn epoch_member_listing_stops_paginating_once_descending_keys_drop_below_target() {
        let scripted = Scripted::new([
            json!({
                "records": [
                    epoch_member_json(5, 0xbb),
                    epoch_member_json(5, 0xaa),
                    epoch_member_json(4, 0xff),
                ],
                "cursor": "c1",
            }),
            json!({
                "records": [epoch_member_json(3, 0x11)],
                "cursor": "c2",
            }),
            json!({
                "records": [epoch_member_json(0, 0x01)],
            }),
        ]);
        let transport: Arc<dyn SpaceRpc> = Arc::new(DescendingScripted(scripted.clone()));
        let members = block_on(store(transport).list_epoch_members(5)).unwrap();
        let keys: Vec<[u8; 32]> = members
            .into_iter()
            .map(|m| m.device_key_pubkey.array::<32>("k").unwrap())
            .collect();
        assert_eq!(keys, vec![[0xaa; 32], [0xbb; 32]]);
        assert_eq!(
            scripted.replies.lock().unwrap().len(),
            2,
            "older pages must not be fetched once descending rkeys drop below epoch 5"
        );
    }

    #[test]
    fn epoch_member_range_listing_stops_after_covering_contiguous_range() {
        let scripted = Scripted::new([
            json!({
                "records": [
                    epoch_member_json(5, 0x55),
                    epoch_member_json(4, 0x44),
                ],
                "cursor": "c1",
            }),
            json!({
                "records": [
                    epoch_member_json(3, 0x33),
                    epoch_member_json(2, 0x22),
                ],
                "cursor": "c2",
            }),
            json!({
                "records": [epoch_member_json(1, 0x11)],
            }),
        ]);
        let transport: Arc<dyn SpaceRpc> = Arc::new(DescendingScripted(scripted.clone()));
        let ranged = block_on(store(transport).list_epoch_members_in_range(3, 4)).unwrap();
        assert_eq!(ranged.keys().copied().collect::<Vec<_>>(), vec![3, 4]);
        assert_eq!(ranged[&3][0].device_key_pubkey.0, [0x33; 32]);
        assert_eq!(ranged[&4][0].device_key_pubkey.0, [0x44; 32]);
        assert_eq!(
            scripted.replies.lock().unwrap().len(),
            1,
            "page 3 must not be fetched once page 2 drops below epoch 3"
        );
    }

    #[test]
    fn epoch_member_listing_scans_all_pages_when_page_order_is_not_strictly_descending() {
        // Case A: disorder within page 1 disables early termination even when
        // the backend advertised descending order.
        let within_page = Scripted::new([
            json!({
                "records": [
                    epoch_member_json(4, 0x44),
                    epoch_member_json(5, 0xaa),
                ],
                "cursor": "c1",
            }),
            json!({
                "records": [epoch_member_json(5, 0xbb)],
            }),
        ]);
        let transport: Arc<dyn SpaceRpc> = Arc::new(DescendingScripted(within_page.clone()));
        let members = block_on(store(transport).list_epoch_members(5)).unwrap();
        let keys: Vec<[u8; 32]> = members
            .into_iter()
            .map(|m| m.device_key_pubkey.array::<32>("k").unwrap())
            .collect();
        assert_eq!(keys, vec![[0xaa; 32], [0xbb; 32]]);
        assert_eq!(within_page.replies.lock().unwrap().len(), 0);

        // Case B: disorder across the page 1 -> page 2 boundary disables early termination.
        let cross_page = Scripted::new([
            json!({
                "records": [
                    epoch_member_json(6, 0xbb),
                    epoch_member_json(6, 0xaa),
                ],
                "cursor": "c1",
            }),
            json!({
                "records": [
                    epoch_member_json(6, 0xcc),
                    epoch_member_json(4, 0x44),
                ],
                "cursor": "c2",
            }),
            json!({
                "records": [epoch_member_json(5, 0xdd)],
            }),
        ]);
        let transport: Arc<dyn SpaceRpc> = Arc::new(DescendingScripted(cross_page.clone()));
        let members = block_on(store(transport).list_epoch_members(5)).unwrap();
        assert_eq!(members.len(), 1);
        assert_eq!(members[0].device_key_pubkey.0, [0xdd; 32]);
        assert_eq!(cross_page.replies.lock().unwrap().len(), 0);
    }

    #[test]
    fn epoch_member_listing_skips_malformed_records_outside_target_range() {
        let transport = Scripted::new([json!({
            "records": [
                {"rkey": format!("{}.squatted", space_epoch_id(5)), "value": {"bogus": true}},
                epoch_member_json(5, 0xaa),
                {"rkey": format!("{}-ff", space_epoch_id(4)), "value": {"bogus": true}},
            ],
        })]);
        let members = block_on(store(transport).list_epoch_members(5)).unwrap();
        assert_eq!(members.len(), 1);
        assert_eq!(members[0].device_key_pubkey.0, [0xaa; 32]);
    }
}

#[cfg(test)]
mod writer_floor_migration_tests {
    use super::*;

    const AUTHOR: &str = "did:plc:abcdefghijklmnopqrstuvwx";
    const OLD_REV: &str = "3kaaaaaaaaaaa";
    const MID_REV: &str = "3kbbbbbbbbbbb";
    const NEW_REV: &str = "3kccccccccccc";

    fn spellings() -> (String, String) {
        let space = SpaceRef::conversation("did:plc:zyxwvutsrqponmlkjihgfedc", "3kzzzzzzzzzzz");
        let canonical = space.to_string();
        assert!(canonical.starts_with("at:space/"));
        let legacy = format!(
            "at://{}/space/{}/{}",
            space.space_did, space.space_type, space.skey
        );
        (canonical, legacy)
    }

    fn floors(entries: &[(&str, &str)]) -> BTreeMap<(String, String), String> {
        entries
            .iter()
            .map(|(space, rev)| (((*space).to_owned(), AUTHOR.to_owned()), (*rev).to_owned()))
            .collect()
    }

    #[test]
    fn legacy_persisted_floor_blocks_rollback_under_canonical_key() {
        let (canonical, legacy) = spellings();
        let persisted = floors(&[(legacy.as_str(), MID_REV)]);
        for restored in [WriterRevFloors::from_map(persisted.clone()), {
            let f = WriterRevFloors::new();
            f.seed(&persisted);
            f
        }] {
            let err = restored
                .check_not_rolled_back(&canonical, AUTHOR, OLD_REV)
                .unwrap_err();
            assert!(matches!(err, Error::WriterRollback { .. }), "{err:?}");
            assert!(matches!(
                restored.observe(&canonical, AUTHOR, OLD_REV),
                Err(Error::WriterRollback { .. })
            ));
            restored
                .check_not_rolled_back(&canonical, AUTHOR, MID_REV)
                .unwrap();
            assert_eq!(restored.get(&canonical, AUTHOR).as_deref(), Some(MID_REV));
            assert_eq!(restored.authors_in(&canonical), vec![AUTHOR.to_owned()]);
            let snapshot = restored.snapshot();
            assert_eq!(snapshot.len(), 1);
            assert!(snapshot.contains_key(&(canonical.clone(), AUTHOR.to_owned())));
        }
    }

    #[test]
    fn both_spellings_merge_to_the_maximum_revision() {
        let (canonical, legacy) = spellings();
        for (legacy_rev, canonical_rev) in [(NEW_REV, MID_REV), (MID_REV, NEW_REV)] {
            let persisted = floors(&[
                (legacy.as_str(), legacy_rev),
                (canonical.as_str(), canonical_rev),
            ]);
            assert_eq!(persisted.len(), 2);

            let normalized = crate::store::normalize_writer_floors(&persisted);
            assert_eq!(normalized.len(), 1);
            assert_eq!(
                normalized.get(&(canonical.clone(), AUTHOR.to_owned())),
                Some(&NEW_REV.to_owned())
            );

            let replaced = WriterRevFloors::from_map(persisted.clone());
            let seeded = WriterRevFloors::new();
            seeded.seed(&persisted);
            for restored in [replaced, seeded] {
                assert_eq!(restored.snapshot(), normalized);
                for lookup in [&canonical, &legacy] {
                    assert!(matches!(
                        restored.check_not_rolled_back(lookup, AUTHOR, MID_REV),
                        Err(Error::WriterRollback { .. })
                    ));
                    restored
                        .check_not_rolled_back(lookup, AUTHOR, NEW_REV)
                        .unwrap();
                }
            }
        }
    }
}

#[cfg(test)]
mod versioned_cas_tests {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use futures::executor::block_on;
    use serde_json::json;

    use super::host::MemorySpaceHost;
    use super::*;

    const ALICE: &str = "did:plc:aliceversionedcastest";

    #[derive(Default)]
    struct RecordedRpc {
        queries: Vec<(String, Vec<(String, String)>)>,
        apply_batches: Vec<Vec<(String, String, String)>>,
        delete_records: Vec<(String, String)>,
    }

    type QueryHook = Arc<dyn Fn(&str, &[(&str, String)]) + Send + Sync>;
    type ProcedureHook = Arc<dyn Fn(&str, &Value) + Send + Sync>;

    struct SpyRpc {
        inner: Arc<dyn SpaceRpc>,
        log: Arc<Mutex<RecordedRpc>>,
        on_query: Option<QueryHook>,
        on_procedure: Option<ProcedureHook>,
    }

    impl SpyRpc {
        fn new(inner: Arc<dyn SpaceRpc>) -> (Arc<Self>, Arc<Mutex<RecordedRpc>>) {
            let log = Arc::new(Mutex::new(RecordedRpc::default()));
            (
                Arc::new(Self {
                    inner,
                    log: log.clone(),
                    on_query: None,
                    on_procedure: None,
                }),
                log,
            )
        }
    }

    #[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
    #[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
    impl SpaceRpc for SpyRpc {
        async fn query(
            &self,
            nsid: &str,
            params: &[(&str, String)],
        ) -> core::result::Result<Vec<u8>, SpaceError> {
            if let Some(hook) = &self.on_query {
                hook(nsid, params);
            }
            self.log.lock().unwrap().queries.push((
                nsid.to_owned(),
                params
                    .iter()
                    .map(|(k, v)| ((*k).to_owned(), v.clone()))
                    .collect(),
            ));
            self.inner.query(nsid, params).await
        }

        async fn procedure(
            &self,
            nsid: &str,
            payload: &[u8],
        ) -> core::result::Result<Vec<u8>, SpaceError> {
            if let Ok(v) = serde_json::from_slice::<Value>(payload) {
                if let Some(hook) = &self.on_procedure {
                    hook(nsid, &v);
                }
                if nsid == endpoint::APPLY_WRITES
                    && let Some(writes) = v["writes"].as_array()
                {
                    let batch = writes
                        .iter()
                        .map(|w| {
                            (
                                w["$type"].as_str().unwrap_or("").to_owned(),
                                w["collection"].as_str().unwrap_or("").to_owned(),
                                w["rkey"].as_str().unwrap_or("").to_owned(),
                            )
                        })
                        .collect();
                    self.log.lock().unwrap().apply_batches.push(batch);
                } else if nsid == endpoint::DELETE_RECORD {
                    self.log.lock().unwrap().delete_records.push((
                        v["collection"].as_str().unwrap_or("").to_owned(),
                        v["rkey"].as_str().unwrap_or("").to_owned(),
                    ));
                }
            }
            self.inner.procedure(nsid, payload).await
        }
    }

    fn setup_host() -> (MemorySpaceHost, Arc<dyn SpaceRpc>) {
        let host = MemorySpaceHost::new();
        let client: Arc<dyn SpaceRpc> = Arc::new(host.client(ALICE));
        let create = serde_json::to_vec(&json!({
            "spaceType": MAILBOX_SPACE_TYPE,
            "skey": MAILBOX_SKEY,
            "policy": { "$type": "com.atproto.personalspace.policy" },
        }))
        .unwrap();
        block_on(client.procedure(endpoint::CREATE_SPACE, &create)).unwrap();
        (host, client)
    }

    fn make_store(rpc: Arc<dyn SpaceRpc>) -> SpaceMailboxStore {
        SpaceMailboxStore::new(rpc, SpaceRef::mailbox(ALICE), ALICE).with_page_size(100)
    }

    fn read_state_record(tag: u8) -> ReadStateRecord {
        ReadStateRecord::new(vec![tag; 32], 0, "2026-12-28T00:00:00.000Z".into()).unwrap()
    }

    #[test]
    fn steady_state_compaction_keeps_only_latest_version_per_logical_id() {
        let (_host, client) = setup_host();
        let (spy, log) = SpyRpc::new(client);
        let store = make_store(spy);

        // Unrelated logical ID must stay untouched while `conv-a` advances.
        let other_cid = block_on(store.put_versioned_cas(
            nsid::READ_STATE,
            "conv-other",
            &read_state_record(99),
            None,
        ))
        .unwrap();
        assert!(!other_cid.is_empty());

        let mut expected_cid: Option<String> = None;
        for step in 1u8..=4 {
            let cid = block_on(store.put_versioned_cas(
                nsid::READ_STATE,
                "conv-a",
                &read_state_record(step),
                expected_cid.as_deref(),
            ))
            .unwrap();
            expected_cid = Some(cid);
        }

        // Only `conv-a-000000000004` and `conv-other-000000000001` remain.
        let rkeys: Vec<String> = block_on(store.list_raw(nsid::READ_STATE, false))
            .unwrap()
            .into_iter()
            .map(|(k, _)| k)
            .collect();
        assert_eq!(
            rkeys,
            vec![
                "conv-a-000000000004".to_owned(),
                "conv-other-000000000001".to_owned(),
            ]
        );

        // Every subsequent write puts `#create` before `#delete` and never emits `#update`.
        let recorded = log.lock().unwrap();
        assert!(recorded.delete_records.is_empty());
        for batch in &recorded.apply_batches {
            assert!(
                !batch.iter().any(|(kind, _, _)| kind.ends_with("#update")),
                "unexpected #update op: {batch:?}"
            );
            if batch.len() == 2 {
                assert!(batch[0].0.ends_with("#create"));
                assert!(batch[1].0.ends_with("#delete"));
            }
        }
        drop(recorded);

        let (rec, cid, ver) =
            block_on(store.get_versioned_cas::<ReadStateRecord>(nsid::READ_STATE, "conv-a"))
                .unwrap()
                .unwrap();
        assert_eq!(ver, 4);
        assert_eq!(cid, expected_cid);
        assert_eq!(rec.ciphertext.0, vec![4u8; 32]);
    }

    #[test]
    fn legacy_multiversion_cleanup_chunks_by_max_writes_and_tolerates_concurrent_cleaners() {
        let (host, client) = setup_host();

        // Seed 1 legacy unversioned record + 205 versioned records (> MAX_WRITES = 200)
        // plus 1 unrelated logical ID.
        let legacy_total = MAX_WRITES + 5;
        let mut seed_rkeys = Vec::with_capacity(legacy_total + 2);
        seed_rkeys.push("conv-legacy".to_owned());
        for v in 1..=legacy_total {
            seed_rkeys.push(format!("conv-legacy-{v:012}"));
        }
        seed_rkeys.push("conv-untouched-000000000001".to_owned());

        let mut last_cid = None;
        for chunk in seed_rkeys.chunks(MAX_WRITES) {
            let writes: Vec<Value> = chunk
                .iter()
                .map(|rkey| {
                    json!({
                        "$type": "com.atproto.space.applyWrites#create",
                        "collection": nsid::READ_STATE,
                        "rkey": rkey,
                        "value": encode(&read_state_record(1)).unwrap(),
                    })
                })
                .collect();
            let body = serde_json::to_vec(&json!({
                "space": SpaceRef::mailbox(ALICE).to_string(),
                "repo": ALICE,
                "validate": false,
                "writes": writes,
            }))
            .unwrap();
            let resp = block_on(client.procedure(endpoint::APPLY_WRITES, &body)).unwrap();
            let out: ApplyWritesOut = decode_body(&resp).unwrap();
            for (rkey, res) in chunk.iter().zip(out.results) {
                if rkey == &format!("conv-legacy-{legacy_total:012}") {
                    last_cid = res.cid;
                }
            }
        }
        let expected_cid = last_cid.expect("seeded highest version cid");

        // Intercept the first post-create cleanup batch to simulate a concurrent
        // cleaner deleting one of the stale rkeys before `applyWrites` runs.
        let raced_cleaner = Arc::new(AtomicBool::new(false));
        let raced_cleaner_cl = raced_cleaner.clone();
        let host_cl = host.clone();
        let log = Arc::new(Mutex::new(RecordedRpc::default()));
        let spy: Arc<dyn SpaceRpc> = Arc::new(SpyRpc {
            inner: client,
            log: log.clone(),
            on_query: None,
            on_procedure: Some(Arc::new(move |nsid, body| {
                if nsid == endpoint::APPLY_WRITES
                    && let Some(writes) = body["writes"].as_array()
                    && writes.iter().all(|w| {
                        w["$type"].as_str() == Some("com.atproto.space.applyWrites#delete")
                    })
                    && !raced_cleaner_cl.swap(true, Ordering::SeqCst)
                {
                    host_cl.remove(
                        &SpaceRef::mailbox(ALICE),
                        ALICE,
                        nsid::READ_STATE,
                        "conv-legacy-000000000002",
                    );
                }
            })),
        });
        let store = make_store(spy);

        block_on(store.put_versioned_cas(
            nsid::READ_STATE,
            "conv-legacy",
            &read_state_record(7),
            Some(&expected_cid),
        ))
        .unwrap();

        assert!(
            raced_cleaner.load(Ordering::SeqCst),
            "concurrent cleaner hook should have fired"
        );

        let recorded = log.lock().unwrap();
        for batch in &recorded.apply_batches {
            assert!(
                batch.len() <= MAX_WRITES,
                "applyWrites batch exceeded MAX_WRITES ({}): {}",
                MAX_WRITES,
                batch.len()
            );
        }
        assert!(
            !recorded.delete_records.is_empty(),
            "expected fallback to delete_record_idempotent after concurrent cleaner NotFound"
        );
        drop(recorded);

        let remaining: Vec<String> = block_on(store.list_raw(nsid::READ_STATE, false))
            .unwrap()
            .into_iter()
            .map(|(k, _)| k)
            .collect();
        let expected_latest = format!("conv-legacy-{:012}", legacy_total + 1);
        assert_eq!(
            remaining,
            vec![expected_latest, "conv-untouched-000000000001".to_owned()]
        );
    }

    #[test]
    fn get_versioned_cas_lists_without_values_and_fetches_only_latest_record() {
        let (_host, client) = setup_host();

        // Seed multiple versions + another conversation directly so `listRecords` sees >1 record.
        let writes: Vec<Value> = [
            ("conv-target-000000000001", 1u8),
            ("conv-target-000000000002", 2u8),
            ("conv-target-000000000003", 3u8),
            ("conv-other-000000000001", 9u8),
        ]
        .into_iter()
        .map(|(rkey, tag)| {
            json!({
                "$type": "com.atproto.space.applyWrites#create",
                "collection": nsid::READ_STATE,
                "rkey": rkey,
                "value": encode(&read_state_record(tag)).unwrap(),
            })
        })
        .collect();
        let body = serde_json::to_vec(&json!({
            "space": SpaceRef::mailbox(ALICE).to_string(),
            "repo": ALICE,
            "validate": false,
            "writes": writes,
        }))
        .unwrap();
        block_on(client.procedure(endpoint::APPLY_WRITES, &body)).unwrap();

        let (spy, log) = SpyRpc::new(client);
        let store = make_store(spy);

        let (rec, cid, ver) =
            block_on(store.get_versioned_cas::<ReadStateRecord>(nsid::READ_STATE, "conv-target"))
                .unwrap()
                .unwrap();
        assert_eq!(ver, 3);
        assert!(cid.is_some());
        assert_eq!(rec.ciphertext.0, vec![3u8; 32]);

        let recorded = log.lock().unwrap();
        let list_queries: Vec<_> = recorded
            .queries
            .iter()
            .filter(|(ep, _)| ep == endpoint::LIST_RECORDS)
            .collect();
        assert_eq!(list_queries.len(), 1);
        assert!(
            list_queries[0]
                .1
                .iter()
                .any(|(k, v)| k == "excludeValues" && v == "true"),
            "listRecords must pass excludeValues=true: {:?}",
            list_queries[0].1
        );

        let get_queries: Vec<_> = recorded
            .queries
            .iter()
            .filter(|(ep, _)| ep == endpoint::GET_RECORD)
            .collect();
        assert_eq!(get_queries.len(), 1);
        assert!(
            get_queries[0]
                .1
                .iter()
                .any(|(k, v)| k == "rkey" && v == "conv-target-000000000003"),
            "getRecord must fetch only the highest version: {:?}",
            get_queries[0].1
        );
    }

    #[test]
    fn get_versioned_cas_retries_on_concurrent_compaction_without_false_rollback() {
        let (host, client) = setup_host();
        let writer_store = make_store(client.clone());

        let v1_cid = block_on(writer_store.put_versioned_cas(
            nsid::READ_STATE,
            "conv-race",
            &read_state_record(1),
            None,
        ))
        .unwrap();

        // Intercept the first `getRecord` for v1 and compact v1 -> v2 before it executes.
        let compacted_once = Arc::new(AtomicBool::new(false));
        let compacted_once_cl = compacted_once.clone();
        let host_cl = host.clone();
        let v1_cid_cl = v1_cid.clone();
        let log = Arc::new(Mutex::new(RecordedRpc::default()));
        let spy: Arc<dyn SpaceRpc> = Arc::new(SpyRpc {
            inner: client.clone(),
            log: log.clone(),
            on_query: Some(Arc::new(move |nsid, params| {
                if nsid == endpoint::GET_RECORD
                    && params
                        .iter()
                        .any(|(k, v)| *k == "rkey" && v == "conv-race-000000000001")
                    && !compacted_once_cl.swap(true, Ordering::SeqCst)
                {
                    std::thread::scope(|s| {
                        s.spawn(|| {
                            let concurrent = make_store(Arc::new(host_cl.client(ALICE)));
                            block_on(concurrent.put_versioned_cas(
                                nsid::READ_STATE,
                                "conv-race",
                                &read_state_record(2),
                                Some(&v1_cid_cl),
                            ))
                            .unwrap();
                        })
                        .join()
                        .unwrap();
                    });
                }
            })),
            on_procedure: None,
        });
        let reader_store = make_store(spy);
        // Pin version floor at v1 so a spurious NotFound would have triggered rollback
        // if retries were not in place.
        reader_store
            .version_floors
            .observe(nsid::READ_STATE, "conv-race", 1)
            .unwrap();

        let (rec, cid, ver) = block_on(
            reader_store.get_versioned_cas::<ReadStateRecord>(nsid::READ_STATE, "conv-race"),
        )
        .unwrap()
        .unwrap();
        assert!(compacted_once.load(Ordering::SeqCst));
        assert_eq!(ver, 2);
        assert!(cid.is_some());
        assert_eq!(rec.ciphertext.0, vec![2u8; 32]);

        let recorded = log.lock().unwrap();
        let list_count = recorded
            .queries
            .iter()
            .filter(|(ep, _)| ep == endpoint::LIST_RECORDS)
            .count();
        let get_count = recorded
            .queries
            .iter()
            .filter(|(ep, _)| ep == endpoint::GET_RECORD)
            .count();
        assert_eq!(list_count, 2, "expected initial list + 1 retry list");
        assert_eq!(get_count, 2, "expected missed v1 get + successful v2 get");
        drop(recorded);

        // If v2 is genuinely deleted while floor is pinned at v1, rollback still fails closed.
        block_on(reader_store.delete_record_idempotent(nsid::READ_STATE, "conv-race-000000000002"))
            .unwrap();
        assert_eq!(
            block_on(
                reader_store.get_versioned_cas::<ReadStateRecord>(nsid::READ_STATE, "conv-race")
            )
            .unwrap_err(),
            Error::Malformed("owner state version rollback")
        );

        // Without a pinned floor, a genuinely absent logical ID still returns Ok(None).
        assert!(
            block_on(
                reader_store.get_versioned_cas::<ReadStateRecord>(nsid::READ_STATE, "conv-absent")
            )
            .unwrap()
            .is_none()
        );

        // Exhausting all 4 attempts against a continuously advancing writer must return
        // a retryable Conflict both without and with a pinned floor.
        for (logical_id, pin_floor) in [
            ("conv-exhaust-unpinned", false),
            ("conv-exhaust-pinned", true),
        ] {
            let initial_cid = block_on(writer_store.put_versioned_cas(
                nsid::READ_STATE,
                logical_id,
                &read_state_record(1),
                None,
            ))
            .unwrap();

            let writer_state = Arc::new(Mutex::new((1u8, initial_cid)));
            let writer_state_cl = writer_state.clone();
            let compactions = Arc::new(AtomicUsize::new(0));
            let compactions_cl = compactions.clone();
            let host_cl = host.clone();
            let logical_id_owned = logical_id.to_owned();
            let exhaust_log = Arc::new(Mutex::new(RecordedRpc::default()));
            let exhaust_spy: Arc<dyn SpaceRpc> = Arc::new(SpyRpc {
                inner: client.clone(),
                log: exhaust_log.clone(),
                on_query: Some(Arc::new(move |nsid, params| {
                    if nsid != endpoint::GET_RECORD {
                        return;
                    }
                    let mut state = writer_state_cl.lock().unwrap();
                    let expected_rkey = format!("{logical_id_owned}-{:012}", state.0);
                    if !params
                        .iter()
                        .any(|(k, v)| *k == "rkey" && v == &expected_rkey)
                    {
                        return;
                    }
                    let next_ver = state.0 + 1;
                    let prev_cid = state.1.clone();
                    let next_cid = std::thread::scope(|s| {
                        s.spawn(|| {
                            let concurrent = make_store(Arc::new(host_cl.client(ALICE)));
                            block_on(concurrent.put_versioned_cas(
                                nsid::READ_STATE,
                                &logical_id_owned,
                                &read_state_record(next_ver),
                                Some(&prev_cid),
                            ))
                            .unwrap()
                        })
                        .join()
                        .unwrap()
                    });
                    *state = (next_ver, next_cid);
                    compactions_cl.fetch_add(1, Ordering::SeqCst);
                })),
                on_procedure: None,
            });
            let exhaust_reader = make_store(exhaust_spy);
            if pin_floor {
                exhaust_reader
                    .version_floors
                    .observe(nsid::READ_STATE, logical_id, 1)
                    .unwrap();
            }

            assert_eq!(
                block_on(
                    exhaust_reader
                        .get_versioned_cas::<ReadStateRecord>(nsid::READ_STATE, logical_id)
                )
                .unwrap_err(),
                Error::Conflict,
                "exhausted compaction retries should return Conflict (pin_floor={pin_floor})"
            );
            assert_eq!(compactions.load(Ordering::SeqCst), 4);

            let recorded = exhaust_log.lock().unwrap();
            let list_count = recorded
                .queries
                .iter()
                .filter(|(ep, _)| ep == endpoint::LIST_RECORDS)
                .count();
            let get_count = recorded
                .queries
                .iter()
                .filter(|(ep, _)| ep == endpoint::GET_RECORD)
                .count();
            assert_eq!(list_count, 4, "expected 4 list attempts");
            assert_eq!(get_count, 4, "expected 4 raced get attempts");
            drop(recorded);

            // Confirm the writer actually advanced to v5 and is readable once uncontested.
            let (rec, cid, ver) = block_on(
                writer_store.get_versioned_cas::<ReadStateRecord>(nsid::READ_STATE, logical_id),
            )
            .unwrap()
            .unwrap();
            assert_eq!(ver, 5);
            assert!(cid.is_some());
            assert_eq!(rec.ciphertext.0, vec![5u8; 32]);
        }
    }
}
