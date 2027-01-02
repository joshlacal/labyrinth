//! Where Labyrinth records live (SPEC §9, Spaces-only clean-slate).
//!
//! Four async traits (`?Send` on `wasm32`, `Send` on native targets) describe
//! the storage a client needs:
//!
//! - [`MailboxStore`]: the caller's own personal mailbox Space, plus publishing
//!   the public `mailboxKeys` record.
//! - [`ThreadStore`]: the conversation Space, where each member writes MEK
//!   distributions, sender batches, and encrypted attachment manifests into its
//!   own repo ([CB-15], [CB-21], Gate 5).
//! - [`MailboxDirectory`]: read-only discovery of other accounts' latest epoch,
//!   verified head chain, and MLS chat device keys ([CB-18], [CB-19], Gate 6).
//! - [`KeyPublisher`]: another destination for a newly opened epoch's public
//!   keys (PDS `mailboxKeys` with `swapRecord` CAS, or `mls-ds` `publishEpochHead`),
//!   so two independent directories can be cross-checked ([CB-28], [CB-29]).

pub mod keys;
pub mod memory;
pub mod pds;
pub mod space;

pub use keys::{
    ChatDeviceKey, ChatDeviceStatus, MemberDeviceKey, ServerOrder, VouchAt, is_valid_uuid_v4,
    keys_valid_at, keys_valid_for, keys_valid_for_device,
};
pub use memory::MemoryBackend;

use std::collections::BTreeMap;

use crate::attachment::AttachmentCiphertextMeta;
use crate::deletion::Redaction;
use crate::mailbox::EpochPublic;
use crate::records::{
    AttachmentManifest, Batch, ChannelKeyringRecord, CircleOwnerStateRecord, Device, Epoch,
    EpochMember, MailboxKeysRecord, MekDistribution, OtcSession, OwnerBatch, ReadStateRecord,
    VirtualDevice,
};
use crate::sign::XVerifyingKey;
use crate::{Error, Result};

/// Maximum byte length of a Space URI key in a persisted writer revision floor.
pub const MAX_WRITER_FLOOR_SPACE_LEN: usize = 512;
/// Maximum byte length of an author DID key in a persisted writer revision floor.
pub const MAX_WRITER_FLOOR_AUTHOR_LEN: usize = 256;
/// Exact character length of a canonical ATProto base32-sortable TID.
pub const ATPROTO_TID_LEN: usize = 13;
/// Maximum byte length of a repository commit `repoRev` string in a writer revision floor.
pub const MAX_WRITER_FLOOR_REV_LEN: usize = ATPROTO_TID_LEN;
/// Maximum number of `(space_uri, author_did)` entries in a writer revision floor table.
pub const MAX_WRITER_FLOOR_ENTRIES: usize = 65_536;
/// Maximum byte length of an owner-state collection NSID in a persisted version floor.
pub const MAX_OWNER_STATE_COLLECTION_LEN: usize = 128;
/// Maximum byte length of an owner-state logical identifier in a persisted version floor.
pub const MAX_OWNER_STATE_ID_LEN: usize = 256;

/// Returns `true` iff `s` is a canonical 13-character ATProto base32-sortable TID
/// (`[2-7ab][2-7a-z]{12}`, top bit of the 64-bit integer clear).
pub fn is_valid_atproto_tid(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.len() != ATPROTO_TID_LEN {
        return false;
    }
    if !matches!(bytes[0], b'2'..=b'7' | b'a' | b'b') {
        return false;
    }
    bytes
        .iter()
        .all(|&b| matches!(b, b'2'..=b'7' | b'a'..=b'z'))
}

/// Validate that `space` is a valid Space URI (`<= 512` bytes), `author` is a valid
/// ATProto DID (`<= 256` bytes), and `offered_rev` is a canonical 13-char ATProto TID.
pub fn validate_writer_rev_floor(space: &str, author: &str, offered_rev: &str) -> Result<()> {
    if space.is_empty()
        || space.len() > MAX_WRITER_FLOOR_SPACE_LEN
        || space::SpaceRef::parse_hedged(space).is_err()
    {
        return Err(Error::Malformed("invalid writer revision space"));
    }
    if author.is_empty()
        || author.len() > MAX_WRITER_FLOOR_AUTHOR_LEN
        || petrel_spaces::Did::parse(author).is_err()
    {
        return Err(Error::Malformed("invalid writer revision author"));
    }
    if !is_valid_atproto_tid(offered_rev) {
        return Err(Error::Malformed("invalid writer revision"));
    }
    Ok(())
}

/// The canonical `at:space/...` spelling of a writer-floor Space key.
///
/// Floors persisted before the `at:space/` migration are keyed by the alpha
/// `at://{did}/space/...` form; lookups use the canonical form, so every floor
/// key is normalized before it is stored or looked up. A value that does not
/// parse is returned unchanged (validation rejects it separately).
pub fn canonical_writer_floor_space(space: &str) -> String {
    space::SpaceRef::parse_hedged(space)
        .map(|uri| uri.to_string())
        .unwrap_or_else(|_| space.to_owned())
}

/// Insert `(space, author) -> rev` into `floors` under the canonical Space key,
/// keeping the maximum revision when both spellings of one Space are present.
/// Returns `false` (and inserts nothing) when the key is new and `floors`
/// already holds `MAX_WRITER_FLOOR_ENTRIES` entries.
pub fn merge_writer_floor_max(
    floors: &mut BTreeMap<(String, String), String>,
    space: &str,
    author: &str,
    rev: &str,
) -> bool {
    let key = (canonical_writer_floor_space(space), author.to_owned());
    match floors.get(&key) {
        Some(cur) if cur.as_str() >= rev => true,
        Some(_) => {
            floors.insert(key, rev.to_owned());
            true
        }
        None if floors.len() < MAX_WRITER_FLOOR_ENTRIES => {
            floors.insert(key, rev.to_owned());
            true
        }
        None => false,
    }
}

/// Normalize every key of a writer-floor table to the canonical `at:space/`
/// form, keeping the maximum revision on collisions.
pub fn normalize_writer_floors(
    floors: &BTreeMap<(String, String), String>,
) -> BTreeMap<(String, String), String> {
    let mut out = BTreeMap::new();
    for ((space, author), rev) in floors {
        merge_writer_floor_max(&mut out, space, author, rev);
    }
    out
}

/// Validate `(collection, logical_id, version)` for monotonic owner-state CAS floors.
pub fn validate_owner_state_version_floor(
    collection: &str,
    logical_id: &str,
    _version: u64,
) -> Result<()> {
    if collection.is_empty()
        || collection.len() > MAX_OWNER_STATE_COLLECTION_LEN
        || petrel_spaces::Nsid::parse(collection).is_err()
    {
        return Err(Error::Malformed("invalid owner state collection"));
    }
    if logical_id.is_empty()
        || logical_id.len() > MAX_OWNER_STATE_ID_LEN
        || logical_id.bytes().any(|b| !b.is_ascii_graphic())
    {
        return Err(Error::Malformed("invalid owner state identifier"));
    }
    Ok(())
}

/// Conditional `Send` bound: `Send` on native targets, unconstrained on `wasm32`.
#[cfg(not(target_arch = "wasm32"))]
pub trait MaybeSend: Send {}
#[cfg(not(target_arch = "wasm32"))]
impl<T: Send + ?Sized> MaybeSend for T {}

#[cfg(target_arch = "wasm32")]
pub trait MaybeSend {}
#[cfg(target_arch = "wasm32")]
impl<T: ?Sized> MaybeSend for T {}

/// Conditional `Sync` bound: `Sync` on native targets, unconstrained on `wasm32`.
#[cfg(not(target_arch = "wasm32"))]
pub trait MaybeSync: Sync {}
#[cfg(not(target_arch = "wasm32"))]
impl<T: Sync + ?Sized> MaybeSync for T {}

#[cfg(target_arch = "wasm32")]
pub trait MaybeSync {}
#[cfg(target_arch = "wasm32")]
impl<T: ?Sized> MaybeSync for T {}

/// A millisecond clock for store adapters: `Send + Sync` on native targets,
/// unconstrained on `wasm32`, like [`MaybeSend`] and [`MaybeSync`].
#[cfg(not(target_arch = "wasm32"))]
pub type ClockFn = std::sync::Arc<dyn Fn() -> u64 + Send + Sync>;
/// A millisecond clock for store adapters: `Send + Sync` on native targets,
/// unconstrained on `wasm32`, like [`MaybeSend`] and [`MaybeSync`].
#[cfg(target_arch = "wasm32")]
pub type ClockFn = std::sync::Arc<dyn Fn() -> u64>;

/// Sequencer ES256 verification key for one DID receipt method (`I13`, Gate 1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SequencerReceiptKey {
    pub did: String,
    pub public_key_sec1: Vec<u8>,
}

/// Ephemeral enrollment artifact consumed or touched atomically during `Gate 3` epoch rotation.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EnrollCleanup {
    ConsumeOtcSession { rkey: String },
    TouchVirtualDevice { updated: VirtualDevice },
}

/// Atomic `Gate 3` enrollment bundle committed in a single `space.applyWrites` transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AtomicEnrollBundle {
    pub cleanup: Option<EnrollCleanup>,
    pub device: Device,
    pub epoch: Epoch,
    pub members: Vec<EpochMember>,
}

/// Summary returned by [`crate::client::Labyrinth::rearchive_and_clear_before_leave`] (`Gate 5`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LeaveArchiveReport {
    pub messages_archived: usize,
    pub attachments_archived: usize,
    pub rearchived_blob_cids: Vec<String>,
}

/// A record as read back from a store.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Stored<T> {
    /// DID of the repo the record lives in.
    pub author: String,
    pub rkey: String,
    pub value: T,
    /// The server's stamp, when the backend assigns one. Readers prefer it to
    /// sender timestamps for the removed-key bound ([CB-27]).
    pub order: Option<ServerOrder>,
}

/// A half-open message time window `[from_ms, until_ms)`; `None` is unbounded.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TimeRange {
    pub from_ms: Option<u64>,
    pub until_ms: Option<u64>,
}

impl TimeRange {
    pub const ALL: Self = Self {
        from_ms: None,
        until_ms: None,
    };

    pub fn contains(&self, ts: u64) -> bool {
        self.from_ms.is_none_or(|f| ts >= f) && self.until_ms.is_none_or(|u| ts < u)
    }
}

/// Extracts the canonical epoch sequence number from an `epochMember` rkey
/// (`<12-digit epoch>-<hex deviceKeyPubkey>`), rejecting non-canonical prefixes.
pub(crate) fn parse_epoch_member_rkey_seq(rkey: &str) -> Option<u64> {
    let (epoch_part, _) = rkey.split_once('-')?;
    let seq: u64 = epoch_part.parse().ok()?;
    (crate::epoch::space_epoch_id(seq) == epoch_part).then_some(seq)
}

/// The caller's personal mailbox Space (owner-only reads and writes).
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
pub trait MailboxStore: MaybeSend + MaybeSync {
    /// The DID that owns this mailbox.
    fn owner(&self) -> &str;

    /// rkey = `hex(deviceKeyPubkey)`.
    async fn create_device(&self, device: &Device) -> Result<()>;
    /// Sets `revokedAt` once; a no-op if already set.
    async fn set_device_revoked(&self, device_key: &XVerifyingKey, revoked_at: &str) -> Result<()>;
    /// Sets `revokedAt` together with a signed [`crate::records::DeviceRevocationDef`].
    async fn set_device_revocation(
        &self,
        device_key: &XVerifyingKey,
        revoked_at: &str,
        revocation: &crate::records::DeviceRevocationDef,
    ) -> Result<()> {
        let _ = revocation;
        self.set_device_revoked(device_key, revoked_at).await
    }
    async fn get_device(&self, device_key: &XVerifyingKey) -> Result<Option<Device>>;
    async fn list_devices(&self) -> Result<Vec<Device>>;

    /// Atomically creates the epoch record and its initial members
    /// (`applyWrites`). Returns the backend-assigned `epochID` ([CB-9]).
    async fn create_epoch(&self, epoch: &Epoch, members: &[EpochMember]) -> Result<String>;
    /// Atomically consumes any one-shot recovery/OTC artifact, registers the
    /// newly enrolled device, and opens epoch `E+1` (`Gate 3`).
    async fn atomic_enroll(&self, bundle: &AtomicEnrollBundle) -> Result<String>;
    /// The epoch with this sequence number; `rkey` is its `epochID`.
    async fn get_epoch(&self, seq: u64) -> Result<Option<Stored<Epoch>>>;
    /// All epochs, ascending by sequence number.
    async fn list_epochs(&self) -> Result<Vec<Stored<Epoch>>>;

    /// Adds a device (such as a virtual recovery device) to an epoch mid-epoch.
    async fn create_epoch_member(&self, member: &EpochMember) -> Result<()>;
    async fn list_epoch_members(&self, seq: u64) -> Result<Vec<EpochMember>>;
    /// Epoch member records for every epoch in `from_seq..=to_seq_inclusive`,
    /// grouped by epoch sequence number. Stores with ordered key scans can
    /// override this to fetch the contiguous range in a single pass.
    async fn list_epoch_members_in_range(
        &self,
        from_seq: u64,
        to_seq_inclusive: u64,
    ) -> Result<BTreeMap<u64, Vec<EpochMember>>> {
        let mut out = BTreeMap::new();
        if from_seq > to_seq_inclusive {
            return Ok(out);
        }
        for seq in from_seq..=to_seq_inclusive {
            let members = self.list_epoch_members(seq).await?;
            if !members.is_empty() {
                out.insert(seq, members);
            }
        }
        Ok(out)
    }
    async fn get_epoch_member(
        &self,
        seq: u64,
        device_key: &XVerifyingKey,
    ) -> Result<Option<EpochMember>> {
        Ok(self
            .list_epoch_members(seq)
            .await?
            .into_iter()
            .find(|m| m.device_key_pubkey.0 == device_key.0))
    }

    /// rkey = `hex(vdeviceId)`.
    async fn create_virtual_device(&self, vdevice: &VirtualDevice) -> Result<()>;
    /// Atomically registers the virtual recovery `Device`, `VirtualDevice` bundle,
    /// and mid-epoch `EpochMember` so a mid-write failure never leaves an orphaned
    /// bundle without an `epochMember`.
    async fn create_recovery_bundle(
        &self,
        device: &Device,
        vdevice: &VirtualDevice,
        member: &EpochMember,
    ) -> Result<()> {
        if self.get_epoch(member.epoch_number).await?.is_none() {
            return Err(Error::NotFound("epoch"));
        }
        self.create_device(device).await?;
        self.create_virtual_device(vdevice).await?;
        let vdevice_id: Option<[u8; 16]> = vdevice.vdevice_id.0.as_slice().try_into().ok();
        if let Err(err) = self.create_epoch_member(member).await {
            // On a sequential backend, `Error::Backend(_)` or `Error::Conflict`
            // leaves member publication outcome unknown. Deleting the bundle
            // while the member may have committed would strand synced handles
            // with `Error::MemberTampered`, so preserve the bundle unless the
            // failure is definitely pre-publication.
            if !matches!(&err, Error::Backend(_) | Error::Conflict)
                && let Some(id) = vdevice_id
            {
                let _ = self.delete_virtual_device(&id).await;
            }
            return Err(err);
        }
        Ok(())
    }
    async fn get_virtual_device(&self, vdevice_id: &[u8; 16]) -> Result<Option<VirtualDevice>>;
    async fn list_virtual_devices(&self) -> Result<Vec<VirtualDevice>>;
    /// Per-record tolerant listing of `virtualDevice` records so a single
    /// malformed bundle in storage can be excluded without aborting audits.
    async fn list_virtual_device_records(&self) -> Result<Vec<Result<VirtualDevice>>> {
        Ok(self
            .list_virtual_devices()
            .await?
            .into_iter()
            .map(Ok)
            .collect())
    }

    /// Ephemeral hybrid PQ OTC pairing session (`blue.catbird.partridge.otcSession`, `I16`).
    async fn put_otc_session(&self, session: &OtcSession) -> Result<()> {
        let _ = session;
        Err(Error::NotSupported("putOtcSession"))
    }
    async fn get_otc_session(&self, session_id: &str) -> Result<Option<OtcSession>> {
        let _ = session_id;
        Err(Error::NotSupported("getOtcSession"))
    }
    async fn list_otc_sessions(&self) -> Result<Vec<OtcSession>> {
        Err(Error::NotSupported("listOtcSessions"))
    }

    /// Encrypted per-conversation UI read-watermark state (`blue.catbird.partridge.readState`),
    /// returning `(record, cid, cas_version)`.
    async fn get_read_state_versioned(
        &self,
        conversation_id: &str,
    ) -> Result<Option<(ReadStateRecord, Option<String>, u64)>> {
        Ok(self
            .get_read_state(conversation_id)
            .await?
            .map(|(rec, cid)| (rec, cid, 1)))
    }
    /// Encrypted per-conversation UI read-watermark state (`blue.catbird.partridge.readState`).
    async fn get_read_state(
        &self,
        conversation_id: &str,
    ) -> Result<Option<(ReadStateRecord, Option<String>)>> {
        let _ = conversation_id;
        Err(Error::NotSupported("getReadState"))
    }
    /// Writes `blue.catbird.partridge.readState/<conversationId>`. When `expected_cid`
    /// is `None`, creates if absent (`Error::Conflict` if present); when `Some(cid)`,
    /// updates only if the current record CID matches `cid` (`Error::Conflict` otherwise).
    async fn put_read_state(
        &self,
        conversation_id: &str,
        record: &ReadStateRecord,
        expected_cid: Option<&str>,
    ) -> Result<String> {
        let _ = (conversation_id, record, expected_cid);
        Err(Error::NotSupported("putReadState"))
    }
    async fn list_read_states_versioned(
        &self,
    ) -> Result<Vec<(String, ReadStateRecord, Option<String>, u64)>> {
        Ok(self
            .list_read_states()
            .await?
            .into_iter()
            .map(|(id, rec, cid)| (id, rec, cid, 1))
            .collect())
    }
    async fn list_read_states(&self) -> Result<Vec<(String, ReadStateRecord, Option<String>)>> {
        Err(Error::NotSupported("listReadStates"))
    }

    /// Encrypted per-circle owner state (`blue.catbird.partridge.circleOwnerState`),
    /// returning `(record, cid, cas_version)`.
    async fn get_circle_owner_state_versioned(
        &self,
        circle_id: &str,
    ) -> Result<Option<(CircleOwnerStateRecord, Option<String>, u64)>> {
        Ok(self
            .get_circle_owner_state(circle_id)
            .await?
            .map(|(rec, cid)| (rec, cid, 1)))
    }
    /// Encrypted per-circle owner state (`blue.catbird.partridge.circleOwnerState`).
    async fn get_circle_owner_state(
        &self,
        circle_id: &str,
    ) -> Result<Option<(CircleOwnerStateRecord, Option<String>)>> {
        let _ = circle_id;
        Err(Error::NotSupported("getCircleOwnerState"))
    }
    /// Writes `blue.catbird.partridge.circleOwnerState/<circleId>`. When `expected_cid`
    /// is `None`, creates if absent (`Error::Conflict` if present); when `Some(cid)`,
    /// updates only if the current record CID matches `cid` (`Error::Conflict` otherwise).
    async fn put_circle_owner_state(
        &self,
        circle_id: &str,
        record: &CircleOwnerStateRecord,
        expected_cid: Option<&str>,
    ) -> Result<String> {
        let _ = (circle_id, record, expected_cid);
        Err(Error::NotSupported("putCircleOwnerState"))
    }
    async fn list_circle_owner_states_versioned(
        &self,
    ) -> Result<Vec<(String, CircleOwnerStateRecord, Option<String>, u64)>> {
        Ok(self
            .list_circle_owner_states()
            .await?
            .into_iter()
            .map(|(id, rec, cid)| (id, rec, cid, 1))
            .collect())
    }
    async fn list_circle_owner_states(
        &self,
    ) -> Result<Vec<(String, CircleOwnerStateRecord, Option<String>)>> {
        Err(Error::NotSupported("listCircleOwnerStates"))
    }

    /// Encrypted sharded Partridge v2 channel archive keyring (`blue.catbird.partridge.channelKeyring`),
    /// keyed by `<conversationId>-<generation>-<chunk4>`, returning `(record, cid, cas_version)`.
    async fn get_channel_keyring_versioned(
        &self,
        rkey: &str,
    ) -> Result<Option<(ChannelKeyringRecord, Option<String>, u64)>> {
        Ok(self
            .get_channel_keyring(rkey)
            .await?
            .map(|(rec, cid)| (rec, cid, 1)))
    }
    /// Encrypted sharded Partridge v2 channel archive keyring (`blue.catbird.partridge.channelKeyring`).
    async fn get_channel_keyring(
        &self,
        rkey: &str,
    ) -> Result<Option<(ChannelKeyringRecord, Option<String>)>> {
        let _ = rkey;
        Err(Error::NotSupported("getChannelKeyring"))
    }
    /// Writes `blue.catbird.partridge.channelKeyring/<rkey>` with optimistic CAS (`None` = create
    /// if absent, `Some(cid)` = `swapRecord` CAS update).
    async fn put_channel_keyring(
        &self,
        rkey: &str,
        record: &ChannelKeyringRecord,
        expected_cid: Option<&str>,
    ) -> Result<String> {
        let _ = (rkey, record, expected_cid);
        Err(Error::NotSupported("putChannelKeyring"))
    }
    async fn list_channel_keyrings_versioned(
        &self,
    ) -> Result<Vec<(String, ChannelKeyringRecord, Option<String>, u64)>> {
        Ok(self
            .list_channel_keyrings()
            .await?
            .into_iter()
            .map(|(id, rec, cid)| (id, rec, cid, 1))
            .collect())
    }
    async fn list_channel_keyrings(
        &self,
    ) -> Result<Vec<(String, ChannelKeyringRecord, Option<String>)>> {
        Err(Error::NotSupported("listChannelKeyrings"))
    }

    /// Install persisted `(space_uri, author_did) -> rev` floors restored from client state.
    fn seed_writer_rev_floors(&self, _floors: &BTreeMap<(String, String), String>) {}
    /// Atomically replace the store's `(space_uri, author_did) -> rev` floor table
    /// (used on rollback so rejected store entries cannot linger).
    fn replace_writer_rev_floors(&self, floors: &BTreeMap<(String, String), String>) {
        self.seed_writer_rev_floors(floors);
    }
    /// Export the highest `(space_uri, author_did) -> rev` floors observed by this store.
    fn export_writer_rev_floors(&self) -> BTreeMap<(String, String), String> {
        BTreeMap::new()
    }

    /// Install persisted `(collection, logical_id) -> max_seen_ver` owner-state CAS floors.
    fn seed_owner_state_version_floors(&self, _floors: &BTreeMap<(String, String), u64>) {}
    /// Atomically replace the store's `(collection, logical_id) -> max_seen_ver` floor table.
    fn replace_owner_state_version_floors(&self, floors: &BTreeMap<(String, String), u64>) {
        self.seed_owner_state_version_floors(floors);
    }
    /// Export the highest `(collection, logical_id) -> max_seen_ver` floors observed by this store.
    fn export_owner_state_version_floors(&self) -> BTreeMap<(String, String), u64> {
        BTreeMap::new()
    }

    /// Appends an owner batch (rkey = TID, assigned by the store).
    async fn append_owner_batch(&self, batch: &OwnerBatch) -> Result<String>;
    /// Owner batches of `thread_id` holding at least one item in `range`,
    /// oldest first.
    async fn list_owner_batches(
        &self,
        thread_id: &str,
        range: TimeRange,
    ) -> Result<Vec<Stored<OwnerBatch>>>;

    /// Upload and commit a re-archived encrypted attachment into the personal
    /// mailbox Space (`Gate 5`). Returns the newly committed blob CID.
    async fn upload_and_commit_owner_attachment(
        &self,
        rkey: &str,
        ciphertext: &[u8],
        meta: &AttachmentCiphertextMeta,
        created_at: &str,
    ) -> Result<String> {
        let _ = (rkey, ciphertext, meta, created_at);
        Err(Error::NotSupported("uploadAndCommitOwnerAttachment"))
    }

    /// Read an `attachmentManifest` record from the personal mailbox Space (`Gate 5`).
    ///
    /// Forwarding adapters should override this alongside
    /// [`Self::upload_and_commit_owner_attachment`] and
    /// [`Self::get_owner_attachment_verified`] so leave retries can skip
    /// already-archived attachments via manifest metadata without downloading
    /// the stored ciphertext. If left unimplemented (`Error::NotSupported`),
    /// `rearchive_before_leave` falls back to [`Self::get_owner_attachment_verified`].
    async fn get_owner_attachment_manifest(
        &self,
        rkey: &str,
    ) -> Result<Option<AttachmentManifest>> {
        let _ = rkey;
        Err(Error::NotSupported("getOwnerAttachmentManifest"))
    }

    /// Fetch and SHA-256-verify a re-archived encrypted attachment from the
    /// personal mailbox Space (`Gate 5`).
    async fn get_owner_attachment_verified(&self, rkey: &str) -> Result<Vec<u8>> {
        let _ = rkey;
        Err(Error::NotSupported("getOwnerAttachmentVerified"))
    }

    /// Writes `mailboxKeys/self` in the owner's PUBLIC repo ([CB-19]), and
    /// the immutable per-epoch copy `mailboxKeys/<12-digit epochNumber>`.
    async fn publish_mailbox_keys(&self, record: &MailboxKeysRecord) -> Result<()>;

    /// Owner batches of `thread_id` holding any of `message_ids`.
    async fn get_owner_messages(
        &self,
        thread_id: &str,
        message_ids: &[&str],
    ) -> Result<Vec<Stored<OwnerBatch>>> {
        Ok(self
            .list_owner_batches(thread_id, TimeRange::ALL)
            .await?
            .into_iter()
            .filter(|b| {
                b.value
                    .items
                    .iter()
                    .any(|i| message_ids.contains(&i.message_id.as_str()))
            })
            .collect())
    }

    /// Newest-first paging over owner batches.
    async fn list_owner_batches_before(
        &self,
        thread_id: &str,
        before_ms: Option<u64>,
        limit: usize,
    ) -> Result<Vec<Stored<OwnerBatch>>> {
        let _ = limit;
        let range = TimeRange {
            from_ms: None,
            until_ms: before_ms,
        };
        let mut v = self.list_owner_batches(thread_id, range).await?;
        v.sort_by_key(|b| core::cmp::Reverse(b.value.items.iter().map(|i| i.timestamp).max()));
        Ok(v)
    }

    /// Every thread with an owner batch in this mailbox.
    async fn list_owner_threads(&self) -> Result<Vec<String>> {
        Err(Error::NotSupported("listOwnerThreads"))
    }

    /// Refresh a virtual device's `lastUsedAt` ([CB-39]).
    async fn touch_virtual_device(&self, vdevice_id: &[u8; 16]) -> Result<()> {
        let _ = vdevice_id;
        Err(Error::NotSupported("touchVirtualDevice"))
    }

    /// Delete a recovery bundle ([CB-39]).
    async fn delete_virtual_device(&self, vdevice_id: &[u8; 16]) -> Result<()> {
        let _ = vdevice_id;
        Err(Error::NotSupported("deleteVirtualDevice"))
    }

    /// Delete an unattested squatted `epoch/<seq>` record and any `epochMember/<seq>-*`
    /// rows in this mailbox (`[CB-40]`). Callers MUST verify via [`MailboxDirectory`]
    /// that `seq` is not anchored by an active account device before invoking.
    async fn delete_squatted_epoch(&self, seq: u64) -> Result<()> {
        let _ = seq;
        Err(Error::NotSupported("deleteSquattedEpoch"))
    }

    /// Erase this mailbox ([CB-38], account deletion).
    async fn purge_mailbox(&self) -> Result<()> {
        Err(Error::NotSupported("purgeMailbox"))
    }

    /// Server-side account deletion ([CB-38]).
    async fn delete_account_data(&self) -> Result<()> {
        Err(Error::NotSupported("deleteAccountData"))
    }
}

/// [`ThreadStore::list_threads_report`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ThreadListing {
    pub threads: Vec<String>,
    pub incomplete: Vec<String>,
}

/// Why an author's records in a conversation Space were quarantined during restore.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum QuarantineReason {
    /// An unsigned or invalidly signed redaction record or overlay was found.
    InvalidRedaction,
    /// A record in the author's repository failed schema or structural parsing.
    MalformedRecord,
    /// Listing the author's repository exceeded pagination, cursor, or size bounds.
    RepositoryOverflow,
    /// The repository belongs to an account with no authorized device in the conversation.
    NonParticipant,
    /// A message timestamp exceeded the signed 64-bit millisecond bound (`i64::MAX`).
    TimestampOutOfRange,
    /// Uncached MEK lookup misses from this author exceeded the per-restore budget.
    ExcessiveMekMisses,
    /// A writer whose repository this client already authenticated in the
    /// Space was omitted, reported removed, or not served by the host.
    WithheldRepository,
}

/// Per-author quarantine entry reported on [`crate::client::ThreadHistory`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthorQuarantine {
    pub author: String,
    pub reason: QuarantineReason,
    pub detail: String,
}

/// Push a quarantine entry unless `(author, reason)` is already recorded.
pub fn push_quarantine(
    out: &mut Vec<AuthorQuarantine>,
    author: impl Into<String>,
    reason: QuarantineReason,
    detail: impl Into<String>,
) {
    let author = author.into();
    if !out.iter().any(|q| q.author == author && q.reason == reason) {
        out.push(AuthorQuarantine {
            author,
            reason,
            detail: detail.into(),
        });
    }
}

/// The conversation Spaces the caller belongs to. Writes go to the caller's own
/// repo in the thread's Space; reads see every member's repo.
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
pub trait ThreadStore: MaybeSend + MaybeSync {
    /// The DID whose repo this handle writes.
    fn author(&self) -> &str;

    /// Canonical ATProto Space URI for `thread_id`, when known by this store
    /// (verified against v6 [`crate::message::MlsTranscriptBinding::space_uri`]).
    fn thread_space_uri(&self, _thread_id: &str) -> Option<String> {
        None
    }

    /// rkey = `hex(mekId)`.
    async fn create_mek(&self, mek: &MekDistribution) -> Result<()>;
    /// Every MEK record in the thread with this id, across all repos.
    async fn find_meks(
        &self,
        thread_id: &str,
        mek_id: &[u8; 12],
    ) -> Result<Vec<Stored<MekDistribution>>>;

    /// Whether this store supports probing a single writer repository via
    /// [`Self::find_mek_from_author`] + [`Self::find_meks_excluding_author`]
    /// without invoking [`Self::find_meks`] twice on a miss.
    fn supports_author_mek_fast_path(&self) -> bool {
        false
    }

    /// Probe a single writer's repository (`author_did`) directly for `mek_id`
    /// (`rkey = hex(mek_id)`) without enumerating `listWriters` across the Space.
    async fn find_mek_from_author(
        &self,
        thread_id: &str,
        author_did: &str,
        mek_id: &[u8; 12],
    ) -> Result<Option<Stored<MekDistribution>>> {
        Ok(self
            .find_meks_with_hint(thread_id, mek_id, Some(author_did))
            .await?
            .into_iter()
            .find(|s| s.author == author_did))
    }

    /// Every MEK record in the thread with this id from writers other than
    /// `excluded_author`.
    async fn find_meks_excluding_author(
        &self,
        thread_id: &str,
        excluded_author: &str,
        mek_id: &[u8; 12],
    ) -> Result<Vec<Stored<MekDistribution>>> {
        Ok(self
            .find_meks(thread_id, mek_id)
            .await?
            .into_iter()
            .filter(|s| s.author != excluded_author)
            .collect())
    }

    /// Every MEK record in the thread with this id across repos, probing
    /// `preferred_author` first when provided.
    async fn find_meks_with_hint(
        &self,
        thread_id: &str,
        mek_id: &[u8; 12],
        preferred_author: Option<&str>,
    ) -> Result<Vec<Stored<MekDistribution>>> {
        let mut meks = self.find_meks(thread_id, mek_id).await?;
        if let Some(preferred) = preferred_author
            && let Some(pos) = meks.iter().position(|s| s.author == preferred)
            && pos > 0
        {
            let first = meks.remove(pos);
            meks.insert(0, first);
        }
        Ok(meks)
    }

    /// Appends a sender batch (`<16-hex-first-seq>-<tid>` when sequenced, else `<tid>`).
    async fn append_batch(&self, batch: &Batch) -> Result<String>;
    /// Batches of `thread_id` (from `sender` only, if given) holding at least
    /// one item in `range`, oldest first per author.
    async fn list_batches(
        &self,
        thread_id: &str,
        sender: Option<&str>,
        range: TimeRange,
    ) -> Result<Vec<Stored<Batch>>>;

    /// Per-author quarantined variant of [`Self::list_batches`]. Malformed
    /// records, invalid redactions, or bounded-listing overflows in one
    /// author's repository are isolated into [`AuthorQuarantine`] entries so
    /// sibling authors continue restoring.
    async fn list_batches_quarantined(
        &self,
        thread_id: &str,
        sender: Option<&str>,
        range: TimeRange,
    ) -> Result<(Vec<Stored<Batch>>, Vec<AuthorQuarantine>)> {
        Ok((
            self.list_batches(thread_id, sender, range).await?,
            Vec::new(),
        ))
    }

    /// Batches of `thread_id` holding any of `message_ids`.
    async fn get_messages(
        &self,
        thread_id: &str,
        message_ids: &[&str],
    ) -> Result<Vec<Stored<Batch>>> {
        Ok(self
            .list_batches(thread_id, None, TimeRange::ALL)
            .await?
            .into_iter()
            .filter(|b| {
                b.value
                    .items
                    .iter()
                    .any(|i| message_ids.contains(&i.message_id.as_str()))
            })
            .collect())
    }

    /// Per-author quarantined variant of [`Self::get_messages`].
    async fn get_messages_quarantined(
        &self,
        thread_id: &str,
        message_ids: &[&str],
    ) -> Result<(Vec<Stored<Batch>>, Vec<AuthorQuarantine>)> {
        let (batches, quarantined) = self
            .list_batches_quarantined(thread_id, None, TimeRange::ALL)
            .await?;
        let filtered = batches
            .into_iter()
            .filter(|b| {
                b.value
                    .items
                    .iter()
                    .any(|i| message_ids.contains(&i.message_id.as_str()))
            })
            .collect();
        Ok((filtered, quarantined))
    }

    /// Newest-first paging.
    async fn list_batches_before(
        &self,
        thread_id: &str,
        before_ms: Option<u64>,
        limit: usize,
    ) -> Result<Vec<Stored<Batch>>> {
        let range = TimeRange {
            from_ms: None,
            until_ms: before_ms,
        };
        let mut v = self.list_batches(thread_id, None, range).await?;
        v.sort_by_key(|b| core::cmp::Reverse(b.value.items.iter().map(|i| i.timestamp).max()));
        truncate_batches_for_window(&mut v, before_ms, limit);
        Ok(v)
    }

    /// Per-author quarantined variant of [`Self::list_batches_before`].
    async fn list_batches_before_quarantined(
        &self,
        thread_id: &str,
        before_ms: Option<u64>,
        limit: usize,
    ) -> Result<(Vec<Stored<Batch>>, Vec<AuthorQuarantine>)> {
        let range = TimeRange {
            from_ms: None,
            until_ms: before_ms,
        };
        let (mut v, quarantined) = self
            .list_batches_quarantined(thread_id, None, range)
            .await?;
        v.sort_by_key(|b| core::cmp::Reverse(b.value.items.iter().map(|i| i.timestamp).max()));
        truncate_batches_for_window(&mut v, before_ms, limit);
        Ok((v, quarantined))
    }

    /// Every thread in which this DID wrote a MEK or is a MEK recipient.
    async fn list_threads(&self) -> Result<Vec<String>> {
        Err(Error::NotSupported("listThreads"))
    }

    /// [`list_threads`](Self::list_threads) with partial sequencer report.
    async fn list_threads_report(&self) -> Result<ThreadListing> {
        Ok(ThreadListing {
            threads: self.list_threads().await?,
            incomplete: Vec::new(),
        })
    }

    /// Unsend ([CB-38]): rewrite matching item(s) in-place with `redaction`,
    /// preserving sibling items and their `sequencerReceipt`s.
    async fn redact_item(
        &self,
        thread_id: &str,
        message_id: &str,
        redaction: &Redaction,
    ) -> Result<usize> {
        let _ = (thread_id, message_id, redaction);
        Err(Error::NotSupported("redactMessage"))
    }

    /// Upload encrypted attachment blob and commit `attachmentManifest` in the
    /// conversation Space (`Gate 5`). Returns the manifest `rkey`.
    async fn upload_and_commit_attachment(
        &self,
        thread_id: &str,
        ciphertext: &[u8],
        meta: &AttachmentCiphertextMeta,
        created_at: &str,
    ) -> Result<String> {
        let _ = (thread_id, ciphertext, meta, created_at);
        Err(Error::NotSupported("uploadAndCommitAttachment"))
    }

    /// Read an `attachmentManifest` record from `author_did`'s repo in `thread_id`.
    async fn get_attachment_manifest(
        &self,
        thread_id: &str,
        author_did: &str,
        rkey: &str,
    ) -> Result<Option<AttachmentManifest>> {
        let _ = (thread_id, author_did, rkey);
        Err(Error::NotSupported("getAttachmentManifest"))
    }

    /// Fetch `com.atproto.space.getBlob` and verify SHA-256 against `attachmentManifest` (`Gate 5`).
    async fn get_attachment_verified(
        &self,
        thread_id: &str,
        author_did: &str,
        rkey: &str,
    ) -> Result<Vec<u8>> {
        let _ = (thread_id, author_did, rkey);
        Err(Error::NotSupported("getAttachmentVerified"))
    }

    /// List this caller's own `attachmentManifest` records in `thread_id` (`(rkey, manifest)`).
    async fn list_own_attachment_manifests(
        &self,
        thread_id: &str,
    ) -> Result<Vec<(String, AttachmentManifest)>> {
        let _ = thread_id;
        Ok(Vec::new())
    }

    /// List `attachmentManifest` records across all writers in `thread_id`
    /// (`(author_did, rkey, manifest)`).
    ///
    /// The default implementation delegates to
    /// [`Self::list_own_attachment_manifests`] for backward compatibility;
    /// forwarding adapters and multi-writer stores should override this to
    /// expose peer-authored attachment manifests.
    async fn list_attachment_manifests(
        &self,
        thread_id: &str,
    ) -> Result<Vec<(String, String, AttachmentManifest)>> {
        let author = self.author().to_owned();
        Ok(self
            .list_own_attachment_manifests(thread_id)
            .await?
            .into_iter()
            .map(|(rkey, manifest)| (author.clone(), rkey, manifest))
            .collect())
    }

    /// Account cleanup: purge the erasable records this caller authored in
    /// `thread_id`'s Space repo. Leave never calls it.
    async fn clear_records(&self, thread_id: &str) -> Result<()> {
        let _ = thread_id;
        Err(Error::NotSupported("clearRecords"))
    }

    /// Install persisted `(space_uri, author_did) -> rev` floors restored from client state.
    fn seed_writer_rev_floors(&self, _floors: &BTreeMap<(String, String), String>) {}
    /// Atomically replace the store's `(space_uri, author_did) -> rev` floor table
    /// (used on rollback so rejected store entries cannot linger).
    fn replace_writer_rev_floors(&self, floors: &BTreeMap<(String, String), String>) {
        self.seed_writer_rev_floors(floors);
    }
    /// Export the highest `(space_uri, author_did) -> rev` floors observed by this store.
    fn export_writer_rev_floors(&self) -> BTreeMap<(String, String), String> {
        BTreeMap::new()
    }
}

/// Read-only discovery of other accounts (public `mailboxKeys` records,
/// DS epoch head chains, and MLS group device views).
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
pub trait MailboxDirectory: MaybeSend + MaybeSync {
    /// The DID's published latest epoch (`mailboxKeys/self`), unverified.
    async fn latest(&self, did: &str) -> Result<Option<EpochPublic>>;
    /// The newest head independently verified from both the account PDS and
    /// `mls-ds`. Single-source directories must keep the default: absence of
    /// two-source evidence can never supersede a pending publication.
    async fn latest_two_source(&self, did: &str) -> Result<Option<EpochPublic>> {
        let _ = did;
        Ok(None)
    }
    /// The DID's published epoch `seq` (`mailboxKeys/<12-digit seq>`), unverified.
    async fn epoch(&self, did: &str, seq: u64) -> Result<Option<EpochPublic>>;
    /// Verified/unverified full epoch head chain `(headers, floor_seq)` from `mls-ds` (`Gate 6`).
    async fn epoch_chain(
        &self,
        did: &str,
    ) -> Result<Option<(Vec<labyrinth_protocol::EpochPublicHeader>, u64)>> {
        let _ = did;
        Ok(None)
    }
    /// Every MLS chat device transport key ([CB-3]) the DID has registered.
    async fn device_transport_keys(&self, did: &str) -> Result<Vec<ChatDeviceKey>>;
    /// The DID's device leaves in one conversation ([`MemberDeviceKey`]).
    async fn member_device_keys(
        &self,
        thread_id: &str,
        did: &str,
    ) -> Result<Option<Vec<MemberDeviceKey>>> {
        let _ = (thread_id, did);
        Ok(None)
    }
    /// The sequencer's current ES256 receipt verification key for `thread_id` (`I13`).
    async fn sequencer_receipt_key(&self, thread_id: &str) -> Result<Option<SequencerReceiptKey>> {
        let _ = thread_id;
        Ok(None)
    }
    /// Resolve a receipt key for an authority already authenticated by owner
    /// ciphertext, never an issuer taken only from public receipt fields.
    /// The default cannot discover a new authority or override a pinned key.
    async fn sequencer_receipt_key_for_authority(
        &self,
        thread_id: &str,
        expected_authority: &str,
    ) -> Result<Option<SequencerReceiptKey>> {
        Ok(self
            .sequencer_receipt_key(thread_id)
            .await?
            .filter(|key| key.did == expected_authority))
    }
    /// Resolve the exact receipt verification method named by a signed
    /// receipt. Implementations backed by DID documents retain old methods
    /// across rotation. The default supports only the first-generation key.
    async fn sequencer_receipt_key_by_id(
        &self,
        thread_id: &str,
        expected_authority: &str,
        key_id: &str,
    ) -> Result<Option<SequencerReceiptKey>> {
        if key_id != labyrinth_protocol::expected_receipt_key_id(expected_authority) {
            return Ok(None);
        }
        self.sequencer_receipt_key_for_authority(thread_id, expected_authority)
            .await
    }
}

/// Another destination for a newly opened epoch's public keys.
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
pub trait KeyPublisher: MaybeSend + MaybeSync {
    /// Publishes `record` (the epoch in `record.current`).
    async fn publish(&self, record: &MailboxKeysRecord) -> Result<()>;

    /// Publishes `record` alongside an optional `PARTRIDGE-PROMOTE-V1:`
    /// `promotionSig` binding `(did, device_id, caller_signing_key, head)`
    /// under the epoch's XEdDSA signing key.
    async fn publish_with_promotion_sig(
        &self,
        record: &MailboxKeysRecord,
        promotion_sig: Option<&[u8; 64]>,
    ) -> Result<()> {
        let _ = promotion_sig;
        self.publish(record).await
    }

    /// Remove every published epoch (account deletion, [CB-38]).
    async fn retract(&self) -> Result<()> {
        Err(Error::NotSupported("retract mailboxKeys"))
    }
}

fn truncate_batches_for_window(
    candidates: &mut Vec<Stored<Batch>>,
    before_ms: Option<u64>,
    limit: usize,
) {
    let target = limit.max(1).saturating_add(1);
    let mut eligible = std::collections::BTreeSet::new();
    for batch in candidates.iter() {
        for item in &batch.value.items {
            if before_ms.is_none_or(|until| item.timestamp < until) {
                eligible.insert((item.timestamp, item.message_id.clone()));
            }
        }
    }
    if let Some((floor, _)) = (eligible.len() >= target)
        .then(|| eligible.iter().rev().nth(target - 1))
        .flatten()
    {
        let floor = *floor;
        candidates.retain(|batch| {
            batch.value.items.iter().any(|item| {
                item.timestamp >= floor && before_ms.is_none_or(|until| item.timestamp < until)
            })
        });
    }
}
