//! High-level Labyrinth client over the [`crate::store`] traits.
//!
//! [`Labyrinth`] is one enrolled device of one account. It owns the
//! device's secrets and its cache of epoch secrets, and turns the protocol
//! layers into the operations a chat client needs:
//!
//! | Operation | Module |
//! |---|---|
//! | [`Labyrinth::initialize`], [`Labyrinth::sync_epochs`], [`Labyrinth::revoke_device`], [`Labyrinth::check_epoch_integrity`] | [`epochs`] |
//! | recovery codes, passkey wrap, one-time-code enrollment | [`enroll`] |
//! | [`Labyrinth::archive_outgoing`], [`Labyrinth::flush`] | [`send`] |
//! | [`Labyrinth::load_thread`], [`Labyrinth::archive_owner`], [`Labyrinth::rearchive_thread_before_leave`] | [`read`] |
//! | [`Labyrinth::peer_pin`] (epoch pinning, [CB-29]), [`Labyrinth::propose_repin`] / [`Labyrinth::repin_peer`] | [`pins`] |
//! | [`CompositeDirectory`] (PDS × mls-ds cross-check, [CB-28]) | [`composite`] |
//! | [`Labyrinth::export_state`], [`Labyrinth::from_state`] | [`state`] |
//!
//! The client is synchronous and holds no locks; callers serialize access
//! to one instance (the store traits explain why). Its state (device
//! secrets, epoch cache, revoked set, peer pins, receipt key history and MEK
//! cache) survives a restart through [`Labyrinth::export_state`] /
//! [`Labyrinth::from_state`] ([`state`]); the exported bytes are secret and
//! belong in the keychain or SQLCipher.
//!
//! Before using anyone's epoch keys the client checks [CB-18]: the
//! epoch's attestation key must be one of that DID's chat devices as the
//! [`MailboxDirectory`] reports them.

pub mod archive;
pub mod circle_ops;
pub mod circle_roster;
pub mod composite;
pub mod delete;
pub mod enroll;
pub mod epochs;
pub mod lookup;
pub mod members;
pub mod owner_state;
pub mod pins;
pub mod read;
pub mod recovery;
pub mod send;
pub mod state;

use std::collections::{BTreeMap, BTreeSet, HashMap};

pub use crate::store::{AuthorQuarantine, LeaveArchiveReport, QuarantineReason};
pub use circle_ops::{ResealOutcome, RosterStanding, VerifiedOwnerState};
pub use circle_roster::{
    ApprovalPlan, CircleOwnerState, HistoryPolicy, RosterConfirmation, RosterConfirmed,
    RosterDecision, RosterEntry, RosterState, WrapDecision,
};
pub use composite::CompositeDirectory;
pub use delete::{
    PurgeReport, delete_account_remote, delete_account_remote_with_shares, retry_delete_v3_shares,
};
pub use enroll::{
    Enrollment, OtcResponse, PasskeyBundleInfo, RecoverySetup, inspect_passkey_bundle,
    list_passkey_bundles_for_rp_id, passkey_bundles_for_rp_id,
};
pub use epochs::{
    InvalidatedRecoveryMethod, PasskeyRekeyMaterial, RecoveryRekeyAction, RecoveryRekeyPlan,
    RekeyedRecovery, RotationReport, SyncReport,
};
pub use lookup::{ThreadCursor, ThreadList, ThreadPage, ThreadSummary};
pub use members::{ExcludedMember, ExclusionReason};
pub use owner_state::ReadState;
pub use pins::{PeerPin, RepinProposal};
pub use read::{
    LoadedControlMarker, LoadedMessage, MessageSource, RedactedMessage, RejectedCopy, Rejection,
    ShardReadStatus, ShreddedMessage, ThreadHistory, Undecryptable,
};
pub use recovery::{AUTO_RECOVERY_TTL_MS, RecoveryMethod, recovery_stale_at};
pub use send::{ArchiveOutcome, FlushedBatch, ResolvedRoster, RosterExclusion};
pub use state::ThreadBindings;

use crate::device::{DevicePublic, DeviceSecrets};
use crate::epoch::{EpochKeys as _, EpochSecret};
use crate::mailbox::{EpochPublic, MailboxKeys};
use crate::mek::Mek;
use crate::message::{OwnerMessage, SealedMessage};
use crate::records::datetime_from_ms;
use crate::recovery_share::RecoveryShares;
use crate::sign::TransportSigner;
use crate::store::{
    ChatDeviceKey, KeyPublisher, MailboxDirectory, MailboxStore, MaybeSend, MaybeSync, ThreadStore,
    VouchAt, keys_valid_for,
};
use crate::vault_key_table::VaultKeyTable;
use crate::{Error, Result};

/// Wall-clock source (milliseconds since the Unix epoch) for `createdAt`.
pub trait Clock: MaybeSend + MaybeSync {
    fn now_ms(&self) -> u64;
}

/// Key of the per-Circle mailbox epoch floors in the owner-state floor table.
const CIRCLE_EPOCH_FLOOR: &str = "blue.catbird.partridge.circleOwnerStateEpoch";

/// Durable callback invoked synchronously whenever [`Labyrinth`]'s exportable
/// state mutates, closing the crash window between security state/key mutation
/// and caller-side `export_state()` persistence (`[CB-30]`).
pub trait StateSink: MaybeSend + MaybeSync {
    /// Opt this vault into the binding-aware v4 layout during a staged rollout.
    /// The choice applies to both immediate checkpoints and explicit exports.
    fn requires_v4_with_bindings(&self) -> bool {
        false
    }

    fn save_state(&self, exported_state: &[u8]) -> Result<()>;

    /// Device-scoped staging journal, stored separately from the frozen v4/v5
    /// state layouts. Durable callers implement both methods. A pending share
    /// cannot be treated as abandoned before the indicated epoch settles.
    fn staged_recovery_shares(&self) -> Result<BTreeMap<[u8; 16], u64>> {
        Ok(BTreeMap::new())
    }

    /// Save one entry before uploading a share. None removes that entry.
    /// Implementations must preserve other concurrent writers' entries.
    fn checkpoint_recovery_share(&self, _id: [u8; 16], _after_epoch: Option<u64>) -> Result<()> {
        Ok(())
    }
}

/// [`Clock`] backed by [`web_time::SystemTime`] (native + `wasm32`-compatible).
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_ms(&self) -> u64 {
        web_time::SystemTime::now()
            .duration_since(web_time::UNIX_EPOCH)
            .map_or(0, |d| d.as_millis() as u64)
    }
}

/// Everything the client talks to.
pub struct Backends {
    /// The account's own personal mailbox Space.
    pub mailbox: Box<dyn MailboxStore>,
    /// The conversation Spaces, writing as this account.
    pub threads: Box<dyn ThreadStore>,
    /// Discovery of other accounts and of MLS chat devices; a
    /// [`CompositeDirectory`] over the PDS and `mls-ds` in production.
    pub directory: Box<dyn MailboxDirectory>,
    /// Extra destinations where every new epoch is published besides
    /// [`MailboxStore::publish_mailbox_keys`], so both directories stay
    /// current ([CB-28]).
    pub publishers: Vec<Box<dyn KeyPublisher>>,
    pub clock: Box<dyn Clock>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct CachedReceiptKey {
    pub(super) sec1: Vec<u8>,
    pub(super) verifying_key: p256::ecdsa::VerifyingKey,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ReceiptTrust {
    authority: String,
    keys: BTreeMap<String, CachedReceiptKey>,
}

/// One enrolled device of one account.
pub struct Labyrinth {
    did: String,
    device: DeviceSecrets,
    transport: Box<dyn TransportSigner>,
    b: Backends,
    state_sink: Option<Box<dyn StateSink>>,
    /// Erasable recovery shares for version-3 codes; `None` reads and writes
    /// version-2 codes only.
    shares: Option<RecoveryShares>,
    /// Locally tracked `vdevice_id`s whose V3 recovery shares were staged on
    /// the custodian before the corresponding epoch/bundle commit finished.
    /// Cleared on commit or successful rollback; remaining entries are cleaned
    /// up by [`Labyrinth::reconcile_recovery_shares`].
    staged_recovery_shares: BTreeMap<[u8; 16], u64>,
    /// An epoch head which must still reach every configured directory.
    pending_directory_publication: Option<u64>,
    /// Epoch secrets this device holds, by sequence number.
    epochs: BTreeMap<u64, EpochSecret>,
    /// Derived mailbox keypairs by sequence. A root digest detects a replaced
    /// epoch without retaining another copy of the secret root in the table.
    mailbox_keys_cache: HashMap<u64, ([u8; 32], MailboxKeys)>,
    /// Newest epoch this device has reached.
    latest: u64,
    /// Verified copy of my own record for epoch `latest` ([CB-43]). Every
    /// read of my newest epoch goes through it, so a mailbox host cannot
    /// serve a clean record when it is checked and a tampered one later.
    own_latest: Option<EpochPublic>,
    /// Whether `own_latest`'s attesting key was found in the directory. A
    /// restart with the directory unreachable leaves it unchecked until the
    /// next sync or roster resolution.
    own_attester_checked: bool,
    /// My epoch heads → sequence numbers (filled lazily from the store).
    heads: HashMap<[u8; 32], u64>,
    /// `deviceKeyPub`s whose exclusion rotation has committed; every rotation
    /// and sync excludes them, whatever the store says about `revokedAt`.
    revoked: BTreeSet<[u8; 32]>,
    /// `deviceKeyPub`s marked for revocation locally whose exclusion rotation
    /// has not yet committed, mapped to the `latest` epoch seq at decision time.
    pending_revocations: BTreeMap<[u8; 32], u64>,
    /// Most recent rotation report whose mailbox write committed while its
    /// directory publication remained pending.
    last_unanchored_rotation: Option<RotationReport>,
    /// Members of one epoch (the sequence number) this client verified;
    /// a later verification failure for one of them is store tampering
    /// ([`Error::MemberTampered`]), not a planted row.
    verified: (u64, BTreeSet<[u8; 32]>),
    /// Newest accepted epoch of every peer this client addressed ([CB-29]).
    pins: BTreeMap<String, PeerPin>,
    /// MEKs minted or opened here, per thread, newest last. Ordered so
    /// [`Labyrinth::export_state`] bytes are canonical: the same logical
    /// state always exports identically, across reloads and processes.
    meks: BTreeMap<String, Vec<Mek>>,
    /// Per-conversation receipt enforcement latch and immutable historical
    /// verification methods. A non-empty entry permanently disables
    /// receiptless fallback for that conversation.
    receipt_trust: BTreeMap<String, ReceiptTrust>,
    /// Epoch-scoped `I13` sequencer receipt key bindings archived for offline
    /// verification and multi-DS migrations (`CB-44`).
    receipt_key_bindings: BTreeMap<String, Vec<labyrinth_protocol::SequencerReceiptKeyBinding>>,
    /// Archived conversation leaf key bindings for offline `[CB-27]` sender
    /// attestation verification when the delivery service is unreachable (`CB-44`).
    member_device_bindings: BTreeMap<String, Vec<labyrinth_protocol::MemberDeviceKeyBinding>>,
    /// Monotonic `(spaceUri, authorDid) -> repoRev` floor persisted across
    /// restarts so a Space host cannot roll back a writer's commit head.
    writer_floors: BTreeMap<(String, String), String>,
    /// Monotonic `(collection, logicalId) -> casVersion` floor persisted across
    /// restarts so a Space host cannot roll back account-private owner state.
    owner_state_floors: BTreeMap<(String, String), u64>,
    /// Cached `(circleId, recordCid) -> casVersion` hints for explicit CAS puts.
    circle_cas_versions: HashMap<(String, String), u64>,
    outbox: BTreeMap<String, Vec<SealedMessage>>,
    /// Canonical `(DID, epoch head)` roster under which each sender buffer's
    /// MEK was distributed. Flush revalidates it so a queued ciphertext
    /// cannot cross a later device/account rotation.
    outbox_rosters: BTreeMap<String, Vec<(String, [u8; 32])>>,
    owner_outbox: BTreeMap<String, Vec<OwnerMessage>>,
    flush_cache: send::FlushDirectoryCache,
    /// Authenticated [`VaultKeyTable`] (either attached locally before a cut or
    /// opened from the most recent Hard Shred Compaction Cut epoch).
    vault_key_table: Option<VaultKeyTable>,
    /// Epoch sequence number that supplied `vault_key_table` from storage, if any.
    vault_key_table_epoch: Option<u64>,
    /// Highest `self.latest` already scanned backward for a compaction-cut key table.
    vault_key_table_checked_up_to: Option<u64>,
}

#[cfg(not(target_arch = "wasm32"))]
const _: fn() = || {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<Labyrinth>();
};

impl core::fmt::Debug for Labyrinth {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Labyrinth")
            .field("did", &self.did)
            .field("latest", &self.latest)
            .finish_non_exhaustive()
    }
}

impl Labyrinth {
    fn assemble(
        did: &str,
        device: DeviceSecrets,
        transport: Box<dyn TransportSigner>,
        b: Backends,
        epochs: impl IntoIterator<Item = EpochSecret>,
    ) -> Result<Self> {
        if b.mailbox.owner() != did || b.threads.author() != did {
            return Err(Error::Malformed("store handles belong to another DID"));
        }
        let epochs: BTreeMap<u64, EpochSecret> = epochs.into_iter().map(|e| (e.seq, e)).collect();
        let latest = *epochs.keys().next_back().ok_or(Error::NotFound("epoch"))?;
        let mut writer_floors: BTreeMap<(String, String), String> = BTreeMap::new();
        for source in [
            b.mailbox.export_writer_rev_floors(),
            b.threads.export_writer_rev_floors(),
        ] {
            for ((space, author), rev) in source {
                crate::store::validate_writer_rev_floor(&space, &author, &rev)?;
                let key = (crate::store::canonical_writer_floor_space(&space), author);
                match writer_floors.get(&key) {
                    Some(cur) if cur.as_str() >= rev.as_str() => {}
                    Some(_) => {
                        writer_floors.insert(key, rev);
                    }
                    None => {
                        if writer_floors.len() >= crate::store::MAX_WRITER_FLOOR_ENTRIES {
                            return Err(Error::Malformed("writer revision floor table full"));
                        }
                        writer_floors.insert(key, rev);
                    }
                }
            }
        }
        b.mailbox.replace_writer_rev_floors(&writer_floors);
        b.threads.replace_writer_rev_floors(&writer_floors);
        let mut owner_state_floors: BTreeMap<(String, String), u64> = BTreeMap::new();
        for ((col, id), ver) in b.mailbox.export_owner_state_version_floors() {
            crate::store::validate_owner_state_version_floor(&col, &id, ver)?;
            let key = (col, id);
            match owner_state_floors.get(&key) {
                Some(&cur) if cur >= ver => {}
                Some(_) => {
                    owner_state_floors.insert(key, ver);
                }
                None => {
                    if owner_state_floors.len() >= crate::store::MAX_WRITER_FLOOR_ENTRIES {
                        return Err(Error::Malformed("owner state version floor table full"));
                    }
                    owner_state_floors.insert(key, ver);
                }
            }
        }
        b.mailbox
            .replace_owner_state_version_floors(&owner_state_floors);
        Ok(Self {
            did: did.to_owned(),
            device,
            transport,
            b,
            state_sink: None,
            shares: None,
            staged_recovery_shares: BTreeMap::new(),
            pending_directory_publication: None,
            epochs,
            mailbox_keys_cache: HashMap::new(),
            latest,
            own_latest: None,
            own_attester_checked: false,
            heads: HashMap::new(),
            revoked: BTreeSet::new(),
            pending_revocations: BTreeMap::new(),
            last_unanchored_rotation: None,
            verified: (latest, BTreeSet::new()),
            pins: BTreeMap::new(),
            meks: BTreeMap::new(),
            receipt_trust: BTreeMap::new(),
            receipt_key_bindings: BTreeMap::new(),
            member_device_bindings: BTreeMap::new(),
            writer_floors,
            owner_state_floors,
            circle_cas_versions: HashMap::new(),
            outbox: BTreeMap::new(),
            outbox_rosters: BTreeMap::new(),
            owner_outbox: BTreeMap::new(),
            flush_cache: send::FlushDirectoryCache::default(),
            vault_key_table: None,
            vault_key_table_epoch: None,
            vault_key_table_checked_up_to: None,
        })
    }

    /// Attach a durable [`StateSink`] so every exportable security-state
    /// mutation is persisted immediately (`[CB-30]`).
    pub fn set_state_sink(&mut self, sink: Box<dyn StateSink>) {
        self.state_sink = Some(sink);
    }

    /// Builder variant of [`set_state_sink`](Self::set_state_sink).
    pub fn with_state_sink(mut self, sink: Box<dyn StateSink>) -> Self {
        self.state_sink = Some(sink);
        self
    }

    pub(super) fn checkpoint_state(&self) -> Result<()> {
        if let Some(ref sink) = self.state_sink {
            let exported = self.export_state()?;
            sink.save_state(&exported)?;
        }
        Ok(())
    }

    pub(super) fn seed_store_writer_floors(&self) {
        self.b.mailbox.seed_writer_rev_floors(&self.writer_floors);
        self.b.threads.seed_writer_rev_floors(&self.writer_floors);
    }

    pub(super) fn replace_store_writer_floors(&self) {
        self.b
            .mailbox
            .replace_writer_rev_floors(&self.writer_floors);
        self.b
            .threads
            .replace_writer_rev_floors(&self.writer_floors);
    }

    pub(super) fn merged_writer_floors(&self) -> Result<BTreeMap<(String, String), String>> {
        let mut merged = self.writer_floors.clone();
        for source in [
            self.b.mailbox.export_writer_rev_floors(),
            self.b.threads.export_writer_rev_floors(),
        ] {
            for ((space, author), offered) in source {
                crate::store::validate_writer_rev_floor(&space, &author, &offered)?;
                let key = (
                    crate::store::canonical_writer_floor_space(&space),
                    author.clone(),
                );
                // Compare each store against the client's persisted floor before this sync so an
                // untouched sibling store's older cached rev is not misclassified as a rollback
                // against the other store's freshly advanced rev.
                if let Some(pinned) = self.writer_floors.get(&key)
                    && offered.as_str() < pinned.as_str()
                {
                    return Err(Error::WriterRollback {
                        space,
                        author,
                        pinned_rev: pinned.clone(),
                        offered_rev: offered,
                    });
                }
                match merged.get(&key) {
                    Some(existing) if offered.as_str() <= existing.as_str() => {}
                    Some(_) => {
                        merged.insert(key, offered);
                    }
                    None => {
                        if merged.len() >= crate::store::MAX_WRITER_FLOOR_ENTRIES {
                            return Err(Error::Malformed("writer revision floor table full"));
                        }
                        merged.insert(key, offered);
                    }
                }
            }
        }
        Ok(merged)
    }

    pub(super) fn sync_store_writer_floors(&mut self) -> Result<()> {
        let merged = match self.merged_writer_floors() {
            Ok(m) => m,
            Err(err) => {
                self.replace_store_writer_floors();
                return Err(err);
            }
        };
        if merged != self.writer_floors {
            let previous = core::mem::replace(&mut self.writer_floors, merged);
            self.replace_store_writer_floors();
            if let Err(err) = self.checkpoint_state() {
                self.writer_floors = previous;
                self.replace_store_writer_floors();
                return Err(err);
            }
        }
        Ok(())
    }

    pub(super) fn seed_store_owner_state_floors(&self) {
        self.b
            .mailbox
            .seed_owner_state_version_floors(&self.owner_state_floors);
    }

    pub(super) fn replace_store_owner_state_floors(&self) {
        self.b
            .mailbox
            .replace_owner_state_version_floors(&self.owner_state_floors);
    }

    pub(super) fn merged_owner_state_floors(&self) -> Result<BTreeMap<(String, String), u64>> {
        let mut merged = self.owner_state_floors.clone();
        for ((col, id), offered) in self.b.mailbox.export_owner_state_version_floors() {
            crate::store::validate_owner_state_version_floor(&col, &id, offered)?;
            let key = (col, id);
            match merged.get(&key) {
                Some(&pinned) if offered < pinned => {
                    return Err(Error::Malformed("owner state version rollback"));
                }
                Some(&pinned) if offered == pinned => {}
                Some(_) => {
                    merged.insert(key, offered);
                }
                None => {
                    if merged.len() >= crate::store::MAX_WRITER_FLOOR_ENTRIES {
                        return Err(Error::Malformed("owner state version floor table full"));
                    }
                    merged.insert(key, offered);
                }
            }
        }
        Ok(merged)
    }

    pub(super) fn sync_store_owner_state_floors(&mut self) -> Result<()> {
        let merged = match self.merged_owner_state_floors() {
            Ok(m) => m,
            Err(err) => {
                self.replace_store_owner_state_floors();
                return Err(err);
            }
        };
        if merged != self.owner_state_floors {
            let previous = core::mem::replace(&mut self.owner_state_floors, merged);
            self.replace_store_owner_state_floors();
            if let Err(err) = self.checkpoint_state() {
                self.owner_state_floors = previous;
                self.replace_store_owner_state_floors();
                return Err(err);
            }
        }
        Ok(())
    }

    /// Raise the `(collection, logical_id)` CAS version floor to `ver` after
    /// the record at that version has decrypted and authenticated. Stores only
    /// check floors on read, so an unauthenticated listing cannot pin one.
    pub(super) fn confirm_owner_state_version(
        &mut self,
        collection: &str,
        logical_id: &str,
        ver: u64,
    ) -> Result<()> {
        crate::store::validate_owner_state_version_floor(collection, logical_id, ver)?;
        let key = (collection.to_owned(), logical_id.to_owned());
        match self.owner_state_floors.get(&key) {
            Some(&pinned) if ver < pinned => {
                return Err(Error::Malformed("owner state version rollback"));
            }
            Some(&pinned) if ver == pinned => return Ok(()),
            Some(_) => {}
            None if self.owner_state_floors.len() >= crate::store::MAX_WRITER_FLOOR_ENTRIES => {
                return Err(Error::Malformed("owner state version floor table full"));
            }
            None => {}
        }
        let previous = self.owner_state_floors.insert(key.clone(), ver);
        self.replace_store_owner_state_floors();
        if let Err(err) = self.checkpoint_state() {
            match previous {
                Some(p) => self.owner_state_floors.insert(key, p),
                None => self.owner_state_floors.remove(&key),
            };
            self.replace_store_owner_state_floors();
            return Err(err);
        }
        Ok(())
    }

    /// Mailbox epoch floor for one Circle's owner state. It lives in the same
    /// persisted table as the version floors, under a name no store uses.
    fn circle_epoch_floor_key(circle_id: &str) -> (String, String) {
        (CIRCLE_EPOCH_FLOOR.to_owned(), circle_id.to_owned())
    }

    /// Refuse an owner state sealed under an older mailbox secret than the
    /// last one accepted for the same Circle: a device that was since revoked
    /// still holds that secret.
    pub(super) fn check_circle_epoch_floor(&self, circle_id: &str, epoch: u64) -> Result<()> {
        match self
            .owner_state_floors
            .get(&Self::circle_epoch_floor_key(circle_id))
        {
            Some(&floor) if epoch < floor => Err(Error::Malformed(
                "owner state sealed under a retired mailbox secret",
            )),
            _ => Ok(()),
        }
    }

    /// Raise the version and epoch floors of one Circle's owner state after it
    /// decrypted and authenticated.
    pub(super) fn confirm_circle_owner_state(
        &mut self,
        circle_id: &str,
        ver: u64,
        epoch: u64,
    ) -> Result<()> {
        self.check_circle_epoch_floor(circle_id, epoch)?;
        self.confirm_owner_state_version(CIRCLE_EPOCH_FLOOR, circle_id, epoch)?;
        self.confirm_owner_state_version(crate::records::nsid::CIRCLE_OWNER_STATE, circle_id, ver)
    }

    /// Pinned CAS version floor for `(collection, logical_id)`, if one has been observed.
    pub fn owner_state_version_floor(&self, collection: &str, logical_id: &str) -> Option<u64> {
        self.owner_state_floors
            .get(&(collection.to_owned(), logical_id.to_owned()))
            .copied()
    }

    /// Pinned commit revision floor for `(space, author)`, if one has been observed.
    pub fn writer_rev_floor(&self, space: &str, author: &str) -> Option<&str> {
        self.writer_floors
            .get(&(space.to_owned(), author.to_owned()))
            .map(String::as_str)
    }

    /// All persisted `(space, author) -> repoRev` commit revision floors.
    pub fn writer_rev_floors(&self) -> &BTreeMap<(String, String), String> {
        &self.writer_floors
    }

    /// Observe and pin a writer's repository commit revision in `space`.
    /// Fails closed with [`Error::WriterRollback`] if `rev` regresses below the
    /// previously pinned revision for `(space, author)`.
    pub fn observe_writer_rev(&mut self, space: &str, author: &str, rev: &str) -> Result<()> {
        crate::store::validate_writer_rev_floor(space, author, rev)?;
        let key = (
            crate::store::canonical_writer_floor_space(space),
            author.to_owned(),
        );
        if let Some(pinned) = self.writer_floors.get(&key) {
            if rev < pinned.as_str() {
                return Err(Error::WriterRollback {
                    space: space.to_owned(),
                    author: author.to_owned(),
                    pinned_rev: pinned.clone(),
                    offered_rev: rev.to_owned(),
                });
            }
            if rev == pinned.as_str() {
                return Ok(());
            }
        } else if self.writer_floors.len() >= crate::store::MAX_WRITER_FLOOR_ENTRIES {
            return Err(Error::Malformed("writer revision floor table full"));
        }
        let previous = self.writer_floors.insert(key.clone(), rev.to_owned());
        self.replace_store_writer_floors();
        if let Err(err) = self.checkpoint_state() {
            match previous {
                Some(old) => {
                    self.writer_floors.insert(key, old);
                }
                None => {
                    self.writer_floors.remove(&key);
                }
            }
            self.replace_store_writer_floors();
            return Err(err);
        }
        Ok(())
    }

    /// Archived epoch-scoped sequencer receipt key bindings for `thread_id` (`CB-44`).
    pub fn receipt_key_bindings(
        &self,
        thread_id: &str,
    ) -> &[labyrinth_protocol::SequencerReceiptKeyBinding] {
        self.receipt_key_bindings
            .get(thread_id)
            .map_or(&[], Vec::as_slice)
    }

    /// Archived member device key bindings for `thread_id` (`CB-44`).
    pub fn member_device_bindings(
        &self,
        thread_id: &str,
    ) -> &[labyrinth_protocol::MemberDeviceKeyBinding] {
        self.member_device_bindings
            .get(thread_id)
            .map_or(&[], Vec::as_slice)
    }

    /// Persist an epoch-scoped sequencer receipt key binding for offline `I13`
    /// verification (`CB-44`).
    pub fn register_sequencer_receipt_key_binding(
        &mut self,
        thread_id: &str,
        binding: labyrinth_protocol::SequencerReceiptKeyBinding,
    ) -> Result<()> {
        if thread_id.is_empty() {
            return Err(Error::Malformed("thread_id must be non-empty"));
        }
        binding
            .validate()
            .map_err(|_| Error::Malformed("invalid sequencer receipt key binding"))?;
        let previous = self.receipt_key_bindings.get(thread_id).cloned();
        let entry = self
            .receipt_key_bindings
            .entry(thread_id.to_owned())
            .or_default();
        if let Some(existing) = entry.iter().find(|b| {
            b.sequencer_did == binding.sequencer_did
                && b.key_id == binding.key_id
                && b.public_key_sec1 != binding.public_key_sec1
        }) {
            let _ = existing;
            return Err(Error::Conflict);
        }
        if let Some(existing) = entry.iter_mut().find(|b| {
            b.sequencer_did == binding.sequencer_did
                && b.key_id == binding.key_id
                && b.min_epoch == binding.min_epoch
        }) {
            if *existing == binding {
                return Ok(());
            }
            *existing = binding;
        } else {
            entry.push(binding);
        }
        if let Err(err) = self.checkpoint_state() {
            match previous {
                Some(prev) => {
                    self.receipt_key_bindings.insert(thread_id.to_owned(), prev);
                }
                None => {
                    self.receipt_key_bindings.remove(thread_id);
                }
            }
            return Err(err);
        }
        Ok(())
    }

    /// Close prior open sequencer receipt key binding(s) at `split_epoch - 1`
    /// and append `new_binding` starting at `split_epoch` (`CB-44` multi-DS migration).
    pub fn record_sequencer_migration(
        &mut self,
        thread_id: &str,
        mut new_binding: labyrinth_protocol::SequencerReceiptKeyBinding,
        split_epoch: u64,
    ) -> Result<()> {
        if thread_id.is_empty() {
            return Err(Error::Malformed("thread_id must be non-empty"));
        }
        if new_binding.min_epoch < split_epoch {
            new_binding.min_epoch = split_epoch;
        }
        new_binding
            .validate()
            .map_err(|_| Error::Malformed("invalid migration sequencer receipt key binding"))?;
        let previous_bindings = self.receipt_key_bindings.get(thread_id).cloned();
        let entry = self
            .receipt_key_bindings
            .entry(thread_id.to_owned())
            .or_default();
        if entry.is_empty()
            && let Some(trust) = self.receipt_trust.get(thread_id)
        {
            if split_epoch == 0 {
                self.receipt_key_bindings.remove(thread_id);
                return Err(Error::Malformed("migration split_epoch must be >= 1"));
            }
            for (key_id, cached) in &trust.keys {
                entry.push(labyrinth_protocol::SequencerReceiptKeyBinding {
                    sequencer_did: trust.authority.clone(),
                    key_id: key_id.clone(),
                    alg: "ES256".to_owned(),
                    public_key_sec1: cached.sec1.clone(),
                    min_epoch: 0,
                    max_epoch: Some(split_epoch - 1),
                    group_context_anchor: Vec::new(),
                    observed_at_ms: self.b.clock.now_ms(),
                });
            }
        }
        for prior in entry.iter_mut() {
            if prior.sequencer_did == new_binding.sequencer_did
                && prior.key_id == new_binding.key_id
            {
                if prior.public_key_sec1 != new_binding.public_key_sec1 {
                    match previous_bindings {
                        Some(prev) => {
                            self.receipt_key_bindings.insert(thread_id.to_owned(), prev);
                        }
                        None => {
                            self.receipt_key_bindings.remove(thread_id);
                        }
                    }
                    return Err(Error::Conflict);
                }
                continue;
            }
            if prior.max_epoch.is_none_or(|m| m >= split_epoch) {
                if split_epoch == 0 || prior.min_epoch >= split_epoch {
                    match previous_bindings {
                        Some(prev) => {
                            self.receipt_key_bindings.insert(thread_id.to_owned(), prev);
                        }
                        None => {
                            self.receipt_key_bindings.remove(thread_id);
                        }
                    }
                    return Err(Error::Malformed(
                        "migration split_epoch precedes prior binding min_epoch",
                    ));
                }
                prior.max_epoch = Some(split_epoch - 1);
            }
        }
        if !entry.contains(&new_binding) {
            entry.push(new_binding);
        }
        if let Err(err) = self.checkpoint_state() {
            match previous_bindings {
                Some(prev) => {
                    self.receipt_key_bindings.insert(thread_id.to_owned(), prev);
                }
                None => {
                    self.receipt_key_bindings.remove(thread_id);
                }
            }
            return Err(err);
        }
        Ok(())
    }

    /// Persist a conversation member device key binding for offline `[CB-27]`
    /// sender attestation verification (`CB-44`).
    pub fn register_member_device_binding(
        &mut self,
        thread_id: &str,
        binding: labyrinth_protocol::MemberDeviceKeyBinding,
    ) -> Result<()> {
        if thread_id.is_empty() {
            return Err(Error::Malformed("thread_id must be non-empty"));
        }
        binding
            .validate()
            .map_err(|_| Error::Malformed("invalid member device key binding"))?;
        let previous = self.member_device_bindings.get(thread_id).cloned();
        let entry = self
            .member_device_bindings
            .entry(thread_id.to_owned())
            .or_default();
        if let Some(existing) = entry.iter_mut().find(|b| {
            b.account_did == binding.account_did
                && b.device_id == binding.device_id
                && b.signing_public_key == binding.signing_public_key
                && b.joined_seq == binding.joined_seq
        }) {
            if *existing == binding {
                return Ok(());
            }
            *existing = binding;
        } else {
            entry.push(binding);
        }
        if let Err(err) = self.checkpoint_state() {
            match previous {
                Some(prev) => {
                    self.member_device_bindings
                        .insert(thread_id.to_owned(), prev);
                }
                None => {
                    self.member_device_bindings.remove(thread_id);
                }
            }
            return Err(err);
        }
        Ok(())
    }

    /// Export archived receipt and member device bindings for `thread_id`
    /// so callers can persist them inside encrypted mailbox metadata (`CB-44`).
    pub fn export_thread_bindings(&self, thread_id: &str) -> ThreadBindings {
        ThreadBindings {
            thread_id: thread_id.to_owned(),
            receipt_key_bindings: self
                .receipt_key_bindings
                .get(thread_id)
                .cloned()
                .unwrap_or_default(),
            member_device_bindings: self
                .member_device_bindings
                .get(thread_id)
                .cloned()
                .unwrap_or_default(),
        }
    }

    /// Import archived receipt and member device bindings (e.g. restored from
    /// encrypted mailbox metadata) and checkpoint state (`CB-44`).
    pub fn import_thread_bindings(&mut self, bindings: ThreadBindings) -> Result<()> {
        if bindings.thread_id.is_empty() {
            return Err(Error::Malformed("thread_id must be non-empty"));
        }
        for b in &bindings.receipt_key_bindings {
            b.validate()
                .map_err(|_| Error::Malformed("invalid imported receipt key binding"))?;
        }
        for b in &bindings.member_device_bindings {
            b.validate()
                .map_err(|_| Error::Malformed("invalid imported member device binding"))?;
        }
        let thread_id = bindings.thread_id;
        let prev_receipts = self.receipt_key_bindings.get(&thread_id).cloned();
        let prev_devices = self.member_device_bindings.get(&thread_id).cloned();

        if !bindings.receipt_key_bindings.is_empty() {
            let entry = self
                .receipt_key_bindings
                .entry(thread_id.clone())
                .or_default();
            for b in bindings.receipt_key_bindings {
                if entry.iter().any(|existing| {
                    existing.sequencer_did == b.sequencer_did
                        && existing.key_id == b.key_id
                        && existing.public_key_sec1 != b.public_key_sec1
                }) {
                    match prev_receipts {
                        Some(prev) => {
                            self.receipt_key_bindings.insert(thread_id.clone(), prev);
                        }
                        None => {
                            self.receipt_key_bindings.remove(&thread_id);
                        }
                    }
                    return Err(Error::Conflict);
                }
                if !entry.contains(&b) {
                    entry.push(b);
                }
            }
        }
        if !bindings.member_device_bindings.is_empty() {
            let entry = self
                .member_device_bindings
                .entry(thread_id.clone())
                .or_default();
            for b in bindings.member_device_bindings {
                if let Some(existing) = entry.iter_mut().find(|existing| {
                    existing.account_did == b.account_did
                        && existing.device_id == b.device_id
                        && existing.signing_public_key == b.signing_public_key
                        && existing.joined_seq == b.joined_seq
                }) {
                    if b.removed_seq.is_some() {
                        existing.removed_seq = match (existing.removed_seq, b.removed_seq) {
                            (Some(a), Some(r)) => Some(a.min(r)),
                            (None, r) | (r, None) => r,
                        };
                    }
                } else {
                    entry.push(b);
                }
            }
        }
        if let Err(err) = self.checkpoint_state() {
            match prev_receipts {
                Some(prev) => {
                    self.receipt_key_bindings.insert(thread_id.clone(), prev);
                }
                None => {
                    self.receipt_key_bindings.remove(&thread_id);
                }
            }
            match prev_devices {
                Some(prev) => {
                    self.member_device_bindings.insert(thread_id, prev);
                }
                None => {
                    self.member_device_bindings.remove(&thread_id);
                }
            }
            return Err(err);
        }
        Ok(())
    }

    pub(super) async fn receipt_required(&self, thread_id: &str) -> Result<bool> {
        if self.receipt_trust.contains_key(thread_id)
            || self
                .receipt_key_bindings
                .get(thread_id)
                .is_some_and(|b| !b.is_empty())
        {
            return Ok(true);
        }
        Ok(self
            .b
            .directory
            .sequencer_receipt_key(thread_id)
            .await?
            .is_some())
    }

    /// Verify the exact receipt method and durably pin its bytes before the
    /// caller accepts or archives the record.
    pub(super) async fn verify_and_remember_receipt(
        &mut self,
        thread_id: &str,
        receipt: &labyrinth_protocol::SignedSequencerReceipt,
    ) -> Result<()> {
        if receipt.payload.conversation_id != thread_id {
            return Err(Error::ReceiptCommitmentMismatch);
        }
        let authority = receipt.payload.sequencer_did.as_str();
        let receipt_epoch = receipt.payload.epoch;
        let mut binding_authorizes_authority_at_epoch = false;
        if let Some(bindings) = self.receipt_key_bindings.get(thread_id) {
            let covering: Vec<_> = bindings
                .iter()
                .filter(|b| b.covers_epoch(receipt_epoch))
                .collect();
            if !covering.is_empty() {
                if covering
                    .iter()
                    .any(|b| b.sequencer_did == authority && b.key_id == receipt.key_id)
                {
                    return labyrinth_protocol::verify_receipt_with_bindings(bindings, receipt)
                        .map(|_| ())
                        .map_err(|_| Error::ReceiptCommitmentMismatch);
                }
                if !covering.iter().any(|b| b.sequencer_did == authority) {
                    return Err(Error::ReceiptCommitmentMismatch);
                }
                binding_authorizes_authority_at_epoch = true;
            }
        }
        if let Some(trust) = self.receipt_trust.get(thread_id) {
            if !binding_authorizes_authority_at_epoch && trust.authority != authority {
                return Err(Error::ReceiptCommitmentMismatch);
            }
            if let Some(cached) = trust.keys.get(&receipt.key_id) {
                return labyrinth_protocol::verify_sequencer_receipt(
                    &cached.verifying_key,
                    authority,
                    receipt,
                )
                .map_err(|_| Error::ReceiptCommitmentMismatch);
            }
        }
        let key = self
            .b
            .directory
            .sequencer_receipt_key_by_id(thread_id, authority, &receipt.key_id)
            .await?
            .filter(|key| key.did == authority)
            .ok_or(Error::ReceiptCommitmentMismatch)?;
        let verifying_key = p256::ecdsa::VerifyingKey::from_sec1_bytes(&key.public_key_sec1)
            .map_err(|_| Error::ReceiptCommitmentMismatch)?;
        labyrinth_protocol::verify_sequencer_receipt(&verifying_key, authority, receipt)
            .map_err(|_| Error::ReceiptCommitmentMismatch)?;

        let created = !self.receipt_trust.contains_key(thread_id);
        self.receipt_trust
            .entry(thread_id.to_owned())
            .or_insert_with(|| ReceiptTrust {
                authority: authority.to_owned(),
                keys: BTreeMap::new(),
            })
            .keys
            .insert(
                receipt.key_id.clone(),
                CachedReceiptKey {
                    sec1: key.public_key_sec1,
                    verifying_key,
                },
            );
        if let Err(error) = self.checkpoint_state() {
            if created {
                self.receipt_trust.remove(thread_id);
            } else if let Some(trust) = self.receipt_trust.get_mut(thread_id) {
                trust.keys.remove(&receipt.key_id);
            }
            return Err(error);
        }
        Ok(())
    }

    /// Epoch whose PDS + directory publication is durably pending.
    pub fn pending_directory_epoch(&self) -> Option<u64> {
        self.pending_directory_publication
    }

    /// The account DID.
    pub fn did(&self) -> &str {
        &self.did
    }

    /// This device's public record.
    pub fn device_public(&self) -> &DevicePublic {
        self.device.public()
    }

    /// This device's chat transport key ([CB-3]).
    pub fn transport_public_key(&self) -> [u8; 32] {
        self.transport.transport_public_key()
    }

    /// Sequence number of the newest epoch this device has reached.
    pub fn latest_epoch(&self) -> u64 {
        self.latest
    }

    /// Returns `true` iff this device currently holds epoch `seq`'s root key in
    /// local memory (and thus in [`export_state`](Self::export_state)).
    pub fn has_epoch_root(&self, seq: u64) -> bool {
        self.epochs.contains_key(&seq)
    }

    /// Ascending list of epoch sequence numbers whose root keys are currently
    /// cached in local memory.
    pub fn cached_epoch_seqs(&self) -> Vec<u64> {
        self.epochs.keys().copied().collect()
    }

    /// Cached Conversation Space MEKs for `thread_id` (useful for ingesting
    /// surviving MEKs into a [`VaultKeyTable`] before an explicit Hard Shred).
    pub fn cached_meks(&self, thread_id: &str) -> &[Mek] {
        self.meks.get(thread_id).map_or(&[], Vec::as_slice)
    }

    /// Currently loaded [`VaultKeyTable`], if any.
    pub fn vault_key_table(&self) -> Option<&VaultKeyTable> {
        self.vault_key_table.as_ref()
    }

    /// Attach or replace the client's local [`VaultKeyTable`] (e.g. before an
    /// explicit Hard Shred Compaction Cut while archiving GGM `ownerBatch` items).
    pub fn set_vault_key_table(&mut self, table: VaultKeyTable) {
        self.vault_key_table = Some(table);
        self.vault_key_table_epoch = None;
        self.vault_key_table_checked_up_to = None;
    }

    /// Ensure `self.vault_key_table` reflects the most recent Hard Shred
    /// Compaction Cut epoch at or below `self.latest`.
    pub(super) async fn ensure_vault_key_table(&mut self) -> Result<()> {
        if self.vault_key_table_checked_up_to == Some(self.latest) {
            return Ok(());
        }
        let mut seq = self.latest;
        loop {
            let (_, record) = self.epoch_record(seq).await?;
            if record.is_hard_shred_boundary() {
                if self.vault_key_table_epoch != Some(seq)
                    && let Some(ref blob) = record.compacted_key_table
                {
                    let secret = self.epoch_secret(seq).await?;
                    let table = VaultKeyTable::open(
                        blob,
                        secret.root(),
                        &self.did,
                        seq,
                        &record.public.head,
                    )?;
                    let expected_prev = seq
                        .checked_sub(1)
                        .ok_or(Error::Malformed("epoch 0 has no predecessor"))?;
                    if table.compacted_through_epoch != Some(expected_prev) {
                        return Err(Error::Malformed("compaction cut epoch mismatch"));
                    }
                    self.vault_key_table = Some(table);
                    self.vault_key_table_epoch = Some(seq);
                }
                self.vault_key_table_checked_up_to = Some(self.latest);
                return Ok(());
            }
            if record.public.is_genesis() || seq == 0 {
                self.vault_key_table_checked_up_to = Some(self.latest);
                return Ok(());
            }
            // Walk back only while we can still reach predecessors.
            if self.epoch_secret(seq - 1).await.is_err() {
                self.vault_key_table_checked_up_to = Some(self.latest);
                return Ok(());
            }
            seq -= 1;
        }
    }

    /// Load and authenticate the active [`VaultKeyTable`] from the most recent
    /// Hard Shred Compaction Cut epoch (if any), returning a clone.
    pub async fn load_vault_key_table(&mut self) -> Result<Option<VaultKeyTable>> {
        self.ensure_vault_key_table().await?;
        Ok(self.vault_key_table.clone())
    }

    /// The published data of the newest epoch this device has reached:
    /// the copy verified when the device reached it ([CB-43]), not a fresh
    /// read from the mailbox.
    pub fn latest_public(&self) -> Result<EpochPublic> {
        self.own_latest
            .as_ref()
            .filter(|p| p.seq == self.latest)
            .cloned()
            .ok_or(Error::NotFound("verified latest epoch record"))
    }

    /// Mailbox key pairs for epoch `seq`, walking back-links for older
    /// epochs. Errors when `seq` is unknown.
    ///
    /// The result holds secret keys: use it only inside the process, and
    /// never serialize it or pass it across an FFI boundary.
    pub async fn mailbox_keys_for(&mut self, seq: u64) -> Result<MailboxKeys> {
        Ok(self.my_keys(seq).await?.1)
    }

    /// `(seq, epoch head, keys)` for up to `max_epochs` recent epochs ending
    /// at [`latest_epoch`](Self::latest_epoch), newest first.
    ///
    /// The keys are secret: use them only inside the process, and never
    /// serialize them or pass them across an FFI boundary.
    pub async fn recent_mailbox_keys(
        &mut self,
        max_epochs: usize,
    ) -> Result<Vec<(u64, [u8; 32], MailboxKeys)>> {
        if max_epochs == 0 {
            return Ok(Vec::new());
        }
        let latest = self.latest;
        let count = max_epochs.min((latest as usize).saturating_add(1));
        let mut out = Vec::with_capacity(count);
        for offset in 0..count {
            let seq = latest - (offset as u64);
            let keys = self.mailbox_keys_for(seq).await?;
            let (_, record) = self.epoch_record(seq).await?;
            let stop = record.public.is_genesis() || record.is_hard_shred_boundary();
            out.push((seq, record.public.head, keys));
            // A chain restarted after a purge ("Start fresh") or cut by an
            // explicit Hard Shred has no recoverable root below this epoch.
            if stop {
                break;
            }
        }
        Ok(out)
    }

    /// `(seq, epoch head, keys)` for the latest epoch and, when one exists,
    /// the epoch before it. The head is the published
    /// [`EpochPublic::head`] of that epoch, for building associated data.
    ///
    /// The keys are secret: use them only inside the process, and never
    /// serialize them or pass them across an FFI boundary.
    pub async fn current_and_previous_mailbox_keys(
        &mut self,
    ) -> Result<Vec<(u64, [u8; 32], MailboxKeys)>> {
        self.recent_mailbox_keys(2).await
    }

    /// Verifies my record for epoch `latest` in full ([`epochs::verified_own`])
    /// and keeps it as the copy [`latest_public`](Self::latest_public)
    /// returns. When that copy is already held, only finishes a deferred
    /// attester check.
    async fn adopt_latest(&mut self) -> Result<()> {
        if self
            .own_latest
            .as_ref()
            .is_some_and(|p| p.seq == self.latest)
        {
            if !self.own_attester_checked {
                let public = self.latest_public()?;
                epochs::check_own_attester(self.b.directory.as_ref(), &self.did, &public).await?;
                self.own_attester_checked = true;
            }
            return Ok(());
        }
        let secret = self.epoch_secret(self.latest).await?;
        let public = epochs::verified_own(
            self.b.mailbox.as_ref(),
            self.b.directory.as_ref(),
            &self.did,
            &secret,
        )
        .await?;
        self.adopted(public);
        Ok(())
    }

    /// Keeps `public`, fully verified or made here, as my newest epoch.
    fn adopted(&mut self, public: EpochPublic) {
        self.own_latest = Some(public);
        self.own_attester_checked = true;
    }

    pub(super) fn all_revoked_keys(&self) -> BTreeSet<[u8; 32]> {
        self.revoked
            .iter()
            .copied()
            .chain(self.pending_revocations.keys().copied())
            .collect()
    }

    /// [`latest_public`](Self::latest_public) after finishing a deferred
    /// attester check: the copy that goes into a roster.
    async fn own_latest_checked(&mut self) -> Result<EpochPublic> {
        self.sync_epochs().await?;
        self.adopt_latest().await?;
        self.latest_public()
    }

    /// [`latest_public`](Self::latest_public) for archiving and roster
    /// resolution: permits uncommitted pending revocations only at or below
    /// their local decision epoch while rejecting any re-admission or any
    /// previously committed revocation.
    pub(super) async fn own_latest_for_archive(&mut self) -> Result<EpochPublic> {
        self.sync_epochs_for_archive().await?;
        self.adopt_latest().await?;
        self.latest_public()
    }

    fn now(&self) -> String {
        datetime_from_ms(self.b.clock.now_ms())
    }

    /// Verifies `epoch` for `did` and checks [CB-18]: its attestation key is
    /// one of the DID's chat devices that may vouch at `at` — a current one
    /// for [`VouchAt::Current`], otherwise one not yet revoked when the
    /// record that carries the epoch was written ([CB-27]).
    async fn check_attested(&self, did: &str, epoch: &EpochPublic, at: VouchAt) -> Result<()> {
        epoch.verify(did, None)?;
        let keys = self.transport_keys(did, None, at).await?;
        if keys.contains(&epoch.attestation.transport_public_key) {
            Ok(())
        } else {
            Err(Error::Unattested)
        }
    }

    /// Verifies `epoch` for `did` and checks that its attestation key belongs
    /// to a historically verified chat device (`Active` or `Revoked`, never
    /// `PendingApproval`, `Unattested`, or an unknown key). Used only for the
    /// genesis of a multi-epoch chain whose latest epoch is separately
    /// attested under [`VouchAt::Current`].
    pub(super) async fn check_attested_by_verified_device(
        &self,
        did: &str,
        epoch: &EpochPublic,
    ) -> Result<()> {
        epoch.verify(did, None)?;
        let keys = self.b.directory.device_transport_keys(did).await?;
        if keys
            .iter()
            .any(|k| k.is_verified_device() && k.key == epoch.attestation.transport_public_key)
        {
            Ok(())
        } else {
            Err(Error::Unattested)
        }
    }

    /// `did`'s chat transport keys that may vouch for a record written at
    /// `at` ([CB-27]). With `thread` set and a server stamp, the key must
    /// also have had a leaf in that conversation at the stamp's chat seq
    /// (when the directory reports the conversation's leaves).
    async fn transport_keys(
        &self,
        did: &str,
        thread: Option<&str>,
        at: VouchAt,
    ) -> Result<Vec<[u8; 32]>> {
        let keys = self.b.directory.device_transport_keys(did).await?;
        match (thread, at) {
            (Some(t), VouchAt::Server(o)) => {
                let leaves = self.b.directory.member_device_keys(t, did).await?;
                Ok(keys_valid_for(&keys, leaves.as_deref(), VouchAt::Server(o)))
            }
            (Some(t), VouchAt::Current) => {
                let leaves = self.b.directory.member_device_keys(t, did).await?;
                Ok(keys_valid_for(&keys, leaves.as_deref(), VouchAt::Current))
            }
            (Some(t), VouchAt::SenderClaim(claim_ms)) => {
                let leaves = self.b.directory.member_device_keys(t, did).await?;
                let filtered: Vec<_> = match leaves {
                    Some(ref l) => keys
                        .into_iter()
                        .filter(|k| {
                            l.iter()
                                .any(|m| m.key == k.key && m.removed_chat_seq.is_none())
                        })
                        .collect(),
                    None => keys,
                };
                Ok(keys_valid_for(
                    &filtered,
                    None,
                    VouchAt::SenderClaim(claim_ms),
                ))
            }
            (None, VouchAt::Server(mut o)) => {
                o.chat_seq = None;
                Ok(keys_valid_for(&keys, None, VouchAt::Server(o)))
            }
            (None, other) => Ok(keys_valid_for(&keys, None, other)),
        }
    }

    /// Verifies `epoch` for `did` and checks [CB-18] against a pre-fetched
    /// `device_transport_keys` list for [`VouchAt::Current`].
    pub(super) fn verify_attested_current(
        did: &str,
        epoch: &EpochPublic,
        keys: &[ChatDeviceKey],
    ) -> Result<()> {
        epoch.verify(did, None)?;
        let valid = keys_valid_for(keys, None, VouchAt::Current);
        if valid.contains(&epoch.attestation.transport_public_key) {
            Ok(())
        } else {
            Err(Error::Unattested)
        }
    }

    /// [`verify_attested_current`](Self::verify_attested_current) against the
    /// DID's *current* chat devices, then the [CB-29] pin: the epoch a MEK is
    /// about to be addressed to.
    pub(super) async fn accept_for_addressing_with_keys(
        &mut self,
        did: &str,
        epoch: &EpochPublic,
        keys: &[ChatDeviceKey],
    ) -> Result<()> {
        Self::verify_attested_current(did, epoch, keys)?;
        self.pin_peer(did, epoch).await
    }

    /// My epoch `seq` (backward-chained if needed) and its mailbox keys.
    async fn my_keys(&mut self, seq: u64) -> Result<(EpochSecret, crate::mailbox::MailboxKeys)> {
        let e = self.epoch_secret(seq).await?;
        let root_digest = crate::encoding::sha256(e.root());
        if let Some((cached_digest, cached_keys)) = self.mailbox_keys_cache.get(&seq)
            && *cached_digest == root_digest
        {
            return Ok((e, cached_keys.clone()));
        }
        let keys = e.mailbox_keys();
        self.mailbox_keys_cache
            .insert(seq, (root_digest, keys.clone()));
        Ok((e, keys))
    }
}
