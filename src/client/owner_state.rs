//! Encrypted account-private state records in the personal OwnerMailbox Space:
//!
//! - [`ReadState`] (`blue.catbird.partridge.readState`, `rkey = <conversationId>`):
//!   monotonic `MAX(readThroughSeq)` read-watermark CRDT across sibling devices.
//! - [`CircleOwnerState`] (`blue.catbird.partridge.circleOwnerState`, `rkey = <circleId>`):
//!   the owner-approved member list and key-version bookkeeping of one Circle.
//!   Its contents and rules are in [`super::circle_roster`], its operations in
//!   [`super::circle_ops`]; this module seals, opens and stores it.
//!
//! Plaintexts are JSON-encoded, PADMÉ-padded ([`crate::padding`]), and sealed
//! with [`crate::aead::Suite::DndkGcm`] under domain-separated keys derived
//! from the personal mailbox [`crate::epoch::EpochSecret::root`], with AAD
//! binding `(accountDid, collectionNsid, rkey, epochSeq)`.

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::Labyrinth;
use super::circle_ops::VerifiedOwnerState;
use super::circle_roster::CircleOwnerState;
use crate::aead::{self, Suite};
use crate::channel_archive::keyring::{
    ChannelKeyringChunk, ChannelKeyringEntry, channel_keyring_rkey, merge_channel_keyring_entries,
    open_channel_keyring_chunk, parse_channel_keyring_rkey, seal_channel_keyring_chunk,
    shard_channel_keyring_entries,
};
use crate::encoding::{kdf32, minos_salt, random};
use crate::epoch::EpochKeys as _;
use crate::padding::{pad, unpad};
use crate::records::{
    ChannelKeyringRecord, CircleOwnerStateRecord, ReadStateRecord, ms_from_datetime, nsid,
};
use crate::{Error, Result};

const READ_STATE_KDF_LABEL: &[u8] = b"catbird.labyrinth.read_state.v1\0";
const CIRCLE_OWNER_STATE_KDF_LABEL: &[u8] = b"catbird.labyrinth.circle_owner_state.v1\0";
const OWNER_STATE_AAD_PREFIX_LEGACY_V1: &[u8] = b"catbird.labyrinth.owner_state_aad.v1\0";
const OWNER_STATE_AAD_PREFIX_V2: &[u8] = b"catbird.labyrinth.owner_state_aad.v2\0";

/// Maximum optimistic CAS retry attempts for `readState` and `circleOwnerState`
/// updates under multi-device write contention.
pub(super) const CAS_MAX_ATTEMPTS: usize = 6;

/// Decrypted payload of `blue.catbird.partridge.readState` (`rkey = conversationId`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReadState {
    pub conversation_id: String,
    pub read_through_seq: u64,
    pub updated_at: String,
}

impl ReadState {
    /// Construct and validate a [`ReadState`].
    pub fn new(
        conversation_id: impl Into<String>,
        read_through_seq: u64,
        updated_at: String,
    ) -> Result<Self> {
        let state = Self {
            conversation_id: conversation_id.into(),
            read_through_seq,
            updated_at,
        };
        state.validate()?;
        Ok(state)
    }

    /// Validate structural invariants.
    pub fn validate(&self) -> Result<()> {
        if self.conversation_id.is_empty() || self.conversation_id.len() > 256 {
            return Err(Error::Malformed("readState conversationId length"));
        }
        let _ = ms_from_datetime(&self.updated_at)?;
        Ok(())
    }

    /// Commutative, associative, idempotent `MAX(readThroughSeq)` CRDT merge.
    pub fn merge(&self, other: &Self) -> Result<Self> {
        self.validate()?;
        other.validate()?;
        if self.conversation_id != other.conversation_id {
            return Err(Error::Malformed("readState conversationId mismatch"));
        }
        Ok(Self {
            conversation_id: self.conversation_id.clone(),
            read_through_seq: self.read_through_seq.max(other.read_through_seq),
            updated_at: newer_datetime(&self.updated_at, &other.updated_at)?,
        })
    }
}

/// Lenient read of a Space URI stored during the alpha: old-form `at://{did}/space/{rest}` ->
/// `at:space/{did}/{rest}`; `None` for anything else. Never for request input.
/// TODO: remove before beta.
pub fn from_legacy_space_uri(raw: &str) -> Option<String> {
    let rest = raw.strip_prefix("at://")?;
    let (authority, tail) = rest.split_once('/')?;
    let tail = tail.strip_prefix("space/")?;
    if !authority.starts_with("did:") || tail.is_empty() {
        return None;
    }
    Some(format!("at:space/{authority}/{tail}"))
}

/// A stored `spaceUri` in the current form (old-form Space URIs rewritten, others unchanged).
/// TODO: remove before beta.
pub(super) fn normalize_space_uri(raw: &str) -> String {
    from_legacy_space_uri(raw).unwrap_or_else(|| raw.to_owned())
}

pub(super) fn newer_datetime(a: &str, b: &str) -> Result<String> {
    let a_ms = ms_from_datetime(a)?;
    let b_ms = ms_from_datetime(b)?;
    if (b_ms, b) > (a_ms, a) {
        Ok(b.to_owned())
    } else {
        Ok(a.to_owned())
    }
}

fn derive_owner_state_key(label: &[u8], root: &[u8; 32], epoch_seq: u64) -> Zeroizing<[u8; 32]> {
    let mut info = Vec::with_capacity(label.len() + 8);
    info.extend_from_slice(label);
    info.extend_from_slice(&epoch_seq.to_be_bytes());
    Zeroizing::new(kdf32(root, Some(&minos_salt()), &info))
}

fn owner_state_aad_legacy_v1(did: &str, collection: &str, rkey: &str, epoch_seq: u64) -> Vec<u8> {
    let mut aad = Vec::with_capacity(
        OWNER_STATE_AAD_PREFIX_LEGACY_V1.len()
            + 4
            + did.len()
            + 4
            + collection.len()
            + 4
            + rkey.len()
            + 8,
    );
    aad.extend_from_slice(OWNER_STATE_AAD_PREFIX_LEGACY_V1);
    for part in [did.as_bytes(), collection.as_bytes(), rkey.as_bytes()] {
        let len = u32::try_from(part.len()).expect("owner state identifier fits in u32");
        aad.extend_from_slice(&len.to_be_bytes());
        aad.extend_from_slice(part);
    }
    aad.extend_from_slice(&epoch_seq.to_be_bytes());
    aad
}

fn owner_state_aad(
    did: &str,
    collection: &str,
    rkey: &str,
    epoch_seq: u64,
    cas_version: u64,
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(
        OWNER_STATE_AAD_PREFIX_V2.len()
            + 4
            + did.len()
            + 4
            + collection.len()
            + 4
            + rkey.len()
            + 16,
    );
    aad.extend_from_slice(OWNER_STATE_AAD_PREFIX_V2);
    for part in [did.as_bytes(), collection.as_bytes(), rkey.as_bytes()] {
        let len = u32::try_from(part.len()).expect("owner state identifier fits in u32");
        aad.extend_from_slice(&len.to_be_bytes());
        aad.extend_from_slice(part);
    }
    aad.extend_from_slice(&epoch_seq.to_be_bytes());
    aad.extend_from_slice(&cas_version.to_be_bytes());
    aad
}

#[allow(clippy::too_many_arguments)]
fn seal_json<T: Serialize>(
    label: &[u8],
    root: &[u8; 32],
    did: &str,
    collection: &str,
    rkey: &str,
    epoch_seq: u64,
    cas_version: u64,
    value: &T,
) -> Result<Vec<u8>> {
    let json = Zeroizing::new(
        serde_json::to_vec(value).map_err(|_| Error::Malformed("owner state JSON encode"))?,
    );
    let padded = Zeroizing::new(pad(&json));
    let key = derive_owner_state_key(label, root, epoch_seq);
    let aad = owner_state_aad(did, collection, rkey, epoch_seq, cas_version);
    aead::seal(&key, &aad, &padded)
}

#[allow(clippy::too_many_arguments)]
fn open_plain(
    label: &[u8],
    root: &[u8; 32],
    did: &str,
    collection: &str,
    rkey: &str,
    epoch_seq: u64,
    cas_version: u64,
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    let key = derive_owner_state_key(label, root, epoch_seq);
    let aad = owner_state_aad(did, collection, rkey, epoch_seq, cas_version);
    let padded = match aead::decrypt_suite(Suite::DndkGcm, &key, &aad, ciphertext) {
        Ok(plain) => Zeroizing::new(plain),
        Err(err) if cas_version == 0 => {
            let legacy_aad = owner_state_aad_legacy_v1(did, collection, rkey, epoch_seq);
            Zeroizing::new(
                aead::decrypt_suite(Suite::DndkGcm, &key, &legacy_aad, ciphertext)
                    .map_err(|_| err)?,
            )
        }
        Err(err) => return Err(err),
    };
    Ok(Zeroizing::new(unpad(&padded)?))
}

#[allow(clippy::too_many_arguments)]
fn open_json<T: for<'de> Deserialize<'de>>(
    label: &[u8],
    root: &[u8; 32],
    did: &str,
    collection: &str,
    rkey: &str,
    epoch_seq: u64,
    cas_version: u64,
    ciphertext: &[u8],
) -> Result<T> {
    let json = open_plain(
        label,
        root,
        did,
        collection,
        rkey,
        epoch_seq,
        cas_version,
        ciphertext,
    )?;
    serde_json::from_slice(&json).map_err(|_| Error::Malformed("owner state JSON decode"))
}

pub(super) fn conflict_backoff_jitter() {
    let mut jitter = [0u8; 1];
    let _ = random(&mut jitter);
    #[cfg(not(target_arch = "wasm32"))]
    {
        let delay_ms = 1 + u64::from(jitter[0] & 0x07);
        std::thread::sleep(std::time::Duration::from_millis(delay_ms));
    }
}

impl Labyrinth {
    async fn root_for_owner_state_epoch(&mut self, epoch_seq: u64) -> Result<[u8; 32]> {
        if epoch_seq > self.latest {
            self.sync_epochs_for_archive().await?;
        }
        let secret = self.epoch_secret(epoch_seq).await?;
        Ok(*secret.root())
    }

    async fn decrypt_read_state(
        &mut self,
        rkey: &str,
        record: &ReadStateRecord,
        cas_version: u64,
    ) -> Result<ReadState> {
        record.check()?;
        let root = self.root_for_owner_state_epoch(record.epoch).await?;
        let did = self.did.clone();
        let state: ReadState = open_json(
            READ_STATE_KDF_LABEL,
            &root,
            &did,
            nsid::READ_STATE,
            rkey,
            record.epoch,
            cas_version,
            &record.ciphertext.0,
        )?;
        state.validate()?;
        if state.conversation_id != rkey {
            return Err(Error::Malformed("readState rkey mismatch"));
        }
        self.confirm_owner_state_version(nsid::READ_STATE, rkey, cas_version)?;
        Ok(state)
    }

    async fn encrypt_read_state(
        &mut self,
        state: &ReadState,
        cas_version: u64,
    ) -> Result<ReadStateRecord> {
        state.validate()?;
        self.sync_epochs_for_archive().await?;
        let epoch_seq = self.latest;
        let root = *self.epoch_secret(epoch_seq).await?.root();
        let ct = seal_json(
            READ_STATE_KDF_LABEL,
            &root,
            &self.did,
            nsid::READ_STATE,
            &state.conversation_id,
            epoch_seq,
            cas_version,
            state,
        )?;
        ReadStateRecord::new(ct, epoch_seq, state.updated_at.clone())
    }

    async fn decrypt_circle_owner_state(
        &mut self,
        rkey: &str,
        record: &CircleOwnerStateRecord,
        cas_version: u64,
    ) -> Result<CircleOwnerState> {
        record.check()?;
        self.check_circle_epoch_floor(rkey, record.epoch)?;
        let root = self.root_for_owner_state_epoch(record.epoch).await?;
        let did = self.did.clone();
        let json = open_plain(
            CIRCLE_OWNER_STATE_KDF_LABEL,
            &root,
            &did,
            nsid::CIRCLE_OWNER_STATE,
            rkey,
            record.epoch,
            cas_version,
            &record.ciphertext.0,
        )?;
        let state = CircleOwnerState::from_payload(&json)?;
        state.validate()?;
        if state.circle_id != rkey {
            return Err(Error::Malformed("circleOwnerState rkey mismatch"));
        }
        self.confirm_circle_owner_state(rkey, cas_version, record.epoch)?;
        Ok(state)
    }

    async fn encrypt_circle_owner_state(
        &mut self,
        state: &CircleOwnerState,
        cas_version: u64,
    ) -> Result<CircleOwnerStateRecord> {
        state.validate()?;
        self.sync_epochs_for_archive().await?;
        let epoch_seq = self.latest;
        let root = *self.epoch_secret(epoch_seq).await?.root();
        let ct = seal_json(
            CIRCLE_OWNER_STATE_KDF_LABEL,
            &root,
            &self.did,
            nsid::CIRCLE_OWNER_STATE,
            &state.circle_id,
            epoch_seq,
            cas_version,
            state,
        )?;
        CircleOwnerStateRecord::new(ct, epoch_seq, state.updated_at.clone())
    }

    /// Fetch and decrypt `blue.catbird.partridge.readState/<conversation_id>`,
    /// across any current or historical mailbox epoch.
    pub async fn get_read_state(&mut self, conversation_id: &str) -> Result<Option<ReadState>> {
        if conversation_id.is_empty() || conversation_id.len() > 256 {
            return Err(Error::Malformed("readState conversationId length"));
        }
        self.seed_store_writer_floors();
        self.seed_store_owner_state_floors();
        let fetched = self
            .b
            .mailbox
            .get_read_state_versioned(conversation_id)
            .await?;
        self.sync_store_writer_floors()?;
        self.sync_store_owner_state_floors()?;
        let Some((record, _cid, cas_version)) = fetched else {
            return Ok(None);
        };
        self.decrypt_read_state(conversation_id, &record, cas_version)
            .await
            .map(Some)
    }

    /// Advance `blue.catbird.partridge.readState/<conversation_id>` monotonically
    /// via optimistic CAS (`MAX(readThroughSeq)` CRDT), retrying bounded jittered
    /// merges on [`Error::Conflict`].
    pub async fn advance_read_state(
        &mut self,
        conversation_id: &str,
        read_through_seq: u64,
    ) -> Result<ReadState> {
        if conversation_id.is_empty() || conversation_id.len() > 256 {
            return Err(Error::Malformed("readState conversationId length"));
        }
        let mut candidate = ReadState::new(conversation_id, read_through_seq, self.now())?;
        for attempt in 0..CAS_MAX_ATTEMPTS {
            self.seed_store_writer_floors();
            self.seed_store_owner_state_floors();
            let current = self
                .b
                .mailbox
                .get_read_state_versioned(conversation_id)
                .await?;
            self.sync_store_writer_floors()?;
            self.sync_store_owner_state_floors()?;

            let (expected_cid, next_cas_version) = match current {
                Some((record, cid, cur_ver)) => {
                    let existing = self
                        .decrypt_read_state(conversation_id, &record, cur_ver)
                        .await?;
                    if existing.read_through_seq >= candidate.read_through_seq {
                        return Ok(existing);
                    }
                    candidate = existing.merge(&candidate)?;
                    let next_ver = cur_ver
                        .checked_add(1)
                        .ok_or_else(|| Error::Backend("cas version overflow".into()))?;
                    (cid, next_ver)
                }
                None => (None, 1),
            };

            let record = self
                .encrypt_read_state(&candidate, next_cas_version)
                .await?;
            self.seed_store_owner_state_floors();
            match self
                .b
                .mailbox
                .put_read_state(conversation_id, &record, expected_cid.as_deref())
                .await
            {
                Ok(_cid) => {
                    self.sync_store_owner_state_floors()?;
                    return Ok(candidate);
                }
                Err(Error::Conflict) => {
                    self.sync_store_owner_state_floors()?;
                    self.seed_store_writer_floors();
                    self.seed_store_owner_state_floors();
                    let latest = self
                        .b
                        .mailbox
                        .get_read_state_versioned(conversation_id)
                        .await?;
                    self.sync_store_writer_floors()?;
                    self.sync_store_owner_state_floors()?;
                    if let Some((latest_rec, _, latest_ver)) = latest {
                        let existing = self
                            .decrypt_read_state(conversation_id, &latest_rec, latest_ver)
                            .await?;
                        if existing.read_through_seq >= candidate.read_through_seq {
                            return Ok(existing);
                        }
                        candidate = existing.merge(&candidate)?;
                    }
                    if attempt + 1 < CAS_MAX_ATTEMPTS {
                        conflict_backoff_jitter();
                    }
                }
                Err(err) => return Err(err),
            }
        }
        Err(Error::Conflict)
    }

    /// List and decrypt every `blue.catbird.partridge.readState` record in the
    /// personal mailbox Space across current and historical epochs.
    pub async fn list_read_states(&mut self) -> Result<Vec<ReadState>> {
        self.seed_store_writer_floors();
        self.seed_store_owner_state_floors();
        let stored_list = self.b.mailbox.list_read_states_versioned().await?;
        self.sync_store_writer_floors()?;
        self.sync_store_owner_state_floors()?;
        let mut out = Vec::with_capacity(stored_list.len());
        for (rkey, record, _cid, cas_version) in stored_list {
            out.push(self.decrypt_read_state(&rkey, &record, cas_version).await?);
        }
        Ok(out)
    }

    /// Epoch, CID and version of the stored owner state, without opening it.
    pub(super) async fn stored_circle_owner_state(
        &mut self,
        circle_id: &str,
    ) -> Result<Option<(u64, Option<String>, u64)>> {
        Ok(self
            .fetch_circle_owner_state(circle_id)
            .await?
            .map(|(record, cid, version)| (record.epoch, cid, version)))
    }

    async fn fetch_circle_owner_state(
        &mut self,
        circle_id: &str,
    ) -> Result<Option<(CircleOwnerStateRecord, Option<String>, u64)>> {
        if circle_id.is_empty() || circle_id.len() > 256 {
            return Err(Error::Malformed("circleOwnerState circleId length"));
        }
        self.seed_store_writer_floors();
        self.seed_store_owner_state_floors();
        let fetched = self
            .b
            .mailbox
            .get_circle_owner_state_versioned(circle_id)
            .await?;
        self.sync_store_writer_floors()?;
        self.sync_store_owner_state_floors()?;
        // A store need not track floors itself: a record this device has seen
        // must never read as absent.
        if fetched.is_none()
            && self
                .owner_state_version_floor(nsid::CIRCLE_OWNER_STATE, circle_id)
                .is_some()
        {
            return Err(Error::Malformed("owner state version rollback"));
        }
        Ok(fetched)
    }

    /// Fetch and decrypt `blue.catbird.partridge.circleOwnerState/<circle_id>`.
    /// The result is authentic and not older than anything this device has
    /// seen; whether it may authorize a key wrap is decided by
    /// [`read_circle_roster`](Self::read_circle_roster).
    pub async fn read_circle_owner_state(
        &mut self,
        circle_id: &str,
    ) -> Result<Option<VerifiedOwnerState>> {
        let Some((record, cid, cas_version)) = self.fetch_circle_owner_state(circle_id).await?
        else {
            return Ok(None);
        };
        let state = self
            .decrypt_circle_owner_state(circle_id, &record, cas_version)
            .await?;
        if let Some(ref c) = cid {
            self.circle_cas_versions
                .insert((circle_id.to_owned(), c.clone()), cas_version);
        }
        Ok(Some(VerifiedOwnerState {
            state,
            cid,
            cas_version,
            epoch: record.epoch,
        }))
    }

    /// Encrypt and write `blue.catbird.partridge.circleOwnerState/<circle_id>`
    /// with explicit CAS (`None` = create-if-absent `#create`, `Some(cid)` = CAS
    /// update). This stores `state` as given; membership changes go through the
    /// operations in [`super::circle_ops`].
    pub async fn write_circle_owner_state(
        &mut self,
        state: &CircleOwnerState,
        expected_cid: Option<&str>,
    ) -> Result<VerifiedOwnerState> {
        let circle_id = state.circle_id.as_str();
        let cas_version = match expected_cid {
            None => 1,
            Some(expected) => {
                let key = (circle_id.to_owned(), expected.to_owned());
                let current = match self.circle_cas_versions.get(&key) {
                    Some(&cached) => cached,
                    None => match self.fetch_circle_owner_state(circle_id).await? {
                        Some((_, Some(cid), version)) if cid == expected => version,
                        _ => return Err(Error::Conflict),
                    },
                };
                current
                    .checked_add(1)
                    .ok_or_else(|| Error::Backend("cas version overflow".into()))?
            }
        };
        let record = self.encrypt_circle_owner_state(state, cas_version).await?;
        self.check_circle_epoch_floor(circle_id, record.epoch)?;
        self.seed_store_owner_state_floors();
        let cid = self
            .b
            .mailbox
            .put_circle_owner_state(circle_id, &record, expected_cid)
            .await?;
        self.sync_store_owner_state_floors()?;
        self.confirm_circle_owner_state(circle_id, cas_version, record.epoch)?;
        self.circle_cas_versions
            .insert((circle_id.to_owned(), cid.clone()), cas_version);
        Ok(VerifiedOwnerState {
            state: state.clone(),
            cid: Some(cid),
            cas_version,
            epoch: record.epoch,
        })
    }

    /// List and decrypt every `blue.catbird.partridge.circleOwnerState` record
    /// in the personal mailbox Space across current and historical epochs.
    pub async fn list_circle_owner_states(&mut self) -> Result<Vec<VerifiedOwnerState>> {
        self.seed_store_writer_floors();
        self.seed_store_owner_state_floors();
        let stored = self.b.mailbox.list_circle_owner_states_versioned().await?;
        self.sync_store_writer_floors()?;
        self.sync_store_owner_state_floors()?;
        let mut out = Vec::with_capacity(stored.len());
        for (rkey, record, cid, cas_version) in stored {
            let state = self
                .decrypt_circle_owner_state(&rkey, &record, cas_version)
                .await?;
            if let Some(ref c) = cid {
                self.circle_cas_versions
                    .insert((rkey, c.clone()), cas_version);
            }
            out.push(VerifiedOwnerState {
                state,
                cid,
                cas_version,
                epoch: record.epoch,
            });
        }
        Ok(out)
    }

    async fn decrypt_channel_keyring_record(
        &mut self,
        rkey: &str,
        record: &ChannelKeyringRecord,
        cas_version: u64,
    ) -> Result<ChannelKeyringChunk> {
        record.check()?;
        if record.rkey() != rkey {
            return Err(Error::Malformed("channelKeyring rkey mismatch"));
        }
        let root = self.root_for_owner_state_epoch(record.epoch).await?;
        let did = self.did.clone();
        let chunk = open_channel_keyring_chunk(&root, &did, record, cas_version)?;
        self.confirm_owner_state_version(nsid::CHANNEL_KEYRING, rkey, cas_version)?;
        Ok(chunk)
    }

    async fn encrypt_channel_keyring_chunk(
        &mut self,
        chunk: &ChannelKeyringChunk,
        cas_version: u64,
        updated_at: String,
    ) -> Result<ChannelKeyringRecord> {
        chunk.validate()?;
        self.sync_epochs_for_archive().await?;
        let epoch_seq = self.latest;
        let root = *self.epoch_secret(epoch_seq).await?.root();
        seal_channel_keyring_chunk(&root, epoch_seq, &self.did, chunk, cas_version, updated_at)
    }

    /// Fetch and decrypt all sharded `blue.catbird.partridge.channelKeyring` chunks for
    /// `(conversation_id, generation)` across current and historical mailbox epochs.
    pub async fn get_channel_keyring(
        &mut self,
        conversation_id: &str,
        generation: u64,
    ) -> Result<Vec<ChannelKeyringEntry>> {
        let _ = channel_keyring_rkey(conversation_id, generation, 0)?;
        self.seed_store_writer_floors();
        self.seed_store_owner_state_floors();
        let rows = self.b.mailbox.list_channel_keyrings_versioned().await?;
        self.sync_store_writer_floors()?;
        self.sync_store_owner_state_floors()?;

        let mut chunks: Vec<(u16, ChannelKeyringChunk)> = Vec::new();
        for (rkey, record, _cid, cas_version) in rows {
            let Ok((cid, rec_gen, chunk_idx)) = parse_channel_keyring_rkey(&rkey) else {
                continue;
            };
            if cid != conversation_id || rec_gen != generation {
                continue;
            }
            let chunk = self
                .decrypt_channel_keyring_record(&rkey, &record, cas_version)
                .await?;
            chunks.push((chunk_idx, chunk));
        }
        chunks.sort_by_key(|(idx, _)| *idx);
        let mut combined = Vec::new();
        for (_, chunk) in chunks {
            combined = merge_channel_keyring_entries(&combined, &chunk.entries, generation)?;
        }
        Ok(combined)
    }

    /// Merge `incoming` era/epoch entries into sharded `blue.catbird.partridge.channelKeyring`
    /// records (`rkey = <conversationId>-<generation>-<chunk4>`, max 256 entries/shard) in this
    /// account's personal `OwnerMailbox` Space via optimistic `swapRecord` CAS.
    ///
    /// Unchanged existing shards are skipped to keep incremental writes $O(1)$.
    /// Returns all active shard records for `(conversation_id, generation)` sorted by `chunkIndex`.
    pub async fn upsert_channel_keyring_entries(
        &mut self,
        conversation_id: &str,
        generation: u64,
        incoming: Vec<ChannelKeyringEntry>,
    ) -> Result<Vec<ChannelKeyringRecord>> {
        let _ = channel_keyring_rkey(conversation_id, generation, 0)?;
        if incoming.is_empty() {
            return Err(Error::Malformed(
                "channelKeyring upsert requires >= 1 entry",
            ));
        }
        let mut pending = merge_channel_keyring_entries(&[], &incoming, generation)?;

        for attempt in 0..CAS_MAX_ATTEMPTS {
            self.seed_store_writer_floors();
            self.seed_store_owner_state_floors();
            let rows = self.b.mailbox.list_channel_keyrings_versioned().await?;
            self.sync_store_writer_floors()?;
            self.sync_store_owner_state_floors()?;

            let mut existing_chunks: std::collections::BTreeMap<
                u16,
                (
                    ChannelKeyringRecord,
                    ChannelKeyringChunk,
                    Option<String>,
                    u64,
                ),
            > = std::collections::BTreeMap::new();
            let mut existing_entries: Vec<ChannelKeyringEntry> = Vec::new();

            for (rkey, record, cid, cas_version) in rows {
                let Ok((cid_str, rec_gen, chunk_idx)) = parse_channel_keyring_rkey(&rkey) else {
                    continue;
                };
                if cid_str != conversation_id || rec_gen != generation {
                    continue;
                }
                let chunk = self
                    .decrypt_channel_keyring_record(&rkey, &record, cas_version)
                    .await?;
                existing_entries =
                    merge_channel_keyring_entries(&existing_entries, &chunk.entries, generation)?;
                existing_chunks.insert(chunk_idx, (record, chunk, cid, cas_version));
            }

            let merged = merge_channel_keyring_entries(&existing_entries, &pending, generation)?;
            pending = merged.clone();
            let target_chunks = shard_channel_keyring_entries(conversation_id, generation, merged)?;

            let mut result_records = Vec::with_capacity(target_chunks.len());
            let mut conflicted = false;

            for chunk in target_chunks {
                if let Some((existing_rec, existing_chunk, _, _)) =
                    existing_chunks.get(&chunk.chunk_index)
                    && existing_chunk.entries == chunk.entries
                {
                    result_records.push(existing_rec.clone());
                    continue;
                }
                let (expected_cid, next_cas_version) = match existing_chunks.get(&chunk.chunk_index)
                {
                    Some((_, _, cid, cur_ver)) => (
                        cid.as_deref(),
                        cur_ver
                            .checked_add(1)
                            .ok_or_else(|| Error::Backend("cas version overflow".into()))?,
                    ),
                    None => (None, 1),
                };
                let rkey = chunk.rkey()?;
                let updated_at = self.now();
                let record = self
                    .encrypt_channel_keyring_chunk(&chunk, next_cas_version, updated_at)
                    .await?;
                self.seed_store_owner_state_floors();
                match self
                    .b
                    .mailbox
                    .put_channel_keyring(&rkey, &record, expected_cid)
                    .await
                {
                    Ok(_cid) => {
                        self.sync_store_owner_state_floors()?;
                        self.confirm_owner_state_version(
                            nsid::CHANNEL_KEYRING,
                            &rkey,
                            next_cas_version,
                        )?;
                        result_records.push(record);
                    }
                    Err(Error::Conflict) => {
                        self.sync_store_owner_state_floors()?;
                        conflicted = true;
                        break;
                    }
                    Err(err) => return Err(err),
                }
            }

            if !conflicted {
                return Ok(result_records);
            }
            if attempt + 1 < CAS_MAX_ATTEMPTS {
                conflict_backoff_jitter();
            }
        }
        Err(Error::Conflict)
    }

    /// List and decrypt every `blue.catbird.partridge.channelKeyring` chunk in the personal
    /// `OwnerMailbox` Space across current and historical mailbox epochs.
    pub async fn list_channel_keyrings(&mut self) -> Result<Vec<ChannelKeyringChunk>> {
        self.seed_store_writer_floors();
        self.seed_store_owner_state_floors();
        let rows = self.b.mailbox.list_channel_keyrings_versioned().await?;
        self.sync_store_writer_floors()?;
        self.sync_store_owner_state_floors()?;
        let mut out = Vec::with_capacity(rows.len());
        for (rkey, record, _cid, cas_version) in rows {
            out.push(
                self.decrypt_channel_keyring_record(&rkey, &record, cas_version)
                    .await?,
            );
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn owner_state_aad_binds_cas_version_and_restricts_legacy_fallback_to_zero() {
        let root = [0x42u8; 32];
        let did = "did:plc:alice0000000000000000000";
        let rkey = "123e4567-e89b-12d3-a456-123456789012";
        let state = ReadState::new(rkey, 77, "2026-11-15T10:00:00.000Z".to_owned()).unwrap();

        let ct_v1 = seal_json(
            READ_STATE_KDF_LABEL,
            &root,
            did,
            nsid::READ_STATE,
            rkey,
            0,
            1,
            &state,
        )
        .unwrap();
        let opened_v1: ReadState = open_json(
            READ_STATE_KDF_LABEL,
            &root,
            did,
            nsid::READ_STATE,
            rkey,
            0,
            1,
            &ct_v1,
        )
        .unwrap();
        assert_eq!(opened_v1, state);

        // Copying v1 ciphertext into v2 or unversioned v0 must fail AEAD authentication.
        let err_v2 = open_json::<ReadState>(
            READ_STATE_KDF_LABEL,
            &root,
            did,
            nsid::READ_STATE,
            rkey,
            0,
            2,
            &ct_v1,
        )
        .unwrap_err();
        assert!(matches!(err_v2, Error::Decrypt));
        let err_v0 = open_json::<ReadState>(
            READ_STATE_KDF_LABEL,
            &root,
            did,
            nsid::READ_STATE,
            rkey,
            0,
            0,
            &ct_v1,
        )
        .unwrap_err();
        assert!(matches!(err_v0, Error::Decrypt));

        // Genuine legacy v1-AAD row (`cas_version == 0`) opens at version 0, but never at version >= 1.
        let json = serde_json::to_vec(&state).unwrap();
        let padded = pad(&json);
        let key = derive_owner_state_key(READ_STATE_KDF_LABEL, &root, 0);
        let legacy_aad = owner_state_aad_legacy_v1(did, nsid::READ_STATE, rkey, 0);
        let legacy_ct = aead::seal(&key, &legacy_aad, &padded).unwrap();

        let opened_legacy: ReadState = open_json(
            READ_STATE_KDF_LABEL,
            &root,
            did,
            nsid::READ_STATE,
            rkey,
            0,
            0,
            &legacy_ct,
        )
        .unwrap();
        assert_eq!(opened_legacy, state);
        let err_promoted = open_json::<ReadState>(
            READ_STATE_KDF_LABEL,
            &root,
            did,
            nsid::READ_STATE,
            rkey,
            0,
            1,
            &legacy_ct,
        )
        .unwrap_err();
        assert!(matches!(err_promoted, Error::Decrypt));
    }
}
