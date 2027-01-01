//! Sharded `OwnerMailbox` `blue.catbird.partridge.channelKeyring` compaction,
//! AEAD sealing/opening, monotone CRDT merge, and Mode A (`fromJoin`) 15m/32-epoch
//! coalescing buffer (`Spec §7.1`).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::era::{
    EpochArchiveKey, EraChainKey, EraReadSecret, EraRoot, EraState, derive_era_chain_key,
    derive_era_read_secret, step_era_chain_key,
};
use super::{
    CHANNEL_KEYRING_KDF_LABEL_V2, CHANNEL_KEYRING_MAX_ENTRIES_PER_CHUNK, MAX_ERA_CHAIN_STEPS,
    MODE_A_FLUSH_EPOCH_THRESHOLD, MODE_A_FLUSH_WINDOW_MS, check_safe_int,
    parse_conversation_id_bytes16, validate_did,
};
use crate::aead::{self, Suite};
use crate::encoding::{kdf32, minos_salt};
use crate::padding::{pad, unpad};
use crate::records::{Bytes, ChannelKeyringRecord, ms_from_datetime, nsid};
use crate::{Error, Result};

const CHANNEL_KEYRING_AAD_PREFIX_V2: &[u8] = b"blue.catbird.partridge.channel_keyring_aad.v2\0";

/// Format the canonical sharded `blue.catbird.partridge.channelKeyring` rkey:
/// `<conversationId>-<generation>-<chunk4>` (4 lowercase hex digits).
pub fn channel_keyring_rkey(
    conversation_id: &str,
    generation: u64,
    chunk_index: u16,
) -> Result<String> {
    let _ = parse_conversation_id_bytes16(conversation_id)?;
    check_safe_int(generation, "channelKeyring generation out of range")?;
    Ok(format!("{conversation_id}-{generation}-{chunk_index:04x}"))
}

/// Parse `<conversationId>-<generation>-<chunk4>` back into `(conversationId, generation, chunkIndex)`.
pub fn parse_channel_keyring_rkey(rkey: &str) -> Result<(String, u64, u16)> {
    // Canonical UUIDv4 is 36 bytes, followed by `-<generation>-<4 lowercase hex>`.
    if rkey.len() < 36 + 1 + 1 + 1 + 4 {
        return Err(Error::Malformed("channelKeyring rkey too short"));
    }
    let cid = &rkey[..36];
    let _ = parse_conversation_id_bytes16(cid)?;
    let rest = rkey[36..].strip_prefix('-').ok_or(Error::Malformed(
        "channelKeyring rkey missing generation separator",
    ))?;
    let (gen_str, chunk_hex) = rest.rsplit_once('-').ok_or(Error::Malformed(
        "channelKeyring rkey missing chunk separator",
    ))?;
    if chunk_hex.len() != 4
        || !chunk_hex
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(Error::Malformed(
            "channelKeyring chunk4 must be 4 lowercase hex digits",
        ));
    }
    if gen_str.is_empty() || (gen_str.len() > 1 && gen_str.starts_with('0')) {
        return Err(Error::Malformed("channelKeyring generation non-canonical"));
    }
    let generation: u64 = gen_str
        .parse()
        .map_err(|_| Error::Malformed("channelKeyring generation parse"))?;
    check_safe_int(generation, "channelKeyring generation out of range")?;
    let chunk_index = u16::from_str_radix(chunk_hex, 16)
        .map_err(|_| Error::Malformed("channelKeyring chunk4 parse"))?;
    Ok((cid.to_owned(), generation, chunk_index))
}

/// Key material stored in a Mode B (`shared` / `rollingDays`) [`ChannelKeyringEntry::Era`].
#[derive(Clone, PartialEq, Eq)]
pub enum EraKeyMaterial {
    /// Full `eraRoot` (from opening epoch, `0xFF03`, or `eraLink`).
    EraRoot { era_root: EraRoot },
    /// Earliest mid-era `chainKey(start_step)` held (e.g. from `0xFF01`).
    ChainKey {
        start_step: u64,
        chain_key: EraChainKey,
    },
}

impl core::fmt::Debug for EraKeyMaterial {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::EraRoot { .. } => f.write_str("EraKeyMaterial::EraRoot(<redacted>)"),
            Self::ChainKey { start_step, .. } => f
                .debug_struct("EraKeyMaterial::ChainKey")
                .field("start_step", start_step)
                .field("chain_key", &"<redacted>")
                .finish(),
        }
    }
}

/// One compacted key entry inside an encrypted `blue.catbird.partridge.channelKeyring` shard
/// (`Spec §7.1`).
#[derive(Clone, PartialEq, Eq)]
pub enum ChannelKeyringEntry {
    /// Mode B (`shared` / `rollingDays`): 1 entry per era.
    Era {
        generation: u64,
        era_id: u64,
        opening_epoch: u64,
        key_material: EraKeyMaterial,
        era_read_secret: EraReadSecret,
        opened_at: String,
    },
    /// Mode A (`fromJoin`): 1 entry per epoch.
    Epoch {
        generation: u64,
        era_id: u64,
        opening_epoch: u64,
        epoch: u64,
        epoch_archive_key: EpochArchiveKey,
        era_read_secret: EraReadSecret,
        opened_at: String,
    },
}

impl core::fmt::Debug for ChannelKeyringEntry {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Era {
                generation,
                era_id,
                opening_epoch,
                key_material,
                opened_at,
                ..
            } => f
                .debug_struct("ChannelKeyringEntry::Era")
                .field("generation", generation)
                .field("era_id", era_id)
                .field("opening_epoch", opening_epoch)
                .field("key_material", key_material)
                .field("opened_at", opened_at)
                .finish(),
            Self::Epoch {
                generation,
                era_id,
                opening_epoch,
                epoch,
                opened_at,
                ..
            } => f
                .debug_struct("ChannelKeyringEntry::Epoch")
                .field("generation", generation)
                .field("era_id", era_id)
                .field("opening_epoch", opening_epoch)
                .field("epoch", epoch)
                .field("opened_at", opened_at)
                .finish(),
        }
    }
}

impl ChannelKeyringEntry {
    pub fn generation(&self) -> u64 {
        match self {
            Self::Era { generation, .. } | Self::Epoch { generation, .. } => *generation,
        }
    }

    pub fn era_id(&self) -> u64 {
        match self {
            Self::Era { era_id, .. } | Self::Epoch { era_id, .. } => *era_id,
        }
    }

    pub fn is_mode_a(&self) -> bool {
        matches!(self, Self::Epoch { .. })
    }

    pub fn validate(&self) -> Result<()> {
        match self {
            Self::Era {
                generation,
                era_id,
                opening_epoch,
                key_material,
                era_read_secret,
                opened_at,
            } => {
                check_safe_int(*generation, "channelKeyring generation out of range")?;
                EraState {
                    era_id: *era_id,
                    opening_epoch: *opening_epoch,
                }
                .validate()?;
                match key_material {
                    EraKeyMaterial::EraRoot { era_root } => {
                        if derive_era_read_secret(era_root) != *era_read_secret {
                            return Err(Error::Malformed(
                                "channelKeyring eraReadSecret does not match eraRoot",
                            ));
                        }
                    }
                    EraKeyMaterial::ChainKey { start_step, .. } => {
                        if *start_step > MAX_ERA_CHAIN_STEPS {
                            return Err(Error::Malformed("channelKeyring start_step out of range"));
                        }
                    }
                }
                let _ = ms_from_datetime(opened_at)?;
                Ok(())
            }
            Self::Epoch {
                generation,
                era_id,
                opening_epoch,
                epoch,
                opened_at,
                ..
            } => {
                check_safe_int(*generation, "channelKeyring generation out of range")?;
                let era = EraState {
                    era_id: *era_id,
                    opening_epoch: *opening_epoch,
                };
                let _ = era.step_for_epoch(*epoch)?;
                let _ = ms_from_datetime(opened_at)?;
                Ok(())
            }
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum EntryKey {
    Era { generation: u64, era_id: u64 },
    Epoch { generation: u64, epoch: u64 },
}

impl ChannelKeyringEntry {
    fn sort_key(&self) -> EntryKey {
        match self {
            Self::Era {
                generation, era_id, ..
            } => EntryKey::Era {
                generation: *generation,
                era_id: *era_id,
            },
            Self::Epoch {
                generation, epoch, ..
            } => EntryKey::Epoch {
                generation: *generation,
                epoch: *epoch,
            },
        }
    }
}

fn merge_two_entries(
    a: &ChannelKeyringEntry,
    b: &ChannelKeyringEntry,
) -> Result<ChannelKeyringEntry> {
    a.validate()?;
    b.validate()?;
    match (a, b) {
        (
            ChannelKeyringEntry::Era {
                generation: g1,
                era_id: e1,
                opening_epoch: o1,
                key_material: k1,
                era_read_secret: rs1,
                opened_at: t1,
            },
            ChannelKeyringEntry::Era {
                generation: g2,
                era_id: e2,
                opening_epoch: o2,
                key_material: k2,
                era_read_secret: rs2,
                opened_at: t2,
            },
        ) => {
            if g1 != g2 || e1 != e2 || o1 != o2 || rs1 != rs2 {
                return Err(Error::Malformed("conflicting channelKeyring Era metadata"));
            }
            let merged_key = match (k1, k2) {
                (
                    EraKeyMaterial::EraRoot { era_root: r1 },
                    EraKeyMaterial::EraRoot { era_root: r2 },
                ) => {
                    if r1 != r2 {
                        return Err(Error::Malformed("conflicting channelKeyring eraRoot"));
                    }
                    EraKeyMaterial::EraRoot {
                        era_root: r1.clone(),
                    }
                }
                (
                    EraKeyMaterial::EraRoot { era_root },
                    EraKeyMaterial::ChainKey {
                        start_step,
                        chain_key,
                    },
                )
                | (
                    EraKeyMaterial::ChainKey {
                        start_step,
                        chain_key,
                    },
                    EraKeyMaterial::EraRoot { era_root },
                ) => {
                    let expected = derive_era_chain_key(era_root, *start_step)?;
                    if expected != *chain_key {
                        return Err(Error::Malformed(
                            "channelKeyring chainKey inconsistent with eraRoot",
                        ));
                    }
                    EraKeyMaterial::EraRoot {
                        era_root: era_root.clone(),
                    }
                }
                (
                    EraKeyMaterial::ChainKey {
                        start_step: s1,
                        chain_key: c1,
                    },
                    EraKeyMaterial::ChainKey {
                        start_step: s2,
                        chain_key: c2,
                    },
                ) => {
                    let (lo_s, lo_c, hi_s, hi_c) = if s1 <= s2 {
                        (*s1, c1, *s2, c2)
                    } else {
                        (*s2, c2, *s1, c1)
                    };
                    let delta = hi_s - lo_s;
                    if delta > MAX_ERA_CHAIN_STEPS {
                        return Err(Error::Malformed("channelKeyring chain delta too large"));
                    }
                    let mut stepped = lo_c.clone();
                    for _ in 0..delta {
                        stepped = step_era_chain_key(&stepped);
                    }
                    if stepped != *hi_c {
                        return Err(Error::Malformed("conflicting channelKeyring chainKey"));
                    }
                    EraKeyMaterial::ChainKey {
                        start_step: lo_s,
                        chain_key: lo_c.clone(),
                    }
                }
            };
            let opened_at = if ms_from_datetime(t1)? <= ms_from_datetime(t2)? {
                t1.clone()
            } else {
                t2.clone()
            };
            Ok(ChannelKeyringEntry::Era {
                generation: *g1,
                era_id: *e1,
                opening_epoch: *o1,
                key_material: merged_key,
                era_read_secret: rs1.clone(),
                opened_at,
            })
        }
        (
            ChannelKeyringEntry::Epoch {
                generation: g1,
                era_id: e1,
                opening_epoch: o1,
                epoch: ep1,
                epoch_archive_key: k1,
                era_read_secret: rs1,
                opened_at: t1,
            },
            ChannelKeyringEntry::Epoch {
                generation: g2,
                era_id: e2,
                opening_epoch: o2,
                epoch: ep2,
                epoch_archive_key: k2,
                era_read_secret: rs2,
                opened_at: t2,
            },
        ) => {
            if g1 != g2 || e1 != e2 || o1 != o2 || ep1 != ep2 || k1 != k2 || rs1 != rs2 {
                return Err(Error::Malformed("conflicting channelKeyring Epoch entry"));
            }
            let opened_at = if ms_from_datetime(t1)? <= ms_from_datetime(t2)? {
                t1.clone()
            } else {
                t2.clone()
            };
            Ok(ChannelKeyringEntry::Epoch {
                generation: *g1,
                era_id: *e1,
                opening_epoch: *o1,
                epoch: *ep1,
                epoch_archive_key: k1.clone(),
                era_read_secret: rs1.clone(),
                opened_at,
            })
        }
        _ => Err(Error::Malformed("channelKeyring entry mode mismatch")),
    }
}

/// Monotonically merge two slices of [`ChannelKeyringEntry`] for one `(conversationId, generation)`.
///
/// - `EraRoot` supersedes `ChainKey` (after verifying consistency).
/// - Earlier `ChainKey(s1)` supersedes later `ChainKey(s2)` (after verifying forward chain equality).
/// - Identical Mode A `Epoch` entries deduplicate; conflicting keys fail closed.
pub fn merge_channel_keyring_entries(
    existing: &[ChannelKeyringEntry],
    incoming: &[ChannelKeyringEntry],
    expected_generation: u64,
) -> Result<Vec<ChannelKeyringEntry>> {
    check_safe_int(expected_generation, "generation out of range")?;
    let mut map: BTreeMap<EntryKey, ChannelKeyringEntry> = BTreeMap::new();
    for entry in existing.iter().chain(incoming.iter()) {
        entry.validate()?;
        if entry.generation() != expected_generation {
            return Err(Error::Malformed("channelKeyring entry generation mismatch"));
        }
        let key = entry.sort_key();
        if let Some(prev) = map.get(&key) {
            let merged = merge_two_entries(prev, entry)?;
            map.insert(key, merged);
        } else {
            map.insert(key, entry.clone());
        }
    }
    Ok(map.into_values().collect())
}

/// Decrypted plaintext payload of one `blue.catbird.partridge.channelKeyring` shard
/// (at most 256 entries per chunk).
#[derive(Clone, PartialEq, Eq)]
pub struct ChannelKeyringChunk {
    pub conversation_id: String,
    pub generation: u64,
    pub chunk_index: u16,
    pub entries: Vec<ChannelKeyringEntry>,
}

impl core::fmt::Debug for ChannelKeyringChunk {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ChannelKeyringChunk")
            .field("conversation_id", &self.conversation_id)
            .field("generation", &self.generation)
            .field("chunk_index", &self.chunk_index)
            .field("entry_count", &self.entries.len())
            .finish()
    }
}

impl ChannelKeyringChunk {
    pub fn rkey(&self) -> Result<String> {
        channel_keyring_rkey(&self.conversation_id, self.generation, self.chunk_index)
    }

    pub fn validate(&self) -> Result<()> {
        let _ = parse_conversation_id_bytes16(&self.conversation_id)?;
        check_safe_int(self.generation, "channelKeyring generation out of range")?;
        if self.entries.is_empty() || self.entries.len() > CHANNEL_KEYRING_MAX_ENTRIES_PER_CHUNK {
            return Err(Error::Malformed(
                "channelKeyring chunk entry count (1..=256)",
            ));
        }
        for e in &self.entries {
            e.validate()?;
            if e.generation() != self.generation {
                return Err(Error::Malformed("channelKeyring chunk generation mismatch"));
            }
        }
        Ok(())
    }
}

/// Partition sorted, deduplicated entries into shards of at most 256 entries each
/// (`chunk_index = 0, 1, 2, ...`).
pub fn shard_channel_keyring_entries(
    conversation_id: &str,
    generation: u64,
    entries: Vec<ChannelKeyringEntry>,
) -> Result<Vec<ChannelKeyringChunk>> {
    let _ = parse_conversation_id_bytes16(conversation_id)?;
    check_safe_int(generation, "channelKeyring generation out of range")?;
    let merged = merge_channel_keyring_entries(&[], &entries, generation)?;
    let mut chunks = Vec::new();
    for (idx, slice) in merged
        .chunks(CHANNEL_KEYRING_MAX_ENTRIES_PER_CHUNK)
        .enumerate()
    {
        let chunk_index = u16::try_from(idx)
            .map_err(|_| Error::Malformed("channelKeyring chunkIndex exceeds 65535"))?;
        let chunk = ChannelKeyringChunk {
            conversation_id: conversation_id.to_owned(),
            generation,
            chunk_index,
            entries: slice.to_vec(),
        };
        chunk.validate()?;
        chunks.push(chunk);
    }
    Ok(chunks)
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ChannelKeyringEntryWire {
    /// `"era"` (Mode B) or `"epoch"` (Mode A).
    mode: String,
    generation: u64,
    era_id: u64,
    opening_epoch: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    era_root: Option<Bytes>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    chain_start_step: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    chain_key: Option<Bytes>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    epoch: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    epoch_archive_key: Option<Bytes>,
    era_read_secret: Bytes,
    opened_at: String,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ChannelKeyringChunkWire {
    v: u8,
    conversation_id: String,
    generation: u64,
    chunk_index: u16,
    entries: Vec<ChannelKeyringEntryWire>,
}

fn derive_channel_keyring_key(epoch_root: &[u8; 32], epoch_seq: u64) -> Zeroizing<[u8; 32]> {
    let mut info = Vec::with_capacity(CHANNEL_KEYRING_KDF_LABEL_V2.len() + 8);
    info.extend_from_slice(CHANNEL_KEYRING_KDF_LABEL_V2);
    info.extend_from_slice(&epoch_seq.to_be_bytes());
    Zeroizing::new(kdf32(epoch_root, Some(&minos_salt()), &info))
}

fn channel_keyring_aad(account_did: &str, rkey: &str, epoch_seq: u64, cas_version: u64) -> Vec<u8> {
    let collection = nsid::CHANNEL_KEYRING;
    let mut aad = Vec::with_capacity(
        CHANNEL_KEYRING_AAD_PREFIX_V2.len()
            + 4
            + account_did.len()
            + 4
            + collection.len()
            + 4
            + rkey.len()
            + 16,
    );
    aad.extend_from_slice(CHANNEL_KEYRING_AAD_PREFIX_V2);
    for part in [
        account_did.as_bytes(),
        collection.as_bytes(),
        rkey.as_bytes(),
    ] {
        let len = u32::try_from(part.len()).expect("channel keyring identifier fits in u32");
        aad.extend_from_slice(&len.to_be_bytes());
        aad.extend_from_slice(part);
    }
    aad.extend_from_slice(&epoch_seq.to_be_bytes());
    aad.extend_from_slice(&cas_version.to_be_bytes());
    aad
}

/// Seal one [`ChannelKeyringChunk`] under the user's personal `OwnerMailbox` `epoch_root`
/// (`AES-256-DNDK-GCM`, PADMÉ-padded, AAD-bound to account DID, collection, rkey, mailbox
/// epoch, and CAS version).
pub fn seal_channel_keyring_chunk(
    epoch_root: &[u8; 32],
    epoch_seq: u64,
    account_did: &str,
    chunk: &ChannelKeyringChunk,
    cas_version: u64,
    updated_at: String,
) -> Result<ChannelKeyringRecord> {
    validate_did(account_did, "channelKeyring account DID invalid")?;
    chunk.validate()?;
    let rkey = chunk.rkey()?;
    let wire = ChannelKeyringChunkWire {
        v: 1,
        conversation_id: chunk.conversation_id.clone(),
        generation: chunk.generation,
        chunk_index: chunk.chunk_index,
        entries: chunk
            .entries
            .iter()
            .map(|e| match e {
                ChannelKeyringEntry::Era {
                    generation,
                    era_id,
                    opening_epoch,
                    key_material,
                    era_read_secret,
                    opened_at,
                } => {
                    let (era_root, chain_start_step, chain_key) = match key_material {
                        EraKeyMaterial::EraRoot { era_root } => {
                            (Some(Bytes::from_slice(era_root.as_bytes())), None, None)
                        }
                        EraKeyMaterial::ChainKey {
                            start_step,
                            chain_key,
                        } => (
                            None,
                            Some(*start_step),
                            Some(Bytes::from_slice(chain_key.as_bytes())),
                        ),
                    };
                    ChannelKeyringEntryWire {
                        mode: "era".to_owned(),
                        generation: *generation,
                        era_id: *era_id,
                        opening_epoch: *opening_epoch,
                        era_root,
                        chain_start_step,
                        chain_key,
                        epoch: None,
                        epoch_archive_key: None,
                        era_read_secret: Bytes::from_slice(era_read_secret.as_bytes()),
                        opened_at: opened_at.clone(),
                    }
                }
                ChannelKeyringEntry::Epoch {
                    generation,
                    era_id,
                    opening_epoch,
                    epoch,
                    epoch_archive_key,
                    era_read_secret,
                    opened_at,
                } => ChannelKeyringEntryWire {
                    mode: "epoch".to_owned(),
                    generation: *generation,
                    era_id: *era_id,
                    opening_epoch: *opening_epoch,
                    era_root: None,
                    chain_start_step: None,
                    chain_key: None,
                    epoch: Some(*epoch),
                    epoch_archive_key: Some(Bytes::from_slice(epoch_archive_key.as_bytes())),
                    era_read_secret: Bytes::from_slice(era_read_secret.as_bytes()),
                    opened_at: opened_at.clone(),
                },
            })
            .collect(),
    };
    let encoded = Zeroizing::new(
        serde_ipld_dagcbor::to_vec(&wire)
            .map_err(|_| Error::Malformed("channelKeyring chunk DAG-CBOR encode"))?,
    );
    let padded = Zeroizing::new(pad(&encoded));
    let key = derive_channel_keyring_key(epoch_root, epoch_seq);
    let aad = channel_keyring_aad(account_did, &rkey, epoch_seq, cas_version);
    let ct = aead::seal(&key, &aad, &padded)?;
    let entry_count = u16::try_from(chunk.entries.len())
        .map_err(|_| Error::Malformed("channelKeyring entryCount overflow"))?;
    ChannelKeyringRecord::new(
        chunk.conversation_id.clone(),
        chunk.generation,
        chunk.chunk_index,
        entry_count,
        ct,
        epoch_seq,
        updated_at,
    )
}

/// Decrypt and strictly validate one `blue.catbird.partridge.channelKeyring` record.
pub fn open_channel_keyring_chunk(
    epoch_root: &[u8; 32],
    account_did: &str,
    record: &ChannelKeyringRecord,
    cas_version: u64,
) -> Result<ChannelKeyringChunk> {
    validate_did(account_did, "channelKeyring account DID invalid")?;
    record.check()?;
    let rkey = record.rkey();
    let key = derive_channel_keyring_key(epoch_root, record.epoch);
    let aad = channel_keyring_aad(account_did, &rkey, record.epoch, cas_version);
    let padded = Zeroizing::new(aead::decrypt_suite(
        Suite::DndkGcm,
        &key,
        &aad,
        &record.ciphertext.0,
    )?);
    let plain = Zeroizing::new(unpad(&padded)?);
    let wire: ChannelKeyringChunkWire = serde_ipld_dagcbor::from_slice(&plain)
        .map_err(|_| Error::Malformed("channelKeyring chunk DAG-CBOR decode"))?;
    if wire.v != 1 {
        return Err(Error::Unsupported(wire.v));
    }
    if wire.conversation_id != record.conversation_id
        || wire.generation != record.generation
        || wire.chunk_index != record.chunk_index
        || wire.entries.len() != usize::from(record.entry_count)
    {
        return Err(Error::Malformed(
            "channelKeyring outer/inner header mismatch",
        ));
    }
    let mut entries = Vec::with_capacity(wire.entries.len());
    for item in wire.entries {
        let era_read_secret = EraReadSecret::from_bytes(
            item.era_read_secret
                .array("channelKeyring eraReadSecret length")?,
        );
        let entry = match item.mode.as_str() {
            "era" => {
                if item.epoch.is_some() || item.epoch_archive_key.is_some() {
                    return Err(Error::Malformed(
                        "channelKeyring era entry has epoch fields",
                    ));
                }
                let key_material = match (item.era_root, item.chain_start_step, item.chain_key) {
                    (Some(era_root), None, None) => EraKeyMaterial::EraRoot {
                        era_root: EraRoot::from_bytes(
                            era_root.array("channelKeyring eraRoot length")?,
                        ),
                    },
                    (None, Some(start_step), Some(chain_key)) => EraKeyMaterial::ChainKey {
                        start_step,
                        chain_key: EraChainKey::from_bytes(
                            chain_key.array("channelKeyring chainKey length")?,
                        ),
                    },
                    _ => {
                        return Err(Error::Malformed(
                            "channelKeyring era entry must carry either eraRoot or (chainStartStep, chainKey)",
                        ));
                    }
                };
                ChannelKeyringEntry::Era {
                    generation: item.generation,
                    era_id: item.era_id,
                    opening_epoch: item.opening_epoch,
                    key_material,
                    era_read_secret,
                    opened_at: item.opened_at,
                }
            }
            "epoch" => {
                if item.era_root.is_some()
                    || item.chain_start_step.is_some()
                    || item.chain_key.is_some()
                {
                    return Err(Error::Malformed(
                        "channelKeyring epoch entry has era key fields",
                    ));
                }
                let epoch = item
                    .epoch
                    .ok_or(Error::Malformed("channelKeyring epoch entry missing epoch"))?;
                let epoch_archive_key = EpochArchiveKey::from_bytes(
                    item.epoch_archive_key
                        .ok_or(Error::Malformed(
                            "channelKeyring epoch entry missing epochArchiveKey",
                        ))?
                        .array("channelKeyring epochArchiveKey length")?,
                );
                ChannelKeyringEntry::Epoch {
                    generation: item.generation,
                    era_id: item.era_id,
                    opening_epoch: item.opening_epoch,
                    epoch,
                    epoch_archive_key,
                    era_read_secret,
                    opened_at: item.opened_at,
                }
            }
            _ => return Err(Error::Malformed("channelKeyring unknown entry mode")),
        };
        entries.push(entry);
    }
    let chunk = ChannelKeyringChunk {
        conversation_id: wire.conversation_id,
        generation: wire.generation,
        chunk_index: wire.chunk_index,
        entries,
    };
    chunk.validate()?;
    Ok(chunk)
}

// =========================================================================
// Coalesced Flush Buffer (Mode B immediate / Mode A 15m or 32 epochs)
// =========================================================================

/// Coalesces `OwnerMailbox` `channelKeyring` writes (`Spec §7.1`):
/// - Mode B (`Era`): 1 entry per era — eligible to flush immediately.
/// - Mode A (`Epoch`): coalesced to at most once every 15 minutes ([`MODE_A_FLUSH_WINDOW_MS`])
///   or 32 epochs ([`MODE_A_FLUSH_EPOCH_THRESHOLD`]), dropping any epochs already flushed by a
///   sibling device via [`Self::reconcile_sibling_entries`].
#[derive(Clone, Debug, Default)]
pub struct ChannelKeyringFlushBuffer {
    pending: Vec<ChannelKeyringEntry>,
    first_pending_at_ms: Option<u64>,
}

impl ChannelKeyringFlushBuffer {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_empty(&self) -> bool {
        self.pending.is_empty()
    }

    pub fn len(&self) -> usize {
        self.pending.len()
    }

    pub fn pending_entries(&self) -> &[ChannelKeyringEntry] {
        &self.pending
    }

    /// Queue one keyring entry observed at local timestamp `now_ms`.
    pub fn push(&mut self, entry: ChannelKeyringEntry, now_ms: u64) {
        if self.first_pending_at_ms.is_none() {
            self.first_pending_at_ms = Some(now_ms);
        }
        self.pending.push(entry);
    }

    /// Returns `true` when the coalescing policy requires flushing to `OwnerMailbox`:
    /// - Any pending Mode B `Era` entry -> `true` immediately, OR
    /// - Pending Mode A `Epoch` count >= 32, OR
    /// - `now_ms - first_pending_at_ms >= 15 minutes`.
    pub fn should_flush(&self, now_ms: u64) -> bool {
        if self.pending.is_empty() {
            return false;
        }
        if self.pending.iter().any(|e| !e.is_mode_a()) {
            return true;
        }
        if self.pending.len() >= MODE_A_FLUSH_EPOCH_THRESHOLD {
            return true;
        }
        self.first_pending_at_ms
            .is_some_and(|first| now_ms.saturating_sub(first) >= MODE_A_FLUSH_WINDOW_MS)
    }

    /// Remove any pending entries already covered by `remote_entries` (e.g. flushed by a sibling).
    pub fn reconcile_sibling_entries(&mut self, remote_entries: &[ChannelKeyringEntry]) {
        if self.pending.is_empty() || remote_entries.is_empty() {
            return;
        }
        self.pending.retain(|local| {
            !remote_entries.iter().any(|remote| match (local, remote) {
                (
                    ChannelKeyringEntry::Epoch {
                        generation: g1,
                        epoch: e1,
                        ..
                    },
                    ChannelKeyringEntry::Epoch {
                        generation: g2,
                        epoch: e2,
                        ..
                    },
                ) => g1 == g2 && e1 == e2,
                (
                    ChannelKeyringEntry::Era {
                        generation: g1,
                        era_id: e1,
                        key_material: k1,
                        ..
                    },
                    ChannelKeyringEntry::Era {
                        generation: g2,
                        era_id: e2,
                        key_material: k2,
                        ..
                    },
                ) if g1 == g2 && e1 == e2 => match (k1, k2) {
                    (_, EraKeyMaterial::EraRoot { .. }) => true,
                    (
                        EraKeyMaterial::ChainKey { start_step: s1, .. },
                        EraKeyMaterial::ChainKey { start_step: s2, .. },
                    ) => s2 <= s1,
                    (EraKeyMaterial::EraRoot { .. }, EraKeyMaterial::ChainKey { .. }) => false,
                },
                _ => false,
            })
        });
        if self.pending.is_empty() {
            self.first_pending_at_ms = None;
        }
    }

    /// Drain all pending entries for flushing to `OwnerMailbox`.
    pub fn take_pending(&mut self) -> Vec<ChannelKeyringEntry> {
        self.first_pending_at_ms = None;
        core::mem::take(&mut self.pending)
    }
}
