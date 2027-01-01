//! Partridge v2 $O(1)$ channel archive cryptography, era chain, Welcome extensions
//! (`0xFF01` era attestation & bounded `0xFF03` history keyring transfer), deterministic
//! `eraLink` records, sharded `OwnerMailbox` `channelKeyring` compaction, and deterministic
//! `k=2` recent-sender witness sampling (`Spec §7.1–§7.3`).
//!
//! Partridge v1 (`direct` & `group` conversations) remains completely unchanged.

pub mod era;
pub mod extensions;
pub mod keyring;
pub mod witness;

pub use era::{
    ChannelBatchBuilder, CommitEraFactors, EpochArchiveKey, EraChainCursor, EraChainKey,
    EraLinkKey, EraReadSecret, EraRoot, EraSecrets, EraState, EraTransition, SenderBatchKey,
    channel_epoch_exporter_context, channel_era_space_ref, channel_era_space_uri,
    derive_channel_epoch_mek_id, derive_channel_era_read_capability, derive_era_chain_key,
    derive_era_chain_key_0, derive_era_read_secret, derive_mode_b_epoch_archive_key,
    derive_sender_batch_key, era_root_exporter_context, open_channel_message, seal_channel_message,
    should_committer_request_era_roll, step_era_chain_key,
};
pub use extensions::{
    ChannelEraAttestation, EraLinkTarget, HistoryKeyringTransfer, TransferredEraEntry,
    derive_era_link_key, era_link_aad, open_era_link, open_era_link_record, seal_era_link,
    seal_era_link_record, should_publish_era_link, walk_era_links,
};
pub use keyring::{
    ChannelKeyringChunk, ChannelKeyringEntry, ChannelKeyringFlushBuffer, EraKeyMaterial,
    channel_keyring_rkey, merge_channel_keyring_entries, open_channel_keyring_chunk,
    parse_channel_keyring_rkey, seal_channel_keyring_chunk, shard_channel_keyring_entries,
};
pub use witness::{
    WitnessLookbackWindow, WitnessSelection, select_channel_witnesses, should_device_witness,
    witness_score,
};

use serde::{Deserialize, Serialize};

use crate::{Error, Result};

// =========================================================================
// Frozen Spec §7.1–§7.3 Domain Labels & Protocol Constants
// =========================================================================

/// MLS-Exporter label for per-era `eraRoot` (32 bytes, `Spec §7.1`).
pub const MLS_EXPORTER_LABEL_ERA_ROOT_V2: &str = "blue.catbird.partridge.history-era-root.v2";

/// MLS-Exporter label for Mode A (`fromJoin`) per-epoch `epochArchiveKey` (32 bytes, `Spec §7.1`).
pub const MLS_EXPORTER_LABEL_CHANNEL_EPOCH_V2: &str = "blue.catbird.partridge.channel-epoch.v2";

/// Length of MLS-Exporter secrets (`eraRoot`, Mode A `epochArchiveKey`).
pub const MLS_EXPORTER_SECRET_LEN: usize = 32;

/// HKDF-SHA256 `info` deriving `eraReadSecret` from `eraRoot` (`salt = ""`, `Spec §7.1`).
pub const ERA_READ_SECRET_INFO_V2: &[u8] = b"blue.catbird.partridge.era-read.v2\0";

/// HKDF-SHA256 `info` deriving `chainKey(0)` from `eraRoot` (`salt = ""`, `Spec §7.1`).
pub const ERA_CHAIN_INIT_INFO_V2: &[u8] = b"blue.catbird.partridge.era-chain.v2\0";

/// SHA-256 domain prefix stepping `chainKey(s)` to `chainKey(s + 1)` (`Spec §7.1`).
pub const ERA_CHAIN_STEP_DOMAIN_V2: &[u8] = b"blue.catbird.partridge.era-chain-step.v2\0";

/// HKDF-SHA256 `info` deriving Mode B `epochArchiveKey` from `chainKey(s)` (`salt = ""`, `Spec §7.1`).
pub const ERA_MSG_KEY_INFO_V2: &[u8] = b"blue.catbird.partridge.era-msg.v2\0";

/// HKDF-SHA256 `info` prefix deriving `senderBatchKey` from `epochArchiveKey` (`salt = ""`, `Spec §7.1`).
pub const SENDER_BATCH_KEY_INFO_V2: &[u8] = b"blue.catbird.partridge.sender-batch.v2\0";

/// HKDF-SHA256 `info` prefix deriving 12-byte `mekId` from `epochArchiveKey` (`salt = ""`, `Spec §7.1`).
pub const EPOCH_MEK_ID_INFO_V2: &[u8] = b"blue.catbird.partridge.epoch-mek-id.v2\0";

/// HKDF-SHA256 `info` deriving deterministic `eraLink(n)` AEAD key from `eraRoot(n)` (`salt = ""`, `Spec §7.1`).
pub const ERA_LINK_KEY_INFO_V2: &[u8] = b"blue.catbird.partridge.era-link.v2\0";

/// HKDF-SHA256 label deriving `OwnerMailbox` `channelKeyring` chunk AEAD key from mailbox epoch root.
pub const CHANNEL_KEYRING_KDF_LABEL_V2: &[u8] = b"blue.catbird.partridge.channel_keyring.v2\0";

/// Private-use MLS Welcome GroupInfo extension type for `history_keyring_transfer` (`Spec §7.1`).
pub const HISTORY_KEYRING_TRANSFER_EXTENSION_TYPE: u16 = 0xFF03;

/// Maximum number of eras transferred in a single `0xFF03` Welcome extension (`Spec §7.1`).
pub const HISTORY_KEYRING_TRANSFER_MAX_ERAS: usize = 256;

/// Maximum number of era/epoch entries per `blue.catbird.partridge.channelKeyring` shard (`Spec §7.1`).
pub const CHANNEL_KEYRING_MAX_ENTRIES_PER_CHUNK: usize = 256;

/// Mode A (`fromJoin`) coalesced `channelKeyring` flush window: 15 minutes (`Spec §7.1`).
pub const MODE_A_FLUSH_WINDOW_MS: u64 = 15 * 60 * 1_000;

/// Mode A (`fromJoin`) coalesced `channelKeyring` flush threshold: 32 epochs (`Spec §7.1`).
pub const MODE_A_FLUSH_EPOCH_THRESHOLD: usize = 32;

/// Committer advisory age threshold for setting explicit `eraRoll: true`: 30 days (`Spec §7.1`).
///
/// Advisory ONLY for authoring new Commits — NEVER used by receivers to roll `EraState`.
pub const ERA_ROLL_ADVISORY_AGE_MS: u64 = 30 * 24 * 60 * 60 * 1_000;

/// Committer advisory epoch span for setting explicit `eraRoll: true`: 4,096 epochs (`Spec §7.1`).
///
/// Advisory ONLY for authoring new Commits — NEVER used by receivers to roll `EraState`.
pub const ERA_ROLL_ADVISORY_EPOCHS: u64 = 4_096;

/// Deterministic witness count `k = 2` for Partridge v2 channels (`Spec §7.3`).
pub const CHANNEL_WITNESS_COUNT: usize = 2;

/// Preceding application-entry lookback window size for `k = 2` witness sampling (`Spec §7.3`).
pub const CHANNEL_WITNESS_LOOKBACK_ENTRIES: usize = 64;

/// Maximum IEEE-754 / ATProto safe integer (`2^53 - 1`) for `generation`, `eraId`, and `epoch`.
pub const MAX_ARCHIVE_SAFE_INT: u64 = crate::records::mailbox::MAX_PARTRIDGE_V2_SAFE_INT;

/// Upper bound on chain steps computed in a single call to bound CPU work on untrusted inputs.
pub const MAX_ERA_CHAIN_STEPS: u64 = 65_536;

/// Channel history visibility policy (`blue.catbird.chat.channel#historyVisibility`, `Spec §5.2`, `§7.1`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ChannelHistoryVisibility {
    /// Mode A (`#historyFromJoin`): new joiners read nothing before their join epoch.
    FromJoin,
    /// Mode B (`#historyShared`, no `rollingDays`): new joiners receive `0xFF03` (up to 256 eras)
    /// and walk deterministic `eraLink` records back to channel genesis.
    SharedUnlimited,
    /// Mode B (`#historyShared` with `rollingDays`): new joiners receive overlapping eras in `0xFF03`
    /// (capped at 256); NO `eraLink` records are published.
    SharedRollingDays { rolling_days: u32 },
}

impl ChannelHistoryVisibility {
    /// Key derivation mode (`Mode A = FromJoin`, `Mode B = Shared`).
    pub fn archive_mode(self) -> ChannelArchiveMode {
        match self {
            Self::FromJoin => ChannelArchiveMode::FromJoin,
            Self::SharedUnlimited | Self::SharedRollingDays { .. } => ChannelArchiveMode::Shared,
        }
    }

    /// Whether era-opening committers publish deterministic `blue.catbird.partridge.eraLink` records.
    pub fn publishes_era_links(self) -> bool {
        matches!(self, Self::SharedUnlimited)
    }
}

/// Key-derivation mode of a Partridge v2 channel archive (`Spec §7.1`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ChannelArchiveMode {
    /// Mode A (`fromJoin`): per-epoch `epochArchiveKey` directly from MLS-Exporter.
    FromJoin,
    /// Mode B (`shared` / `rollingDays`): per-epoch `epochArchiveKey` derived from the one-way era chain.
    Shared,
}

/// Parse a canonical lowercase hyphenated UUIDv4 `conversationId` string into its exact
/// 16-byte binary form (`bytes16(conversationId)` in `Spec §7.1` DAG-CBOR contexts).
pub fn parse_conversation_id_bytes16(conversation_id: &str) -> Result<[u8; 16]> {
    if !crate::store::is_valid_uuid_v4(conversation_id) {
        return Err(Error::Malformed(
            "conversationId must be canonical lowercase UUIDv4",
        ));
    }
    let b = conversation_id.as_bytes();
    let mut hex_compact = [0u8; 32];
    hex_compact[0..8].copy_from_slice(&b[0..8]);
    hex_compact[8..12].copy_from_slice(&b[9..13]);
    hex_compact[12..16].copy_from_slice(&b[14..18]);
    hex_compact[16..20].copy_from_slice(&b[19..23]);
    hex_compact[20..32].copy_from_slice(&b[24..36]);
    let mut out = [0u8; 16];
    hex::decode_to_slice(hex_compact, &mut out)
        .map_err(|_| Error::Malformed("conversationId hex decode failed"))?;
    Ok(out)
}

/// Validate a non-fragment ATProto DID (`did:...`, no `#`, `<= 512` bytes).
pub(crate) fn validate_did(did: &str, what: &'static str) -> Result<()> {
    if did.is_empty() || !did.starts_with("did:") || did.contains('#') || did.len() > 512 {
        return Err(Error::Malformed(what));
    }
    Ok(())
}

/// Validate a Partridge v2 integer coordinate against `MAX_ARCHIVE_SAFE_INT` (`2^53 - 1`).
pub(crate) fn check_safe_int(val: u64, what: &'static str) -> Result<()> {
    if val > MAX_ARCHIVE_SAFE_INT {
        return Err(Error::Malformed(what));
    }
    Ok(())
}
