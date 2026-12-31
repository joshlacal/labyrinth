//! Partridge v2 Welcome extensions (`0xFF01` era attestation & bounded `0xFF03`
//! `history_keyring_transfer`) and byte-identical deterministic `eraLink` records
//! (`Spec §7.1`).

use std::collections::{BTreeMap, BTreeSet};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD_NO_PAD;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq as _;
use zeroize::{Zeroize, Zeroizing};

use super::era::{
    EraChainCursor, EraChainKey, EraLinkKey, EraReadSecret, EraRoot, EraState,
    derive_channel_epoch_mek_id, derive_mode_b_epoch_archive_key,
};
use super::{
    ChannelArchiveMode, ChannelHistoryVisibility, ERA_LINK_KEY_INFO_V2,
    HISTORY_KEYRING_TRANSFER_MAX_ERAS, check_safe_int, parse_conversation_id_bytes16,
};
use crate::aead::{Suite, dndk_gcm};
use crate::encoding::kdf32;
use crate::records::{Bytes, EraLinkRecord};
use crate::{Error, Result};

/// Wire version of `0xFF03` canonical DAG-CBOR [`HistoryKeyringTransfer`].
pub const HISTORY_KEYRING_TRANSFER_VERSION: u8 = 1;

/// Fixed 24-byte deterministic nonce for `eraLink(n)` (`Spec §7.1`).
///
/// Safe because `eraLinkKey = HKDF-SHA256(eraRoot(n), "", "blue.catbird.partridge.era-link.v2\0")`
/// is unique to `(conversationId, generation, eraId: n)` and encrypts ONLY one fixed plaintext
/// (`{prevGeneration, prevEraId, prevOpeningEpoch, prevEraRoot}`), making the record
/// byte-identical regardless of which eligible member publishes it.
pub const ERA_LINK_DETERMINISTIC_NONCE: [u8; dndk_gcm::NONCE_LEN] = [0u8; dndk_gcm::NONCE_LEN];

// =========================================================================
// 0xFF01 Archive Era Attestation (Spec §7.1)
// =========================================================================

/// Archive era attestation carried inside the fulfiller-signed `0xFF01` Welcome
/// GroupInfo extension on every recovery Welcome for a `channel` (`Spec §7.1`).
///
/// Safe for every recipient of a batched Welcome, including `pending_approval`
/// sibling devices: grants ONLY shard read access for the current era plus
/// `chainKey(join_epoch - opening_epoch)` (in Mode B), revealing zero pre-join secrets.
#[derive(Clone, PartialEq, Eq)]
pub struct ChannelEraAttestation {
    pub era_id: u64,
    pub opening_epoch: u64,
    pub era_read_secret: EraReadSecret,
    pub chain_key_at_join_epoch: Option<EraChainKey>,
}

impl core::fmt::Debug for ChannelEraAttestation {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ChannelEraAttestation")
            .field("era_id", &self.era_id)
            .field("opening_epoch", &self.opening_epoch)
            .field("era_read_secret", &self.era_read_secret)
            .field("chain_key_at_join_epoch", &self.chain_key_at_join_epoch)
            .finish()
    }
}

/// Wire helper accepting either ATProto `{"$bytes": "<b64>"}` OR a plain base64 string in JSON,
/// and raw byte strings in CBOR (`!is_human_readable()`).
#[derive(Clone)]
struct FlexibleBytes32([u8; 32]);

impl Serialize for FlexibleBytes32 {
    fn serialize<S: serde::Serializer>(&self, s: S) -> core::result::Result<S::Ok, S::Error> {
        Bytes::from_slice(&self.0).serialize(s)
    }
}

impl<'de> Deserialize<'de> for FlexibleBytes32 {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> core::result::Result<Self, D::Error> {
        use serde::de::Error as _;
        if !d.is_human_readable() {
            let b = Bytes::deserialize(d)?;
            let arr: [u8; 32] =
                b.0.try_into()
                    .map_err(|_| D::Error::custom("expected 32 bytes"))?;
            return Ok(Self(arr));
        }
        struct V;
        impl<'de> serde::de::Visitor<'de> for V {
            type Value = FlexibleBytes32;
            fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str("a 32-byte ATProto $bytes object or base64 string")
            }
            fn visit_str<E: serde::de::Error>(
                self,
                v: &str,
            ) -> core::result::Result<Self::Value, E> {
                let raw = STANDARD_NO_PAD
                    .decode(v.trim().trim_end_matches('='))
                    .map_err(|_| E::custom("invalid base64"))?;
                let arr: [u8; 32] = raw.try_into().map_err(|_| E::custom("expected 32 bytes"))?;
                Ok(FlexibleBytes32(arr))
            }
            fn visit_map<M: serde::de::MapAccess<'de>>(
                self,
                mut map: M,
            ) -> core::result::Result<Self::Value, M::Error> {
                let mut decoded: Option<[u8; 32]> = None;
                while let Some(key) = map.next_key::<std::borrow::Cow<'de, str>>()? {
                    if key != "$bytes" {
                        return Err(M::Error::unknown_field(&key, &["$bytes"]));
                    }
                    if decoded.is_some() {
                        return Err(M::Error::duplicate_field("$bytes"));
                    }
                    let val: std::borrow::Cow<'de, str> = map.next_value()?;
                    let raw = STANDARD_NO_PAD
                        .decode(val.trim().trim_end_matches('='))
                        .map_err(|_| M::Error::custom("invalid $bytes base64"))?;
                    let arr: [u8; 32] = raw
                        .try_into()
                        .map_err(|_| M::Error::custom("expected 32 bytes"))?;
                    decoded = Some(arr);
                }
                decoded
                    .map(FlexibleBytes32)
                    .ok_or_else(|| M::Error::missing_field("$bytes"))
            }
        }
        d.deserialize_any(V)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ChannelEraAttestationWire {
    era_id: u64,
    opening_epoch: u64,
    era_read_secret: FlexibleBytes32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    chain_key_at_join_epoch: Option<FlexibleBytes32>,
}

impl Serialize for ChannelEraAttestation {
    fn serialize<S: serde::Serializer>(&self, s: S) -> core::result::Result<S::Ok, S::Error> {
        let wire = ChannelEraAttestationWire {
            era_id: self.era_id,
            opening_epoch: self.opening_epoch,
            era_read_secret: FlexibleBytes32(*self.era_read_secret.as_bytes()),
            chain_key_at_join_epoch: self
                .chain_key_at_join_epoch
                .as_ref()
                .map(|k| FlexibleBytes32(*k.as_bytes())),
        };
        wire.serialize(s)
    }
}

impl<'de> Deserialize<'de> for ChannelEraAttestation {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> core::result::Result<Self, D::Error> {
        use serde::de::Error as _;
        let wire = ChannelEraAttestationWire::deserialize(d)?;
        if check_safe_int(wire.era_id, "eraId").is_err()
            || check_safe_int(wire.opening_epoch, "openingEpoch").is_err()
        {
            return Err(D::Error::custom("era attestation coordinate out of range"));
        }
        Ok(Self {
            era_id: wire.era_id,
            opening_epoch: wire.opening_epoch,
            era_read_secret: EraReadSecret::from_bytes(wire.era_read_secret.0),
            chain_key_at_join_epoch: wire
                .chain_key_at_join_epoch
                .map(|k| EraChainKey::from_bytes(k.0)),
        })
    }
}

impl ChannelEraAttestation {
    /// Extract the attested [`EraState`].
    pub fn era_state(&self) -> EraState {
        EraState {
            era_id: self.era_id,
            opening_epoch: self.opening_epoch,
        }
    }

    /// Encode to canonical DAG-CBOR bytes.
    pub fn encode_cbor(&self) -> Result<Vec<u8>> {
        self.era_state().validate()?;
        serde_ipld_dagcbor::to_vec(self)
            .map_err(|_| Error::Malformed("0xFF01 era attestation DAG-CBOR encode"))
    }

    /// Decode and enforce exact canonical DAG-CBOR bytes.
    pub fn decode_cbor(bytes: &[u8]) -> Result<Self> {
        let att: Self = serde_ipld_dagcbor::from_slice(bytes)
            .map_err(|_| Error::Malformed("0xFF01 era attestation DAG-CBOR decode"))?;
        att.era_state().validate()?;
        if att.encode_cbor()?.as_slice() != bytes {
            return Err(Error::Malformed(
                "non-canonical 0xFF01 era attestation DAG-CBOR",
            ));
        }
        Ok(att)
    }

    /// Validate structural consistency for a Welcome landing at `join_epoch` under `mode`.
    pub fn validate_for_join(&self, mode: ChannelArchiveMode, join_epoch: u64) -> Result<()> {
        let _step = self.era_state().step_for_epoch(join_epoch)?;
        match (mode, &self.chain_key_at_join_epoch) {
            (ChannelArchiveMode::FromJoin, None) | (ChannelArchiveMode::Shared, Some(_)) => Ok(()),
            (ChannelArchiveMode::FromJoin, Some(_)) => Err(Error::Malformed(
                "0xFF01 attestation must omit chainKeyAtJoinEpoch in fromJoin mode",
            )),
            (ChannelArchiveMode::Shared, None) => Err(Error::Malformed(
                "0xFF01 attestation requires chainKeyAtJoinEpoch in shared mode",
            )),
        }
    }

    /// Initialize a forward-only [`EraChainCursor`] at `join_epoch` (Mode B).
    pub fn to_chain_cursor(&self, join_epoch: u64) -> Result<EraChainCursor> {
        let step = self.era_state().step_for_epoch(join_epoch)?;
        let key = self
            .chain_key_at_join_epoch
            .as_ref()
            .ok_or(Error::Malformed(
                "0xFF01 attestation has no chainKeyAtJoinEpoch",
            ))?
            .clone();
        EraChainCursor::new(self.era_state(), step, key)
    }

    /// Cross-check the attested `chainKeyAtJoinEpoch` against an observed batch's `mekId`
    /// at `join_epoch` (`Spec §7.1`: on mismatch from a faulty fulfiller, treat the era's
    /// archive as unavailable and optionally commit an explicit `eraRoll`).
    pub fn verify_against_observed_mek_id(
        &self,
        conversation_id: &str,
        generation: u64,
        join_epoch: u64,
        observed_mek_id: &[u8; 12],
    ) -> Result<()> {
        let chain_key = self
            .chain_key_at_join_epoch
            .as_ref()
            .ok_or(Error::Malformed(
                "0xFF01 attestation missing chainKeyAtJoinEpoch",
            ))?;
        let _step = self.era_state().step_for_epoch(join_epoch)?;
        let epoch_key = derive_mode_b_epoch_archive_key(chain_key);
        let derived =
            derive_channel_epoch_mek_id(&epoch_key, conversation_id, generation, join_epoch)?;
        if !bool::from(derived.ct_eq(observed_mek_id)) {
            return Err(Error::MekMismatch);
        }
        Ok(())
    }
}

// =========================================================================
// 0xFF03 Bounded `history_keyring_transfer` Welcome Extension (Spec §7.1)
// =========================================================================

/// One era entry transferred inside `0xFF03` (`history_keyring_transfer`, `Spec §7.1`).
#[derive(Clone, PartialEq, Eq)]
pub struct TransferredEraEntry {
    pub generation: u64,
    pub era_id: u64,
    pub opening_epoch: u64,
    pub era_root: EraRoot,
    /// Last activity timestamp (Unix ms) carried on the wire so rolling-window channels
    /// never reset an older era's age when a joiner later re-transfers `0xFF03`.
    pub last_activity_ms: u64,
}

impl core::fmt::Debug for TransferredEraEntry {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("TransferredEraEntry")
            .field("generation", &self.generation)
            .field("era_id", &self.era_id)
            .field("opening_epoch", &self.opening_epoch)
            .field("era_root", &self.era_root)
            .field("last_activity_ms", &self.last_activity_ms)
            .finish()
    }
}

impl TransferredEraEntry {
    pub fn era_state(&self) -> EraState {
        EraState {
            era_id: self.era_id,
            opening_epoch: self.opening_epoch,
        }
    }

    pub fn validate(&self) -> Result<()> {
        check_safe_int(self.generation, "0xFF03 generation out of range")?;
        check_safe_int(self.last_activity_ms, "0xFF03 lastActivityMs out of range")?;
        self.era_state().validate()
    }
}

/// Bounded `0xFF03` (`history_keyring_transfer`) Welcome GroupInfo extension payload
/// (`Spec §7.1`, `joinAdd` batches ONLY — never sibling `add` or `replace`).
///
/// Carries at most 256 most recent eras, strictly newest-first (`(generation, era_id)`
/// strictly descending), always starting with the current era's `eraRoot`.
#[derive(Clone, PartialEq, Eq)]
pub struct HistoryKeyringTransfer {
    pub eras: Vec<TransferredEraEntry>,
}

impl core::fmt::Debug for HistoryKeyringTransfer {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HistoryKeyringTransfer")
            .field("era_count", &self.eras.len())
            .field(
                "newest",
                &self.eras.first().map(|e| (e.generation, e.era_id)),
            )
            .field(
                "oldest",
                &self.eras.last().map(|e| (e.generation, e.era_id)),
            )
            .finish()
    }
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct TransferredEraWire {
    generation: u64,
    era_id: u64,
    opening_epoch: u64,
    #[serde(with = "serde_bytes")]
    era_root: Vec<u8>,
    last_activity_ms: u64,
}

impl Drop for TransferredEraWire {
    fn drop(&mut self) {
        self.era_root.zeroize();
    }
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct HistoryKeyringTransferWire {
    v: u8,
    eras: Vec<TransferredEraWire>,
}

impl HistoryKeyringTransfer {
    /// Enforce the `D-2` / `O13` Welcome batch composition rule (`Spec §6.3`, `§7.1`):
    /// `0xFF03` may ONLY ride a Welcome batch containing `joinAdd` requests and ZERO
    /// same-DID sibling `add` or `replace` requests.
    pub fn ensure_allowed_for_welcome_batch(
        has_join_add: bool,
        has_sibling_add_or_replace: bool,
    ) -> Result<()> {
        if !has_join_add || has_sibling_add_or_replace {
            return Err(Error::Forbidden);
        }
        Ok(())
    }

    /// Construct a bounded, canonical newest-first `0xFF03` payload from `eras`, capping at
    /// [`HISTORY_KEYRING_TRANSFER_MAX_ERAS`] (256) and requiring that the newest entry matches
    /// `(current_generation, current_era)`.
    pub fn from_eras_bounded(
        eras: impl IntoIterator<Item = TransferredEraEntry>,
        current_generation: u64,
        current_era: EraState,
    ) -> Result<Self> {
        check_safe_int(current_generation, "current_generation out of range")?;
        current_era.validate()?;

        let mut dedup: BTreeMap<(u64, u64), TransferredEraEntry> = BTreeMap::new();
        for entry in eras {
            entry.validate()?;
            let key = (entry.generation, entry.era_id);
            if key > (current_generation, current_era.era_id) {
                return Err(Error::Malformed(
                    "0xFF03 contains era newer than current era",
                ));
            }
            if let Some(existing) = dedup.get(&key) {
                if existing != &entry {
                    return Err(Error::Malformed("0xFF03 conflicting duplicate era entry"));
                }
            } else {
                dedup.insert(key, entry);
            }
        }

        // Order strictly newest-first and cap at 256 most recent eras.
        let ordered: Vec<TransferredEraEntry> = dedup
            .into_values()
            .rev()
            .take(HISTORY_KEYRING_TRANSFER_MAX_ERAS)
            .collect();

        let Some(newest) = ordered.first() else {
            return Err(Error::Malformed("0xFF03 transfer cannot be empty"));
        };
        if newest.generation != current_generation
            || newest.era_id != current_era.era_id
            || newest.opening_epoch != current_era.opening_epoch
        {
            return Err(Error::Malformed(
                "0xFF03 newest entry must match current era",
            ));
        }

        let transfer = Self { eras: ordered };
        transfer.validate()?;
        Ok(transfer)
    }

    /// Filter eras for a `rollingDays` channel (`Spec §7.1`): keeps eras whose
    /// `last_activity_ms >= window_cutoff_local_ms` PLUS always includes the current era,
    /// ordered newest-first and capped at 256 eras.
    pub fn from_rolling_window(
        eras: impl IntoIterator<Item = TransferredEraEntry>,
        window_cutoff_local_ms: u64,
        current_generation: u64,
        current_era: EraState,
    ) -> Result<Self> {
        let filtered = eras.into_iter().filter(|entry| {
            let is_current =
                entry.generation == current_generation && entry.era_id == current_era.era_id;
            is_current || entry.last_activity_ms >= window_cutoff_local_ms
        });
        Self::from_eras_bounded(filtered, current_generation, current_era)
    }

    /// Validate structural invariants (non-empty, `<= 256` entries, strictly newest-first).
    pub fn validate(&self) -> Result<()> {
        if self.eras.is_empty() || self.eras.len() > HISTORY_KEYRING_TRANSFER_MAX_ERAS {
            return Err(Error::Malformed("0xFF03 era count out of range (1..=256)"));
        }
        for e in &self.eras {
            e.validate()?;
        }
        for w in self.eras.windows(2) {
            let cur = (w[0].generation, w[0].era_id);
            let next = (w[1].generation, w[1].era_id);
            if cur <= next {
                return Err(Error::Malformed(
                    "0xFF03 eras must be strictly descending (newest first)",
                ));
            }
            if w[0].generation == w[1].generation && w[0].opening_epoch <= w[1].opening_epoch {
                return Err(Error::Malformed(
                    "0xFF03 openingEpoch must decrease for older eras in the same generation",
                ));
            }
        }
        Ok(())
    }

    /// Encode into compact canonical DAG-CBOR bytes for MLS `UnknownExtension(0xFF03, ...)`.
    pub fn encode_cbor(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let wire = HistoryKeyringTransferWire {
            v: HISTORY_KEYRING_TRANSFER_VERSION,
            eras: self
                .eras
                .iter()
                .map(|e| TransferredEraWire {
                    generation: e.generation,
                    era_id: e.era_id,
                    opening_epoch: e.opening_epoch,
                    era_root: e.era_root.as_bytes().to_vec(),
                    last_activity_ms: e.last_activity_ms,
                })
                .collect(),
        };
        serde_ipld_dagcbor::to_vec(&wire).map_err(|_| Error::Malformed("0xFF03 DAG-CBOR encode"))
    }

    /// Decode and strictly validate canonical DAG-CBOR `0xFF03` bytes.
    pub fn decode_cbor(bytes: &[u8]) -> Result<Self> {
        let wire: HistoryKeyringTransferWire = serde_ipld_dagcbor::from_slice(bytes)
            .map_err(|_| Error::Malformed("0xFF03 DAG-CBOR decode"))?;
        if wire.v != HISTORY_KEYRING_TRANSFER_VERSION {
            return Err(Error::Unsupported(wire.v));
        }
        if wire.eras.is_empty() || wire.eras.len() > HISTORY_KEYRING_TRANSFER_MAX_ERAS {
            return Err(Error::Malformed("0xFF03 era count out of range (1..=256)"));
        }
        let mut eras = Vec::with_capacity(wire.eras.len());
        for item in &wire.eras {
            let root_arr: [u8; 32] = item
                .era_root
                .as_slice()
                .try_into()
                .map_err(|_| Error::Malformed("0xFF03 eraRoot must be 32 bytes"))?;
            eras.push(TransferredEraEntry {
                generation: item.generation,
                era_id: item.era_id,
                opening_epoch: item.opening_epoch,
                era_root: EraRoot::from_bytes(root_arr),
                last_activity_ms: item.last_activity_ms,
            });
        }
        let transfer = Self { eras };
        transfer.validate()?;
        if transfer.encode_cbor()?.as_slice() != bytes {
            return Err(Error::Malformed("non-canonical 0xFF03 DAG-CBOR"));
        }
        Ok(transfer)
    }
}

// =========================================================================
// Deterministic `eraLink(n)` AEAD & Link Walking (Spec §7.1)
// =========================================================================

/// Plaintext payload sealed inside deterministic `eraLink(n)` (`Spec §7.1`):
/// `{ prevGeneration, prevEraId, prevOpeningEpoch, prevEraRoot }`.
#[derive(Clone, PartialEq, Eq)]
pub struct EraLinkTarget {
    pub prev_generation: u64,
    pub prev_era_id: u64,
    pub prev_opening_epoch: u64,
    pub prev_era_root: EraRoot,
}

impl core::fmt::Debug for EraLinkTarget {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("EraLinkTarget")
            .field("prev_generation", &self.prev_generation)
            .field("prev_era_id", &self.prev_era_id)
            .field("prev_opening_epoch", &self.prev_opening_epoch)
            .field("prev_era_root", &self.prev_era_root)
            .finish()
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct EraLinkAadWire<'a> {
    #[serde(with = "serde_bytes")]
    conversation_id: &'a [u8; 16],
    generation: u64,
    era_id: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct EraLinkPlaintextWire {
    prev_generation: u64,
    prev_era_id: u64,
    prev_opening_epoch: u64,
    #[serde(with = "serde_bytes")]
    prev_era_root: Vec<u8>,
}

impl Drop for EraLinkPlaintextWire {
    fn drop(&mut self) {
        self.prev_era_root.zeroize();
    }
}

/// Returns `true` iff `blue.catbird.partridge.eraLink` records should be published for
/// this channel (`true` for unlimited `shared`, `false` for `rollingDays` and `fromJoin`).
pub const fn should_publish_era_link(visibility: ChannelHistoryVisibility) -> bool {
    matches!(visibility, ChannelHistoryVisibility::SharedUnlimited)
}

/// Derive the 32-byte deterministic `eraLink(n)` AEAD key from `eraRoot(n)`:
/// `HKDF-SHA256(ikm = eraRoot(n), salt = "", info = "blue.catbird.partridge.era-link.v2\0")`.
pub fn derive_era_link_key(current_era_root: &EraRoot) -> EraLinkKey {
    EraLinkKey::from_bytes(kdf32(
        current_era_root.as_bytes(),
        Some(b""),
        ERA_LINK_KEY_INFO_V2,
    ))
}

/// Canonical DAG-CBOR AAD for `eraLink(n)`:
/// `canonical-DAG-CBOR({ "conversationId": bytes16, "generation": generation, "eraId": eraId })`.
pub fn era_link_aad(conversation_id: &str, generation: u64, era_id: u64) -> Result<Vec<u8>> {
    let cid_bytes = parse_conversation_id_bytes16(conversation_id)?;
    check_safe_int(generation, "eraLink generation out of range")?;
    if era_id == 0 {
        return Err(Error::Malformed("eraLink eraId must be >= 1"));
    }
    check_safe_int(era_id, "eraLink eraId out of range")?;
    serde_ipld_dagcbor::to_vec(&EraLinkAadWire {
        conversation_id: &cid_bytes,
        generation,
        era_id,
    })
    .map_err(|_| Error::Malformed("eraLink AAD DAG-CBOR encode"))
}

fn validate_era_link_step(generation: u64, era_id: u64, prev: &EraLinkTarget) -> Result<()> {
    check_safe_int(generation, "eraLink generation out of range")?;
    check_safe_int(era_id, "eraLink eraId out of range")?;
    check_safe_int(prev.prev_generation, "eraLink prevGeneration out of range")?;
    check_safe_int(prev.prev_era_id, "eraLink prevEraId out of range")?;
    check_safe_int(
        prev.prev_opening_epoch,
        "eraLink prevOpeningEpoch out of range",
    )?;
    if era_id == 0 {
        return Err(Error::Malformed("eraLink eraId must be >= 1"));
    }
    if prev.prev_generation > generation {
        return Err(Error::Malformed("eraLink prevGeneration > generation"));
    }
    if prev.prev_generation == generation && prev.prev_era_id >= era_id {
        return Err(Error::Malformed(
            "eraLink prevEraId must be strictly less than eraId within a generation",
        ));
    }
    Ok(())
}

/// Deterministically encrypt `eraLink(n)` under `eraRoot(n)` (`Spec §7.1`).
///
/// Output layout: `0x02 (Suite::DndkGcm) || [0u8; 24] || C || T(16) || KC(32)`.
/// Guaranteed byte-identical regardless of which eligible member produces it.
pub fn seal_era_link(
    conversation_id: &str,
    generation: u64,
    era_id: u64,
    current_era_root: &EraRoot,
    prev: &EraLinkTarget,
) -> Result<Vec<u8>> {
    validate_era_link_step(generation, era_id, prev)?;
    let key = derive_era_link_key(current_era_root);
    let aad = era_link_aad(conversation_id, generation, era_id)?;
    let plaintext = Zeroizing::new(
        serde_ipld_dagcbor::to_vec(&EraLinkPlaintextWire {
            prev_generation: prev.prev_generation,
            prev_era_id: prev.prev_era_id,
            prev_opening_epoch: prev.prev_opening_epoch,
            prev_era_root: prev.prev_era_root.as_bytes().to_vec(),
        })
        .map_err(|_| Error::Malformed("eraLink plaintext DAG-CBOR encode"))?,
    );
    let body = dndk_gcm::encrypt_with_nonce(
        key.as_bytes(),
        &ERA_LINK_DETERMINISTIC_NONCE,
        &aad,
        plaintext.as_slice(),
    )?;
    let mut out = Vec::with_capacity(1 + ERA_LINK_DETERMINISTIC_NONCE.len() + body.len());
    out.push(Suite::DndkGcm as u8);
    out.extend_from_slice(&ERA_LINK_DETERMINISTIC_NONCE);
    out.extend_from_slice(&body);
    Ok(out)
}

/// Decrypt and strictly validate a deterministic `eraLink(n)` ciphertext under `eraRoot(n)`.
pub fn open_era_link(
    conversation_id: &str,
    generation: u64,
    era_id: u64,
    current_era_root: &EraRoot,
    ciphertext: &[u8],
) -> Result<EraLinkTarget> {
    let suite_byte = *ciphertext
        .first()
        .ok_or(Error::Malformed("empty eraLink ciphertext"))?;
    if suite_byte != Suite::DndkGcm as u8 {
        return Err(Error::Unsupported(suite_byte));
    }
    let rest = &ciphertext[1..];
    let (nonce, body) = rest
        .split_first_chunk::<{ dndk_gcm::NONCE_LEN }>()
        .ok_or(Error::Malformed("eraLink ciphertext shorter than nonce"))?;
    if !bool::from(nonce.ct_eq(&ERA_LINK_DETERMINISTIC_NONCE)) {
        return Err(Error::Malformed("eraLink nonce must be deterministic zero"));
    }
    let key = derive_era_link_key(current_era_root);
    let aad = era_link_aad(conversation_id, generation, era_id)?;
    let plaintext = Zeroizing::new(dndk_gcm::decrypt_with_nonce(
        key.as_bytes(),
        nonce,
        &aad,
        body,
    )?);
    let wire: EraLinkPlaintextWire = serde_ipld_dagcbor::from_slice(plaintext.as_slice())
        .map_err(|_| Error::Malformed("eraLink plaintext DAG-CBOR decode"))?;
    let prev_root_arr: [u8; 32] = wire
        .prev_era_root
        .as_slice()
        .try_into()
        .map_err(|_| Error::Malformed("eraLink prevEraRoot must be 32 bytes"))?;
    // Enforce strict canonical DAG-CBOR plaintext encoding.
    let canonical = Zeroizing::new(
        serde_ipld_dagcbor::to_vec(&wire)
            .map_err(|_| Error::Malformed("eraLink plaintext DAG-CBOR re-encode"))?,
    );
    if canonical.as_slice() != plaintext.as_slice() {
        return Err(Error::Malformed("non-canonical eraLink plaintext DAG-CBOR"));
    }
    let target = EraLinkTarget {
        prev_generation: wire.prev_generation,
        prev_era_id: wire.prev_era_id,
        prev_opening_epoch: wire.prev_opening_epoch,
        prev_era_root: EraRoot::from_bytes(prev_root_arr),
    };
    validate_era_link_step(generation, era_id, &target)?;
    Ok(target)
}

/// Seal a deterministic `blue.catbird.partridge.eraLink` ATProto Space record.
#[allow(clippy::too_many_arguments)]
pub fn seal_era_link_record(
    conversation_id: &str,
    generation: u64,
    era_id: u64,
    opening_epoch: u64,
    current_era_root: &EraRoot,
    prev: &EraLinkTarget,
    created_at: String,
) -> Result<EraLinkRecord> {
    if prev.prev_generation == generation && prev.prev_opening_epoch >= opening_epoch {
        return Err(Error::Malformed(
            "eraLink prevOpeningEpoch must be < openingEpoch within a generation",
        ));
    }
    let ct = seal_era_link(conversation_id, generation, era_id, current_era_root, prev)?;
    EraLinkRecord::new(
        conversation_id,
        generation,
        era_id,
        opening_epoch,
        ct,
        created_at,
    )
}

/// Open and validate a `blue.catbird.partridge.eraLink` ATProto Space record under `current_era_root`.
pub fn open_era_link_record(
    record: &EraLinkRecord,
    current_era_root: &EraRoot,
) -> Result<EraLinkTarget> {
    record.check()?;
    let target = open_era_link(
        &record.conversation_id,
        record.generation,
        record.era_id,
        current_era_root,
        &record.ciphertext.0,
    )?;
    if target.prev_generation == record.generation
        && target.prev_opening_epoch >= record.opening_epoch
    {
        return Err(Error::Malformed(
            "eraLink prevOpeningEpoch must be < openingEpoch within a generation",
        ));
    }
    Ok(target)
}

/// Walk backward from `(start_generation, start_era, start_root)` through available
/// deterministic `eraLink` ciphertexts, returning all recovered eras in strictly
/// newest-first order (starting with the supplied starting era).
///
/// Stops cleanly when `era_id == 0`, when `fetch_link(gen, era_id)` returns `None`,
/// or after `max_hops` links. Fails closed on corrupted links or cycles.
pub fn walk_era_links<F>(
    conversation_id: &str,
    start_generation: u64,
    start_era: EraState,
    start_root: &EraRoot,
    mut fetch_link: F,
    max_hops: usize,
) -> Result<Vec<TransferredEraEntry>>
where
    F: FnMut(u64, u64) -> Option<Vec<u8>>,
{
    let _ = parse_conversation_id_bytes16(conversation_id)?;
    check_safe_int(start_generation, "generation out of range")?;
    start_era.validate()?;

    let mut out = vec![TransferredEraEntry {
        generation: start_generation,
        era_id: start_era.era_id,
        opening_epoch: start_era.opening_epoch,
        era_root: start_root.clone(),
        last_activity_ms: 0,
    }];
    let mut visited: BTreeSet<(u64, u64)> = BTreeSet::new();
    visited.insert((start_generation, start_era.era_id));

    let mut cur_gen = start_generation;
    let mut cur_era = start_era;
    let mut cur_root = start_root.clone();

    for _ in 0..max_hops {
        if cur_era.era_id == 0 {
            break;
        }
        let Some(ct) = fetch_link(cur_gen, cur_era.era_id) else {
            break;
        };
        let prev = open_era_link(conversation_id, cur_gen, cur_era.era_id, &cur_root, &ct)?;
        if prev.prev_generation == cur_gen && prev.prev_opening_epoch >= cur_era.opening_epoch {
            return Err(Error::Malformed(
                "eraLink walk encountered non-decreasing openingEpoch",
            ));
        }
        let prev_key = (prev.prev_generation, prev.prev_era_id);
        if !visited.insert(prev_key) {
            return Err(Error::Malformed("eraLink cycle detected"));
        }
        out.push(TransferredEraEntry {
            generation: prev.prev_generation,
            era_id: prev.prev_era_id,
            opening_epoch: prev.prev_opening_epoch,
            era_root: prev.prev_era_root.clone(),
            last_activity_ms: 0,
        });
        cur_gen = prev.prev_generation;
        cur_era = EraState {
            era_id: prev.prev_era_id,
            opening_epoch: prev.prev_opening_epoch,
        };
        cur_root = prev.prev_era_root;
    }

    Ok(out)
}
