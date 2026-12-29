//! Partridge v2 archive eras, one-way era key chain, Mode A / Mode B epoch key
//! derivation, per-era shard capability helpers, and v6 single-epoch channel batches
//! (`Spec §7.1–§7.2`).

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use subtle::ConstantTimeEq as _;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use super::{
    ChannelArchiveMode, ChannelEraAttestation, EPOCH_MEK_ID_INFO_V2, ERA_CHAIN_INIT_INFO_V2,
    ERA_CHAIN_STEP_DOMAIN_V2, ERA_MSG_KEY_INFO_V2, ERA_READ_SECRET_INFO_V2,
    ERA_ROLL_ADVISORY_AGE_MS, ERA_ROLL_ADVISORY_EPOCHS, MAX_ERA_CHAIN_STEPS,
    SENDER_BATCH_KEY_INFO_V2, check_safe_int, parse_conversation_id_bytes16, validate_did,
};
use crate::encoding::{kdf, kdf32};
use crate::mek::Mek;
use crate::message::{
    ArchivedReceipt, MlsTranscriptBinding, SealedMessage, open_sender_committed_with_binding,
    seal_sender_mls_bound,
};
use crate::records::{BATCH_BYTE_BUDGET, Batch, MAX_BATCH_ITEMS, SealedMessageDef};
use crate::sign::TransportSigner;
use crate::store::space::SpaceRef;
use crate::{Error, Result};

macro_rules! secret_bytes32 {
    ($(#[$meta:meta])* $name:ident) => {
        $(#[$meta])*
        #[derive(Clone, Zeroize, ZeroizeOnDrop)]
        pub struct $name([u8; 32]);

        impl $name {
            pub fn from_bytes(bytes: [u8; 32]) -> Self {
                Self(bytes)
            }

            pub fn as_bytes(&self) -> &[u8; 32] {
                &self.0
            }
        }

        impl PartialEq for $name {
            fn eq(&self, other: &Self) -> bool {
                bool::from(self.0.ct_eq(&other.0))
            }
        }

        impl Eq for $name {}

        impl core::fmt::Debug for $name {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str(concat!(stringify!($name), "(<redacted>)"))
            }
        }
    };
}

secret_bytes32!(
    /// 32-byte `eraRoot` exported from MLS in the era's `openingEpoch` (`Spec §7.1`).
    EraRoot
);
secret_bytes32!(
    /// 32-byte `eraReadSecret` seeding the per-era shard Ed25519 read capability (`Spec §7.1–§7.2`).
    EraReadSecret
);
secret_bytes32!(
    /// 32-byte one-way era chain key `chainKey(s)` (`Spec §7.1`).
    EraChainKey
);
secret_bytes32!(
    /// 32-byte per-epoch `epochArchiveKey` (Mode A from MLS-Exporter or Mode B from `chainKey(s)`).
    EpochArchiveKey
);
secret_bytes32!(
    /// 32-byte per-writer `senderBatchKey` derived from `epochArchiveKey` and `writerDid`.
    SenderBatchKey
);
secret_bytes32!(
    /// 32-byte deterministic `eraLink(n)` AEAD key derived from `eraRoot(n)`.
    EraLinkKey
);

/// Deterministic archive era coordinate tracked from the signed control log (`Spec §7.1`).
///
/// Starts at `EraState { era_id: 0, opening_epoch: 0 }` on generation creation or reset.
/// NEVER consumes wall-clock or server-supplied timestamps.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EraState {
    pub era_id: u64,
    pub opening_epoch: u64,
}

/// Closed set of signed, sequenced transition kinds evaluated by [`EraState::apply_transition`]
/// (`Spec §7.1`). Deliberately carries ZERO wall-clock or server timestamp fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EraTransition {
    // --- Era-rolling transitions (exact 4 causes per Spec §7.1) ---
    /// (1) Participant removal (`removeParticipant`).
    RemoveParticipant,
    /// (2) Voluntary leave fulfillment (member departs).
    LeaveFulfillment,
    /// (3) Removal of a leaf whose device registration has been revoked (lost/stolen device).
    RevokedDeviceLeafRemoval,
    /// (4) Explicit signed `eraRoll: true` flag on a Commit transition body.
    ExplicitEraRoll,

    // --- Non-rolling transitions (NEVER roll the era) ---
    /// `joinAdd` leaf recovery fulfillment (without `eraRoll: true`).
    JoinAdd,
    /// Sibling `add` leaf recovery fulfillment (without `eraRoll: true`).
    Add,
    /// Same-device `replace` leaf recovery fulfillment (without `eraRoll: true`).
    Replace,
    /// Dormant-leaf cleanup of a still-registered device (without `eraRoll: true`).
    DormantLeafCleanup,
    /// PCS / tree-healing `self_update` Commit (without `eraRoll: true`).
    SelfUpdate,
    /// Encrypted `GroupMetadataV1` transition (without `eraRoll: true`).
    MetadataTransition,
}

impl EraTransition {
    /// Returns `true` iff this signed transition kind rolls the archive era (`Spec §7.1`).
    pub const fn rolls_era(self) -> bool {
        matches!(
            self,
            Self::RemoveParticipant
                | Self::LeaveFulfillment
                | Self::RevokedDeviceLeafRemoval
                | Self::ExplicitEraRoll
        )
    }
}

/// Factored deterministic inputs extracted from a single signed, sequenced Commit
/// (including batched `signedBatchMembershipFulfillment` transitions, `Spec §7.1`).
///
/// Deliberately contains ZERO wall-clock or server timestamp fields.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CommitEraFactors {
    /// Commit removes a participant (`removeParticipant`).
    pub has_remove_participant: bool,
    /// Commit fulfills a member leave (`leaveCommitFulfillment` / batch leave).
    pub has_leave_fulfillment: bool,
    /// Commit removes a leaf whose `blue.catbird.chat.device` registration is revoked.
    pub has_revoked_device_leaf_removal: bool,
    /// Commit's signed transition body sets `eraRoll: true`.
    pub explicit_era_roll: bool,
    /// Non-rolling: Commit fulfills a `joinAdd`.
    pub has_join_add: bool,
    /// Non-rolling: Commit fulfills a sibling `add`.
    pub has_sibling_add: bool,
    /// Non-rolling: Commit fulfills a same-device `replace`.
    pub has_replace: bool,
    /// Non-rolling: Commit cleans up a dormant leaf of a still-registered device.
    pub has_dormant_still_registered_cleanup: bool,
    /// Non-rolling: Commit is a `self_update`.
    pub is_self_update: bool,
    /// Non-rolling: Transition is a `metadataTransition`.
    pub is_metadata_transition: bool,
}

impl CommitEraFactors {
    /// Returns `true` iff any of the four closed era-rolling causes is set (`Spec §7.1`).
    pub const fn rolls_era(&self) -> bool {
        self.has_remove_participant
            || self.has_leave_fulfillment
            || self.has_revoked_device_leaf_removal
            || self.explicit_era_roll
    }
}

impl EraState {
    /// Initial era state at channel creation or generation reset (`era_id = 0, opening_epoch = 0`).
    pub const fn genesis() -> Self {
        Self {
            era_id: 0,
            opening_epoch: 0,
        }
    }

    /// Validate coordinate bounds against `MAX_ARCHIVE_SAFE_INT`.
    pub fn validate(&self) -> Result<()> {
        check_safe_int(self.era_id, "eraId out of range")?;
        check_safe_int(self.opening_epoch, "openingEpoch out of range")?;
        Ok(())
    }

    /// Compute the one-way chain step `s = epoch - opening_epoch`, failing closed if `epoch < opening_epoch`.
    pub fn step_for_epoch(&self, epoch: u64) -> Result<u64> {
        self.validate()?;
        check_safe_int(epoch, "epoch out of range")?;
        epoch
            .checked_sub(self.opening_epoch)
            .ok_or(Error::WrongEpoch)
    }

    /// Deterministically advance `EraState` on a single closed signed [`EraTransition`].
    ///
    /// Returns `(next_state, did_roll)`. Takes ZERO wall-clock or server timestamp arguments.
    pub fn apply_transition(
        &self,
        transition: EraTransition,
        next_epoch: u64,
    ) -> Result<(Self, bool)> {
        self.apply_roll_flag(transition.rolls_era(), next_epoch)
    }

    /// Deterministically advance `EraState` on a factored signed Commit ([`CommitEraFactors`]).
    ///
    /// Returns `(next_state, did_roll)`. Takes ZERO wall-clock or server timestamp arguments.
    pub fn apply_commit_factors(
        &self,
        factors: &CommitEraFactors,
        next_epoch: u64,
    ) -> Result<(Self, bool)> {
        self.apply_roll_flag(factors.rolls_era(), next_epoch)
    }

    fn apply_roll_flag(&self, should_roll: bool, next_epoch: u64) -> Result<(Self, bool)> {
        self.validate()?;
        check_safe_int(next_epoch, "next_epoch out of range")?;
        if should_roll {
            if next_epoch <= self.opening_epoch {
                return Err(Error::WrongEpoch);
            }
            let next_era_id = self
                .era_id
                .checked_add(1)
                .ok_or(Error::Malformed("eraId overflow"))?;
            check_safe_int(next_era_id, "eraId out of range")?;
            Ok((
                Self {
                    era_id: next_era_id,
                    opening_epoch: next_epoch,
                },
                true,
            ))
        } else {
            if next_epoch < self.opening_epoch {
                return Err(Error::WrongEpoch);
            }
            Ok((*self, false))
        }
    }
}

/// Committer-side advisory check (`Spec §7.1`): returns `true` when an active leaf
/// authoring a new Commit SHOULD set the explicit signed `eraRoll: true` flag because
/// the era is at least 30 days old by the committer's local clock OR has spanned at least
/// 4,096 epochs.
///
/// **WARNING:** Receivers MUST NEVER call this function to decide whether an era rolled.
/// Receivers advance [`EraState`] strictly via signed transition kinds and the signed
/// `eraRoll` flag.
pub fn should_committer_request_era_roll(
    era: EraState,
    current_epoch: u64,
    era_opened_local_ms: Option<u64>,
    local_now_ms: u64,
) -> bool {
    if current_epoch.saturating_sub(era.opening_epoch) >= ERA_ROLL_ADVISORY_EPOCHS {
        return true;
    }
    era_opened_local_ms
        .is_some_and(|opened| local_now_ms.saturating_sub(opened) >= ERA_ROLL_ADVISORY_AGE_MS)
}

// =========================================================================
// Canonical DAG-CBOR Exporter Contexts & Key Derivations (Spec §7.1)
// =========================================================================

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct EraRootExporterContextWire<'a> {
    #[serde(with = "serde_bytes")]
    conversation_id: &'a [u8; 16],
    generation: u64,
    era_id: u64,
    opening_epoch: u64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ChannelEpochExporterContextWire<'a> {
    #[serde(with = "serde_bytes")]
    conversation_id: &'a [u8; 16],
    generation: u64,
    epoch: u64,
}

/// Build the canonical DAG-CBOR `context` passed to MLS-Exporter with label
/// [`super::MLS_EXPORTER_LABEL_ERA_ROOT_V2`] (`"blue.catbird.partridge.history-era-root.v2"`)
/// to derive the 32-byte `eraRoot` (`Spec §7.1`).
///
/// Map keys are sorted in RFC 8949 / IPLD DAG-CBOR canonical order
/// (`eraId`, `generation`, `openingEpoch`, `conversationId`).
pub fn era_root_exporter_context(
    conversation_id: &str,
    generation: u64,
    era: EraState,
) -> Result<Vec<u8>> {
    let cid_bytes = parse_conversation_id_bytes16(conversation_id)?;
    check_safe_int(generation, "generation out of range")?;
    era.validate()?;
    serde_ipld_dagcbor::to_vec(&EraRootExporterContextWire {
        conversation_id: &cid_bytes,
        generation,
        era_id: era.era_id,
        opening_epoch: era.opening_epoch,
    })
    .map_err(|_| Error::Malformed("eraRoot exporter context DAG-CBOR encode"))
}

/// Build the canonical DAG-CBOR `context` used for:
/// 1. Mode A (`fromJoin`) MLS-Exporter with label [`super::MLS_EXPORTER_LABEL_CHANNEL_EPOCH_V2`]
///    (`"blue.catbird.partridge.channel-epoch.v2"`) to derive `epochArchiveKey` (32 bytes), AND
/// 2. The trailing CBOR bytes of [`derive_channel_epoch_mek_id`] (`Spec §7.1`).
///
/// Map keys are sorted in RFC 8949 / IPLD DAG-CBOR canonical order
/// (`epoch`, `generation`, `conversationId`).
pub fn channel_epoch_exporter_context(
    conversation_id: &str,
    generation: u64,
    epoch: u64,
) -> Result<Vec<u8>> {
    let cid_bytes = parse_conversation_id_bytes16(conversation_id)?;
    check_safe_int(generation, "generation out of range")?;
    check_safe_int(epoch, "epoch out of range")?;
    serde_ipld_dagcbor::to_vec(&ChannelEpochExporterContextWire {
        conversation_id: &cid_bytes,
        generation,
        epoch,
    })
    .map_err(|_| Error::Malformed("channel epoch exporter context DAG-CBOR encode"))
}

/// `eraReadSecret = HKDF-SHA256(ikm = eraRoot, salt = "", info = "blue.catbird.partridge.era-read.v2\0")`.
pub fn derive_era_read_secret(era_root: &EraRoot) -> EraReadSecret {
    EraReadSecret::from_bytes(kdf32(
        era_root.as_bytes(),
        Some(b""),
        ERA_READ_SECRET_INFO_V2,
    ))
}

/// `chainKey(0) = HKDF-SHA256(ikm = eraRoot, salt = "", info = "blue.catbird.partridge.era-chain.v2\0")`.
pub fn derive_era_chain_key_0(era_root: &EraRoot) -> EraChainKey {
    EraChainKey::from_bytes(kdf32(
        era_root.as_bytes(),
        Some(b""),
        ERA_CHAIN_INIT_INFO_V2,
    ))
}

/// One-way chain step: `chainKey(s + 1) = SHA256("blue.catbird.partridge.era-chain-step.v2\0" || chainKey(s))`.
pub fn step_era_chain_key(chain_key: &EraChainKey) -> EraChainKey {
    let mut hasher = Sha256::new();
    hasher.update(ERA_CHAIN_STEP_DOMAIN_V2);
    hasher.update(chain_key.as_bytes());
    EraChainKey::from_bytes(hasher.finalize().into())
}

/// Derive `chainKey(step)` from `eraRoot`, bounded by [`MAX_ERA_CHAIN_STEPS`].
pub fn derive_era_chain_key(era_root: &EraRoot, step: u64) -> Result<EraChainKey> {
    if step > MAX_ERA_CHAIN_STEPS {
        return Err(Error::Malformed(
            "era chain step exceeds MAX_ERA_CHAIN_STEPS",
        ));
    }
    let mut cur = derive_era_chain_key_0(era_root);
    for _ in 0..step {
        cur = step_era_chain_key(&cur);
    }
    Ok(cur)
}

/// Mode B (`shared` / `rollingDays`) epoch archive key:
/// `epochArchiveKey = HKDF-SHA256(ikm = chainKey(s), salt = "", info = "blue.catbird.partridge.era-msg.v2\0")`.
pub fn derive_mode_b_epoch_archive_key(chain_key: &EraChainKey) -> EpochArchiveKey {
    EpochArchiveKey::from_bytes(kdf32(chain_key.as_bytes(), Some(b""), ERA_MSG_KEY_INFO_V2))
}

/// Per-writer batch key (`Spec §7.1`):
/// `senderBatchKey = HKDF-SHA256(ikm = epochArchiveKey, salt = "", info = "blue.catbird.partridge.sender-batch.v2\0" || UTF8(writerDid))`.
///
/// For original sends, `writer_did` is the sender's DID; for deterministic `k=2` witness
/// copies written to the witness's shard, `writer_did` is the witness's DID.
pub fn derive_sender_batch_key(
    epoch_archive_key: &EpochArchiveKey,
    writer_did: &str,
) -> Result<SenderBatchKey> {
    validate_did(writer_did, "senderBatchKey writerDid invalid")?;
    let mut info = Vec::with_capacity(SENDER_BATCH_KEY_INFO_V2.len() + writer_did.len());
    info.extend_from_slice(SENDER_BATCH_KEY_INFO_V2);
    info.extend_from_slice(writer_did.as_bytes());
    Ok(SenderBatchKey::from_bytes(kdf32(
        epoch_archive_key.as_bytes(),
        Some(b""),
        &info,
    )))
}

/// Deterministic 12-byte epoch `mekId` (`Spec §7.1`, zero `blue.catbird.partridge.mek` records):
/// `mekId = HKDF-SHA256(ikm = epochArchiveKey, salt = "", info = "blue.catbird.partridge.epoch-mek-id.v2\0" || canonical-DAG-CBOR({conversationId: bytes16, generation, epoch}))[0..12]`.
pub fn derive_channel_epoch_mek_id(
    epoch_archive_key: &EpochArchiveKey,
    conversation_id: &str,
    generation: u64,
    epoch: u64,
) -> Result<[u8; 12]> {
    let ctx = channel_epoch_exporter_context(conversation_id, generation, epoch)?;
    let mut info = Vec::with_capacity(EPOCH_MEK_ID_INFO_V2.len() + ctx.len());
    info.extend_from_slice(EPOCH_MEK_ID_INFO_V2);
    info.extend_from_slice(&ctx);
    let mut out = [0u8; 12];
    kdf(epoch_archive_key.as_bytes(), Some(b""), &info, &mut out);
    Ok(out)
}

/// Canonical Partridge v2 per-era owner-authority shard Space URI (`Spec §7.2`):
/// `at:space/{writerDid}/blue.catbird.partridge.conversation/{conversationId}-{generation}-{eraId}`.
pub fn channel_era_space_uri(
    writer_did: &str,
    conversation_id: &str,
    generation: u64,
    era_id: u64,
) -> String {
    labyrinth_protocol::capability::channel_era_space_uri(
        writer_did,
        conversation_id,
        generation,
        era_id,
    )
}

/// Validated [`SpaceRef`] for a Partridge v2 per-era owner-authority conversation shard.
pub fn channel_era_space_ref(
    writer_did: &str,
    conversation_id: &str,
    generation: u64,
    era_id: u64,
) -> Result<SpaceRef> {
    validate_did(writer_did, "channel era shard writerDid invalid")?;
    let _ = parse_conversation_id_bytes16(conversation_id)?;
    check_safe_int(generation, "generation out of range")?;
    check_safe_int(era_id, "eraId out of range")?;
    Ok(SpaceRef::conversation(
        writer_did,
        &format!("{conversation_id}-{generation}-{era_id}"),
    ))
}

/// Deterministically derive the Ed25519 `(sk_seed, pk)` read capability keypair for a
/// Partridge v2 per-era shard from `eraReadSecret` (`Spec §7.1–§7.2`).
pub fn derive_channel_era_read_capability(
    era_read_secret: &EraReadSecret,
    conversation_id: &str,
    generation: u64,
    era_id: u64,
) -> ([u8; 32], [u8; 32]) {
    labyrinth_protocol::capability::derive_channel_era_read_capability(
        era_read_secret.as_bytes(),
        conversation_id,
        generation,
        era_id,
    )
}

// =========================================================================
// Full Era Secrets & Forward-Only One-Way Chain Cursor
// =========================================================================

/// Complete cryptographic state held for one archive era by a member that observed
/// `opening_epoch` or received `eraRoot` via `0xFF03` / `eraLink`.
#[derive(Clone, PartialEq, Eq)]
pub struct EraSecrets {
    era: EraState,
    era_root: EraRoot,
    era_read_secret: EraReadSecret,
    chain_key_0: EraChainKey,
}

impl core::fmt::Debug for EraSecrets {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("EraSecrets")
            .field("era", &self.era)
            .field("era_root", &self.era_root)
            .finish_non_exhaustive()
    }
}

impl EraSecrets {
    /// Derive `eraReadSecret` and `chainKey(0)` from an MLS-exported or transferred `eraRoot`.
    pub fn from_era_root(era: EraState, era_root: EraRoot) -> Self {
        let era_read_secret = derive_era_read_secret(&era_root);
        let chain_key_0 = derive_era_chain_key_0(&era_root);
        Self {
            era,
            era_root,
            era_read_secret,
            chain_key_0,
        }
    }

    pub fn era(&self) -> EraState {
        self.era
    }

    pub fn era_root(&self) -> &EraRoot {
        &self.era_root
    }

    pub fn era_read_secret(&self) -> &EraReadSecret {
        &self.era_read_secret
    }

    pub fn chain_key_0(&self) -> &EraChainKey {
        &self.chain_key_0
    }

    /// Compute `chainKey(epoch - opening_epoch)` for any epoch in this era.
    pub fn chain_key_for_epoch(&self, epoch: u64) -> Result<EraChainKey> {
        let step = self.era.step_for_epoch(epoch)?;
        if step > MAX_ERA_CHAIN_STEPS {
            return Err(Error::Malformed(
                "era chain step exceeds MAX_ERA_CHAIN_STEPS",
            ));
        }
        let mut cur = self.chain_key_0.clone();
        for _ in 0..step {
            cur = step_era_chain_key(&cur);
        }
        Ok(cur)
    }

    /// Derive Mode B (`shared` / `rollingDays`) `epochArchiveKey` for `epoch >= opening_epoch`.
    pub fn epoch_archive_key_for_epoch(&self, epoch: u64) -> Result<EpochArchiveKey> {
        let ck = self.chain_key_for_epoch(epoch)?;
        Ok(derive_mode_b_epoch_archive_key(&ck))
    }

    /// Construct a forward-only [`EraChainCursor`] starting at `opening_epoch`.
    pub fn chain_cursor(&self) -> EraChainCursor {
        EraChainCursor {
            era: self.era,
            step: 0,
            key: self.chain_key_0.clone(),
        }
    }

    /// Build the `0xFF01` [`ChannelEraAttestation`] for a recovery Welcome landing at `join_epoch`.
    ///
    /// Safe for every recipient of a batched Welcome (including `pending_approval` siblings):
    /// reveals `eraReadSecret` plus `chainKey(join_epoch - opening_epoch)` (in Mode B only)
    /// and ZERO pre-join keys.
    pub fn attestation_for_join(
        &self,
        mode: ChannelArchiveMode,
        join_epoch: u64,
    ) -> Result<ChannelEraAttestation> {
        let _step = self.era.step_for_epoch(join_epoch)?;
        let chain_key_at_join_epoch = match mode {
            ChannelArchiveMode::FromJoin => None,
            ChannelArchiveMode::Shared => Some(self.chain_key_for_epoch(join_epoch)?),
        };
        Ok(ChannelEraAttestation {
            era_id: self.era.era_id,
            opening_epoch: self.era.opening_epoch,
            era_read_secret: self.era_read_secret.clone(),
            chain_key_at_join_epoch,
        })
    }
}

/// Forward-only ratchet cursor over the one-way era chain (`Spec §7.1`).
///
/// Used both by mid-era joiners (initialized from `0xFF01`'s `chainKeyAtJoinEpoch`, so
/// epochs `< join_epoch` are cryptographically unreachable) and by active members tracking
/// the current epoch without recomputing from `chainKey(0)`.
#[derive(Clone, PartialEq, Eq)]
pub struct EraChainCursor {
    era: EraState,
    step: u64,
    key: EraChainKey,
}

impl core::fmt::Debug for EraChainCursor {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("EraChainCursor")
            .field("era", &self.era)
            .field("step", &self.step)
            .field("key", &self.key)
            .finish()
    }
}

impl EraChainCursor {
    /// Construct a cursor positioned at `(era.opening_epoch + step)` with `key = chainKey(step)`.
    pub fn new(era: EraState, step: u64, key: EraChainKey) -> Result<Self> {
        era.validate()?;
        if step > MAX_ERA_CHAIN_STEPS {
            return Err(Error::Malformed(
                "era chain step exceeds MAX_ERA_CHAIN_STEPS",
            ));
        }
        let epoch = era
            .opening_epoch
            .checked_add(step)
            .ok_or(Error::Malformed("era cursor epoch overflow"))?;
        check_safe_int(epoch, "era cursor epoch out of range")?;
        Ok(Self { era, step, key })
    }

    pub fn era(&self) -> EraState {
        self.era
    }

    pub fn step(&self) -> u64 {
        self.step
    }

    pub fn current_epoch(&self) -> u64 {
        self.era.opening_epoch + self.step
    }

    pub fn chain_key(&self) -> &EraChainKey {
        &self.key
    }

    /// Derive `chainKey` for any `target_epoch >= self.current_epoch()` without mutating `self`.
    /// Fails with [`Error::WrongEpoch`] if `target_epoch < self.current_epoch()`.
    pub fn chain_key_for_epoch(&self, target_epoch: u64) -> Result<EraChainKey> {
        let target_step = self.era.step_for_epoch(target_epoch)?;
        let delta = target_step
            .checked_sub(self.step)
            .ok_or(Error::WrongEpoch)?;
        if delta > MAX_ERA_CHAIN_STEPS {
            return Err(Error::Malformed(
                "era chain delta exceeds MAX_ERA_CHAIN_STEPS",
            ));
        }
        let mut cur = self.key.clone();
        for _ in 0..delta {
            cur = step_era_chain_key(&cur);
        }
        Ok(cur)
    }

    /// Derive Mode B `epochArchiveKey` for any `target_epoch >= self.current_epoch()`.
    pub fn epoch_archive_key_for_epoch(&self, target_epoch: u64) -> Result<EpochArchiveKey> {
        let ck = self.chain_key_for_epoch(target_epoch)?;
        Ok(derive_mode_b_epoch_archive_key(&ck))
    }

    /// Advance this cursor monotonically forward to `target_epoch`, returning the new `chainKey`.
    pub fn advance_to_epoch(&mut self, target_epoch: u64) -> Result<&EraChainKey> {
        let target_step = self.era.step_for_epoch(target_epoch)?;
        let next_key = self.chain_key_for_epoch(target_epoch)?;
        self.step = target_step;
        self.key = next_key;
        Ok(&self.key)
    }
}

// =========================================================================
// v6 Channel Message Sealing/Opening & Single-Epoch Batch Builder (Spec §7.1)
// =========================================================================

/// Seal and sign one `I13` receipt-committed Partridge v2 channel message using the v6
/// MLS-transcript-bound `AES-256-DNDK-GCM` format (`Spec §7.1–§7.2`).
///
/// - Derives `senderBatchKey` from `(epoch_archive_key, writer_did)` and 12-byte `mekId`
///   from `(epoch_archive_key, conversation_id, generation, epoch)` in $O(1)$ (zero MEK records).
/// - Binds the per-era shard Space URI
///   `at:space/{writer_did}/blue.catbird.partridge.conversation/{conversation_id}-{generation}-{era_id}`
///   into the v6 `MlsTranscriptBinding` AAD and outer Ed25519 signature.
#[allow(clippy::too_many_arguments)]
pub fn seal_channel_message(
    epoch_archive_key: &EpochArchiveKey,
    conversation_id: &str,
    generation: u64,
    era_id: u64,
    epoch: u64,
    writer_did: &str,
    message_id: &str,
    timestamp: u64,
    frame_nonce: &[u8; 32],
    payload_bytes: &[u8],
    receipt: &ArchivedReceipt,
    writer_transport: &dyn TransportSigner,
) -> Result<SealedMessage> {
    if receipt.signed.payload.conversation_id != conversation_id {
        return Err(Error::ReceiptCommitmentMismatch);
    }
    if receipt.generation != generation || receipt.signed.payload.epoch != epoch {
        return Err(Error::WrongEpoch);
    }
    let space_uri =
        channel_era_space_ref(writer_did, conversation_id, generation, era_id)?.to_string();
    let batch_key = derive_sender_batch_key(epoch_archive_key, writer_did)?;
    let mek_id =
        derive_channel_epoch_mek_id(epoch_archive_key, conversation_id, generation, epoch)?;
    let synthetic_mek = Mek::from_ingested(mek_id, Zeroizing::new(*batch_key.as_bytes()));
    let binding = MlsTranscriptBinding::from_receipt(space_uri, receipt)?;
    seal_sender_mls_bound(
        &synthetic_mek,
        conversation_id,
        message_id,
        timestamp,
        frame_nonce,
        payload_bytes,
        receipt,
        &binding,
        writer_transport,
    )
}

/// Verify and decrypt one Partridge v2 channel [`SealedMessage`], enforcing:
/// - exact `mekId` match for `(epoch_archive_key, conversation_id, generation, epoch)`,
/// - valid writer Ed25519 transport signature,
/// - valid v6 `AES-256-DNDK-GCM` decryption under `senderBatchKey(epoch_archive_key, writer_did)`,
/// - exact per-era shard URI binding `at:space/{writer_did}/blue.catbird.partridge.conversation/{conversation_id}-{generation}-{era_id}`,
/// - matching `generation`, `epoch`, and `I13` blinded `archive_commitment`.
///
/// Callers must additionally verify the `I13` receipt's ES256 signature against `sequencerDid`
/// and verify both `writer` and `original_sender_attestation` device keys against `D-1`.
pub fn open_channel_message(
    sealed: &SealedMessage,
    epoch_archive_key: &EpochArchiveKey,
    conversation_id: &str,
    generation: u64,
    era_id: u64,
    epoch: u64,
    writer_did: &str,
) -> Result<([u8; 32], Vec<u8>, MlsTranscriptBinding)> {
    let expected_space_uri =
        channel_era_space_ref(writer_did, conversation_id, generation, era_id)?.to_string();
    let batch_key = derive_sender_batch_key(epoch_archive_key, writer_did)?;
    let mek_id =
        derive_channel_epoch_mek_id(epoch_archive_key, conversation_id, generation, epoch)?;
    let synthetic_mek = Mek::from_ingested(mek_id, Zeroizing::new(*batch_key.as_bytes()));
    let (frame_nonce, payload, maybe_binding) = open_sender_committed_with_binding(
        sealed,
        conversation_id,
        &synthetic_mek,
        Some(&expected_space_uri),
    )?;
    let binding = maybe_binding.ok_or(Error::Malformed(
        "Partridge v2 channel message requires v6 MLS transcript binding",
    ))?;
    let receipt = sealed
        .sequencer_receipt
        .as_ref()
        .ok_or(Error::ReceiptCommitmentMismatch)?;
    if receipt.generation != generation || receipt.signed.payload.epoch != epoch {
        return Err(Error::WrongEpoch);
    }
    labyrinth_protocol::verify_archived_item_commitment(&receipt.signed, &frame_nonce, &payload)
        .map_err(|_| Error::ReceiptCommitmentMismatch)?;
    Ok((frame_nonce, payload, binding))
}

/// Single-epoch Partridge v2 channel batch builder (`Spec §7.1`: a batch MUST NOT span epochs;
/// senders flush on every epoch change).
#[derive(Clone, Debug)]
pub struct ChannelBatchBuilder {
    conversation_id: String,
    generation: u64,
    era_id: u64,
    epoch: u64,
    expected_mek_id: [u8; 12],
    items: Vec<SealedMessage>,
    approx_json_bytes: usize,
}

impl ChannelBatchBuilder {
    pub fn new(
        conversation_id: impl Into<String>,
        generation: u64,
        era_id: u64,
        epoch: u64,
        epoch_archive_key: &EpochArchiveKey,
    ) -> Result<Self> {
        let conversation_id = conversation_id.into();
        let _ = parse_conversation_id_bytes16(&conversation_id)?;
        check_safe_int(generation, "generation out of range")?;
        check_safe_int(era_id, "eraId out of range")?;
        check_safe_int(epoch, "epoch out of range")?;
        let expected_mek_id =
            derive_channel_epoch_mek_id(epoch_archive_key, &conversation_id, generation, epoch)?;
        Ok(Self {
            conversation_id,
            generation,
            era_id,
            epoch,
            expected_mek_id,
            items: Vec::new(),
            approx_json_bytes: 0,
        })
    }

    pub fn conversation_id(&self) -> &str {
        &self.conversation_id
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn era_id(&self) -> u64 {
        self.era_id
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    pub fn expected_mek_id(&self) -> &[u8; 12] {
        &self.expected_mek_id
    }

    pub fn len(&self) -> usize {
        self.items.len()
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// Returns `true` if adding `item` would exceed [`MAX_BATCH_ITEMS`] or [`BATCH_BYTE_BUDGET`].
    pub fn would_overflow(&self, item: &SealedMessage) -> bool {
        if self.items.len() >= MAX_BATCH_ITEMS {
            return true;
        }
        let item_bytes = SealedMessageDef::approx_json_len(item);
        !self.items.is_empty()
            && self.approx_json_bytes.saturating_add(item_bytes) > BATCH_BYTE_BUDGET
    }

    /// Append one sealed item belonging strictly to this batch's `(conversation_id, generation, epoch)`.
    pub fn push(&mut self, item: SealedMessage) -> Result<()> {
        if self.items.len() >= MAX_BATCH_ITEMS {
            return Err(Error::Malformed("channel batch exceeds MAX_BATCH_ITEMS"));
        }
        let receipt = item
            .sequencer_receipt
            .as_ref()
            .ok_or(Error::ReceiptCommitmentMismatch)?;
        if receipt.signed.payload.conversation_id != self.conversation_id {
            return Err(Error::ReceiptCommitmentMismatch);
        }
        if receipt.generation != self.generation || receipt.signed.payload.epoch != self.epoch {
            return Err(Error::WrongEpoch);
        }
        if item.mek_id != self.expected_mek_id {
            return Err(Error::MekMismatch);
        }
        let item_bytes = SealedMessageDef::approx_json_len(&item);
        if !self.items.is_empty()
            && self.approx_json_bytes.saturating_add(item_bytes) > BATCH_BYTE_BUDGET
        {
            return Err(Error::Malformed("channel batch exceeds BATCH_BYTE_BUDGET"));
        }
        self.approx_json_bytes = self.approx_json_bytes.saturating_add(item_bytes);
        self.items.push(item);
        Ok(())
    }

    /// Minimum MLS `seq` present in this batch (`firstSeq` for rkey `<16-hex-first-seq>-<tid>`).
    pub fn first_seq(&self) -> Option<u64> {
        self.items.iter().filter_map(|m| m.seq).min()
    }

    /// Consume the builder and produce a validated `blue.catbird.partridge.batch` record
    /// plus its `first_seq`.
    pub fn finish(self, created_at: String) -> Result<(Batch, u64)> {
        let first_seq = self
            .first_seq()
            .ok_or(Error::Malformed("empty channel batch"))?;
        let batch = Batch::from_messages(&self.conversation_id, &self.items, created_at)?;
        Ok((batch, first_seq))
    }
}
