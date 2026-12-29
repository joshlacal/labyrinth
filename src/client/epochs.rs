//! Mailbox lifecycle: genesis, forward/backward chaining, revocation and
//! the epoch-integrity check (SPEC §5, §10).

use std::collections::{BTreeMap, BTreeSet};

use zeroize::Zeroizing;

use super::enroll::RecoverySetup;
use super::members::{
    Audit, AuditSnapshot, ExcludedMember, ExclusionReason, audit_epoch_with_snapshot,
    verify_epoch_members_hash,
};
use super::{Backends, Labyrinth};
use crate::device::{ChatBinding, DevicePublic, DeviceRevocation, DeviceSecrets};
use crate::epoch::{
    BackwardStep, EpochKeys as _, EpochMemberRecord, EpochRecord, EpochSecret, OpenedEpoch,
    forward_chain, open_genesis_at, open_hard_shred_epoch, open_next_with_additions, step_backward,
    verify_member, verify_public,
};
use crate::hpke::hawk::HawkEncSecret;
use crate::mailbox::{EpochPublic, sign_promotion_sig_for};
use crate::records::mailbox::PasskeyWrap;
use crate::records::{Device, Epoch, EpochMember, MailboxKeysRecord, VirtualDevice};
use crate::recovery_code::RecoveryCode;
use crate::sign::{TransportSigner, XVerifyingKey};
use crate::store::{MailboxDirectory, MailboxStore};
use crate::vault_key_table::VaultKeyTable;
use crate::virtual_device::{self, Mechanism, passkey};
use crate::{Error, Result};

/// A recovery method invalidated and rotated out when revoking a physical device.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InvalidatedRecoveryMethod {
    pub vdevice_id: [u8; 16],
    pub mechanism: Mechanism,
    pub device_key: XVerifyingKey,
}

/// Fresh WebAuthn PRF material supplied by the caller to wrap or re-wrap a
/// `Mechanism::Passkey` recovery bundle. `prf_output` is zeroized on drop.
#[derive(Clone)]
pub struct PasskeyRekeyMaterial {
    /// Raw 32-byte WebAuthn PRF output.
    pub prf_output: Zeroizing<[u8; 32]>,
    /// WebAuthn credential ID associated with the passkey.
    pub credential_id: Vec<u8>,
    /// Optional WebAuthn Relying Party ID (e.g. `"passkey.catbird.blue"`).
    pub rp_id: Option<String>,
}

impl PasskeyRekeyMaterial {
    /// Validate `prf_output` (32 bytes) and optional `rp_id`, constructing
    /// zeroizing passkey re-key material.
    pub fn new(prf_output: &[u8], credential_id: Vec<u8>, rp_id: Option<String>) -> Result<Self> {
        let prf = *passkey::validate_prf_output(prf_output)?;
        if let Some(ref rp) = rp_id {
            virtual_device::validate_rp_id(rp)?;
        }
        Ok(Self {
            prf_output: Zeroizing::new(prf),
            credential_id,
            rp_id,
        })
    }
}

impl core::fmt::Debug for PasskeyRekeyMaterial {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PasskeyRekeyMaterial")
            .field("prf_output", &"<redacted>")
            .field("credential_id_len", &self.credential_id.len())
            .field("rp_id", &self.rp_id)
            .finish()
    }
}

/// How an invalidated recovery method should be handled during a rotation.
#[derive(Clone, Debug)]
pub enum RecoveryRekeyAction {
    /// Seal a replacement `Mechanism::Passkey` bundle using fresh WebAuthn PRF material.
    RekeyPasskey(PasskeyRekeyMaterial),
    /// Seal a replacement `Mechanism::Keychain` bundle.
    RekeyKeychain,
    /// Seal a replacement `Mechanism::Code` bundle.
    RekeyCode,
    /// Explicitly downgrade this method to a `Mechanism::Code` replacement and
    /// record the original method in [`RotationReport::unreplaced_recovery_methods`].
    DowngradeToCode,
    /// Explicitly drop this method without minting a replacement, recording it
    /// in [`RotationReport::unreplaced_recovery_methods`].
    DropWithoutReplacement,
}

/// Caller-supplied plan mapping active recovery methods to replacement material
/// during physical device revocation or Hard Shred compaction cut.
#[derive(Clone, Debug)]
pub struct RecoveryRekeyPlan {
    /// Explicit per-method actions keyed by the active method's `vdevice_id`.
    pub by_vdevice_id: BTreeMap<[u8; 16], RecoveryRekeyAction>,
    /// Fallback passkey re-key material applied to any active `Mechanism::Passkey`
    /// method not explicitly listed in `by_vdevice_id`.
    pub default_passkey: Option<PasskeyRekeyMaterial>,
    /// Whether active `Mechanism::Passkey` methods without re-key material may
    /// be downgraded to `Mechanism::Code` instead of failing with
    /// [`Error::RecoveryRekeyRequired`]. Defaults to `false`.
    pub allow_passkey_downgrade: bool,
    /// Whether active `Mechanism::Keychain` methods not listed in `by_vdevice_id`
    /// are automatically re-keyed as `Mechanism::Keychain`. Defaults to `true`.
    pub rekey_keychain: bool,
    /// Whether active `Mechanism::Code` methods not listed in `by_vdevice_id`
    /// are automatically re-keyed as `Mechanism::Code`. Defaults to `true`.
    pub rekey_code: bool,
    /// Opt-in for clients which issue a single replacement-code receipt.
    single_code_receipt: bool,
}

impl Default for RecoveryRekeyPlan {
    fn default() -> Self {
        Self {
            by_vdevice_id: BTreeMap::new(),
            default_passkey: None,
            allow_passkey_downgrade: false,
            rekey_keychain: true,
            rekey_code: true,
            single_code_receipt: false,
        }
    }
}

impl RecoveryRekeyPlan {
    pub fn new() -> Self {
        Self::default()
    }

    /// Use the device-removal contract of clients which can surface exactly
    /// one replacement code and the IDs of every invalidated passkey. Callers
    /// must show the receipt or record a durable reminder, including on retry.
    /// No code is minted if there are no methods to replace.
    pub fn single_code_with_receipt() -> Self {
        Self {
            single_code_receipt: true,
            ..Self::default()
        }
    }

    fn needs_preflight(&self) -> bool {
        self.single_code_receipt
            || (!self.allow_passkey_downgrade && self.default_passkey.is_none())
    }

    fn action_for(
        &self,
        vid: &[u8; 16],
        mechanism: Mechanism,
        issued_code: &mut bool,
    ) -> Result<RecoveryRekeyAction> {
        use RecoveryRekeyAction::*;
        if self.single_code_receipt {
            // A receipt cannot install a new Keychain secret. Refuse the
            // rotation unless a Keychain-aware consumer supplies a plan.
            return match mechanism {
                Mechanism::Keychain => Err(Error::RecoveryRekeyRequired),
                Mechanism::Otc => Ok(DropWithoutReplacement),
                Mechanism::Code | Mechanism::Passkey if *issued_code => Ok(DropWithoutReplacement),
                Mechanism::Code | Mechanism::Passkey => {
                    *issued_code = true;
                    Ok(RekeyCode)
                }
            };
        }
        if let Some(explicit) = self.by_vdevice_id.get(vid) {
            return Ok(explicit.clone());
        }
        match mechanism {
            Mechanism::Passkey => match &self.default_passkey {
                Some(material) => Ok(RekeyPasskey(material.clone())),
                None if self.allow_passkey_downgrade => Ok(DowngradeToCode),
                None => Err(Error::RecoveryRekeyRequired),
            },
            Mechanism::Keychain if self.rekey_keychain => Ok(RekeyKeychain),
            Mechanism::Code if self.rekey_code => Ok(RekeyCode),
            _ => Ok(DropWithoutReplacement),
        }
    }

    pub fn with_action(mut self, vdevice_id: [u8; 16], action: RecoveryRekeyAction) -> Self {
        self.by_vdevice_id.insert(vdevice_id, action);
        self
    }

    pub fn with_passkey(mut self, vdevice_id: [u8; 16], material: PasskeyRekeyMaterial) -> Self {
        self.by_vdevice_id
            .insert(vdevice_id, RecoveryRekeyAction::RekeyPasskey(material));
        self
    }

    pub fn with_default_passkey(mut self, material: PasskeyRekeyMaterial) -> Self {
        self.default_passkey = Some(material);
        self
    }

    pub fn with_allow_passkey_downgrade(mut self, allow: bool) -> Self {
        self.allow_passkey_downgrade = allow;
        self
    }
}

/// A replacement recovery bundle minted in `new_epoch` during a rotation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RekeyedRecovery {
    /// The `vdevice_id` of the invalidated recovery method this bundle replaces.
    pub replaced_vdevice_id: [u8; 16],
    /// The mechanism of the newly minted replacement bundle.
    pub mechanism: Mechanism,
    /// Optional WebAuthn Relying Party ID (for `Mechanism::Passkey`).
    pub rp_id: Option<String>,
    /// The newly created recovery bundle setup (`code` + `vdevice_id`).
    pub setup: RecoverySetup,
}

/// Result of [`Labyrinth::sync_epochs`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SyncReport {
    pub from: u64,
    pub to: u64,
    /// Devices this client revoked that are nevertheless members of the
    /// epoch it reached (a sibling re-admitted them, or a revocation's
    /// rotation never completed). Call [`Labyrinth::revoke_device`] again
    /// for each.
    pub readmitted: Vec<XVerifyingKey>,
    /// Members of the reached epoch that fail verification or are not
    /// bound to a current chat device ([CB-25], [CB-36]). The next
    /// rotation drops them; surface them to the user (a planted row, or a
    /// removed chat device whose Labyrinth device is still a member).
    pub invalid_members: Vec<ExcludedMember>,
}

/// Result of a rotation ([`Labyrinth::revoke_device`],
/// [`Labyrinth::rotate_epoch`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RotationReport {
    /// The epoch the rotation opened.
    pub new_epoch: u64,
    /// The revoked device; `None` for an ordinary rotation.
    pub revoked: Option<XVerifyingKey>,
    /// Other revoked members evicted in this rotation (pending revocations,
    /// signed store revocations, or invalidated virtual recovery devices).
    pub evicted_revoked: Vec<XVerifyingKey>,
    /// Members of the previous epoch the rotation dropped because they
    /// failed verification, are not bound to a current chat device
    /// ([CB-25] as amended, [CB-36]), or are recovery bundles past their
    /// TTL ([CB-39]). Never silent: show these.
    pub excluded: Vec<ExcludedMember>,
    /// Recovery methods invalidated and excluded because a physical device
    /// was revoked or a Hard Shred compaction cut occurred.
    pub invalidated_recovery_methods: Vec<InvalidatedRecoveryMethod>,
    /// Primary replacement recovery setup minted in `new_epoch` (preferring a
    /// `Mechanism::Code` replacement when present, otherwise the first entry
    /// in [`Self::rekeyed_recoveries`]).
    pub rekeyed_recovery: Option<RecoverySetup>,
    /// Every replacement recovery bundle minted in `new_epoch`, preserving
    /// each approved mechanism (`Passkey`, `Keychain`, `Code`).
    pub rekeyed_recoveries: Vec<RekeyedRecovery>,
    /// A newly enrolled passkey whose mailbox commit succeeded, including
    /// when its directory publication still needs to be retried.
    pub staged_passkey_recovery: Option<RecoverySetup>,
    /// Invalidated recovery methods that were not replaced with their original
    /// mechanism (e.g. explicitly dropped or downgraded to `Mechanism::Code`).
    pub unreplaced_recovery_methods: Vec<InvalidatedRecoveryMethod>,
}

/// How many times a rotation retries after losing the create race.
const ROTATE_ATTEMPTS: usize = 3;

type KeySet = BTreeSet<[u8; 32]>;

/// The members of one reached epoch that decide whether a revocation is done.
struct MemberView {
    active: KeySet,
    recovery: KeySet,
}

impl MemberView {
    fn new(audit: &Audit) -> Self {
        Self {
            active: confirmed_epoch_member_keys(audit).map(|k| k.0).collect(),
            recovery: audit
                .valid
                .iter()
                .filter(|v| v.public.is_virtual && !v.revoked)
                .map(|v| v.record.device_key_pub.0)
                .collect(),
        }
    }
}

/// Keys with a cryptographically valid membership in `audit`. Physical
/// devices whose member MAC is valid but whose chat binding is absent or no
/// longer current still know this epoch's entropy, so revocation safety must
/// count them even though rotation excludes them for [CB-36]. Malformed rows,
/// missing/invalid device records and invalid MACs remain non-blocking.
fn confirmed_epoch_member_keys(audit: &Audit) -> impl Iterator<Item = XVerifyingKey> + '_ {
    audit
        .valid
        .iter()
        .map(|v| v.record.device_key_pub)
        .chain(audit.excluded.iter().filter_map(|x| {
            matches!(
                x.reason,
                ExclusionReason::Unbound | ExclusionReason::ChatDeviceNotCurrent
            )
            .then_some(x.device_key)
            .flatten()
        }))
}

pub(super) async fn epoch_record(mb: &dyn MailboxStore, seq: u64) -> Result<(String, EpochRecord)> {
    let s = mb.get_epoch(seq).await?.ok_or(Error::NotFound("epoch"))?;
    if s.value.seq() != seq {
        return Err(Error::Malformed("epoch record under the wrong key"));
    }
    Ok((s.rkey, s.value.to_record()?))
}

/// Only an uncommitted epoch permits rollback of its staged recovery
/// material. A failed readback may hide a successful write.
enum EpochWriteFailure {
    Uncommitted(Error),
    Unknown(Error),
}

enum StagedNewRecovery<'a> {
    Passkey(&'a PasskeyRekeyMaterial),
    Code,
}
impl From<EpochWriteFailure> for Error {
    fn from(failure: EpochWriteFailure) -> Error {
        match failure {
            EpochWriteFailure::Uncommitted(error) | EpochWriteFailure::Unknown(error) => error,
        }
    }
}

/// Create an immutable epoch, reconciling an ambiguous response by reading
/// back the exact signed record and every initial member. This keeps the
/// pending epoch secrets alive when a backend committed the write but its
/// acknowledgement was lost. A process crash still requires a durable
/// operation journal outside this in-memory call.
async fn create_epoch_reconciled(
    mb: &dyn MailboxStore,
    epoch: &Epoch,
    members: &[EpochMember],
) -> std::result::Result<String, EpochWriteFailure> {
    use EpochWriteFailure::{Uncommitted, Unknown};
    let failure = match mb.create_epoch(epoch, members).await {
        Ok(id) => return Ok(id),
        Err(error) => error,
    };
    if !matches!(&failure, Error::Backend(_) | Error::Conflict) {
        return Err(Uncommitted(failure));
    }
    let seq = epoch.public.epoch_number;
    let Some(stored) = mb.get_epoch(seq).await.map_err(Unknown)? else {
        return Err(Uncommitted(failure));
    };
    if stored.author != mb.owner() || stored.value != *epoch {
        return Err(Uncommitted(failure));
    }
    let actual = mb.list_epoch_members(seq).await.map_err(Unknown)?;
    if !members.iter().all(|expected| actual.contains(expected)) {
        return Err(Unknown(Error::Backend(
            "epoch write has incomplete readback".into(),
        )));
    }
    Ok(stored.rkey)
}

/// Reads my own epoch `secret.seq` from the mailbox and authenticates the
/// whole record before it is adopted ([CB-43]): [`verified_own_signatures`]
/// and [`check_own_attester`].
pub(super) async fn verified_own(
    mb: &dyn MailboxStore,
    dir: &dyn MailboxDirectory,
    did: &str,
    secret: &EpochSecret,
) -> Result<EpochPublic> {
    let public = verified_own_signatures(mb, did, secret).await?;
    check_own_attester(dir, did, &public).await?;
    Ok(public)
}

/// The part of [`verified_own`] that needs only the mailbox: the record's
/// id and keys match the secret, its self signature and attestation
/// verify, and above epoch 0 its `prev_sig` verifies under the previous
/// epoch's mailbox key (recovered by backward-chaining, so a substituted
/// predecessor fails too).
pub(super) async fn verified_own_signatures(
    mb: &dyn MailboxStore,
    did: &str,
    secret: &EpochSecret,
) -> Result<EpochPublic> {
    let (id, record) = epoch_record(mb, secret.seq).await?;
    if id != secret.epoch_id {
        return Err(Error::Malformed("epoch id does not match store"));
    }
    verify_public(secret, &record.public)?;
    let prev = if record.public.is_genesis() {
        None
    } else {
        let prev_seq = secret
            .seq
            .checked_sub(1)
            .ok_or(Error::Malformed("epoch 0 has a predecessor"))?;
        let (prev_id, prev_record) = epoch_record(mb, prev_seq).await?;
        match step_backward(did, secret, &record, &prev_id)? {
            BackwardStep::Previous(prev) => {
                verify_public(&prev, &prev_record.public)?;
            }
            BackwardStep::HardShredBoundary { .. } => {
                // `step_backward` verified the Hard Shred boundary shape and
                // authenticated `compacted_key_table` bound to `(did, seq, head)`.
                // `record.public.verify(did, Some(&prev_record.public))` below still
                // verifies the full public hash chain (`prev_head` + `prev_sig`).
            }
        }
        Some(prev_record.public)
    };
    record.public.verify(did, prev.as_ref())?;
    record.verify_revocations(did)?;
    verify_epoch_members_hash(mb, secret, &record.public).await?;
    Ok(record.public)
}

/// [`Error::Unattested`] unless my epoch's attestation key is one of the
/// account's chat devices in `dir`. A removed device still counts: it may
/// have opened the epoch before it was removed, and peers apply their own,
/// stricter [CB-18] check.
pub(super) async fn check_own_attester(
    dir: &dyn MailboxDirectory,
    did: &str,
    public: &EpochPublic,
) -> Result<()> {
    let attester = public.attestation.transport_public_key;
    if dir
        .device_transport_keys(did)
        .await?
        .iter()
        .any(|k| k.is_verified_device() && k.key == attester)
    {
        Ok(())
    } else {
        Err(Error::Unattested)
    }
}

async fn member(
    mb: &dyn MailboxStore,
    seq: u64,
    key: &XVerifyingKey,
) -> Result<Option<EpochMemberRecord>> {
    mb.get_epoch_member(seq, key)
        .await?
        .map(|m| m.to_record())
        .transpose()
}

enum StepOutcome {
    Absent,
    Valid(Box<EpochSecret>),
    Squatted { seq: u64, reason: &'static str },
}

async fn step_forward(
    mb: &dyn MailboxStore,
    dir: &dyn MailboxDirectory,
    did: &str,
    prev: &EpochSecret,
    me: &DevicePublic,
    storage: &HawkEncSecret,
    revoked: &BTreeSet<[u8; 32]>,
) -> Result<StepOutcome> {
    let seq = prev
        .seq
        .checked_add(1)
        .ok_or(Error::Malformed("epoch sequence overflow"))?;
    let squat = |reason| StepOutcome::Squatted { seq, reason };
    let next = match mb.get_epoch(seq).await {
        Ok(Some(next)) => next,
        Ok(None) => return Ok(StepOutcome::Absent),
        Err(Error::Malformed("space record")) => {
            return Ok(squat("the epoch record does not parse"));
        }
        Err(e) => return Err(e),
    };
    let Some(record) = next.value.to_record().ok().filter(|r| r.public.seq == seq) else {
        return Ok(squat("the epoch record does not parse"));
    };
    let (_, prev_record) = epoch_record(mb, prev.seq).await?;
    verify_public(prev, &prev_record.public)?;
    let prev_public = prev_record.public;
    if record.public.verify(did, Some(&prev_public)).is_err() {
        return Ok(squat(
            "it is not signed by the previous epoch's mailbox key",
        ));
    }
    if record.verify_revocations(did).is_err() {
        return Ok(squat("its revocation list signature is invalid"));
    }
    let opener_raw = match mb.get_device(&record.opened_by).await {
        Ok(opt) => opt,
        Err(Error::Malformed("space record")) => None,
        Err(e) => return Err(e),
    };
    let Some(opener_dev) = opener_raw else {
        return Ok(squat("its opener has no valid physical device record"));
    };
    let Some(opener) = opener_dev
        .to_public()
        .ok()
        .filter(|p| p.verify().is_ok() && !p.is_virtual && p.device_key_pub == record.opened_by)
    else {
        return Ok(squat("its opener has no valid physical device record"));
    };
    if revoked.contains(&record.opened_by.0) {
        return Ok(squat("it was opened by a device this client revoked"));
    }
    // In Gate 3 atomic enrollment (`open_next_enrolling`), a newly enrolled
    // physical device opens `E+1` directly using `E`'s mailbox signing key;
    // when `opener_prev` is absent, require a verified `ChatBinding` matching
    // `record.public.attestation.transport_public_key` in the directory AND
    // prove `opener` is a verified initial member of `E+1`.
    let opener_prev = member(mb, prev.seq, &opener.device_key_pub).await?;
    if let Some(ref op_prev) = opener_prev {
        if verify_member(prev, op_prev, opener.is_virtual).is_err() {
            return Ok(squat("its opener's previous epoch membership failed MAC"));
        }
    } else {
        let Some(binding) = opener_dev.chat_binding().ok().flatten().filter(|b| {
            b.verify(did, &opener.device_key_pub).is_ok()
                && b.transport_public_key == record.public.attestation.transport_public_key
        }) else {
            return Ok(squat("its non-member opener lacks a verified chat binding"));
        };
        let known_transport = dir.device_transport_keys(did).await?;
        if !known_transport
            .iter()
            .any(|k| k.is_verified_device() && k.key == binding.transport_public_key)
        {
            return Err(Error::Unattested);
        }
    }
    let mine = member(mb, seq, &me.device_key_pub)
        .await?
        .ok_or(Error::NotEpochMember)?;
    let opened = OpenedEpoch {
        epoch_id: &next.rkey,
        record: &record,
        my_member: &mine,
        opener: &opener,
        opener_prev_member: opener_prev.as_ref(),
    };
    match forward_chain(did, prev, &prev_public, &opened, storage, me.is_virtual) {
        Ok(e) => {
            if opener_prev.is_none() {
                let Some(opener_curr) = member(mb, seq, &opener.device_key_pub).await? else {
                    return Ok(squat(
                        "its non-member opener is not a member of the new epoch",
                    ));
                };
                if opener_curr.encrypted_entropy.is_none()
                    || verify_member(&e, &opener_curr, false).is_err()
                {
                    return Ok(squat("its non-member opener failed new-epoch MAC"));
                }
                if verify_epoch_members_hash(mb, &e, &record.public)
                    .await
                    .is_err()
                {
                    return Ok(squat("its initial member hash does not verify"));
                }
            }
            Ok(StepOutcome::Valid(Box::new(e)))
        }
        Err(_) => Ok(squat("the entropy addressed to this device does not open")),
    }
}

/// Forward-chains from `start` as long as the store has a next epoch.
/// Returns every epoch reached, `start` first.
pub(super) async fn chain_forward(
    mb: &dyn MailboxStore,
    dir: &dyn MailboxDirectory,
    did: &str,
    start: EpochSecret,
    me: &DevicePublic,
    storage: &HawkEncSecret,
    revoked: &BTreeSet<[u8; 32]>,
) -> Result<Vec<EpochSecret>> {
    let mut out = vec![start];
    loop {
        let prev = out.last().expect("non-empty");
        match step_forward(mb, dir, did, prev, me, storage, revoked).await? {
            StepOutcome::Absent => return Ok(out),
            StepOutcome::Valid(e) => out.push(*e),
            StepOutcome::Squatted { seq, reason } => {
                return Err(Error::EpochSquatted { seq, reason });
            }
        }
    }
}

async fn ensure_seq_unanchored_in_directory(
    dir: &dyn MailboxDirectory,
    did: &str,
    seq: u64,
    reached: u64,
) -> Result<()> {
    if let Some(published) = dir.latest(did).await?
        && published.seq >= seq
    {
        published.verify(did, None)?;
        let attester = published.attestation.transport_public_key;
        if !dir
            .device_transport_keys(did)
            .await?
            .iter()
            .any(|key| key.is_current() && key.key == attester)
        {
            return Err(Error::Unattested);
        }
        return Err(Error::EpochTruncated {
            published: published.seq,
            reached,
        });
    }
    if let Some(anchored) = dir.epoch(did, seq).await? {
        anchored.verify(did, None)?;
        return Err(Error::EpochTruncated {
            published: seq,
            reached,
        });
    }
    Ok(())
}

async fn is_epoch_header_or_opener_invalid(
    mb: &dyn MailboxStore,
    did: &str,
    prev_public: &EpochPublic,
    next_seq: u64,
) -> Result<Option<bool>> {
    let existing = match mb.get_epoch(next_seq).await {
        Ok(None) => return Ok(None),
        Ok(Some(existing)) => existing,
        Err(Error::Malformed("space record")) => return Ok(Some(true)),
        Err(e) => return Err(e),
    };
    let Some(record) = existing
        .value
        .to_record()
        .ok()
        .filter(|r| r.public.seq == next_seq)
    else {
        return Ok(Some(true));
    };
    if record.public.verify(did, Some(prev_public)).is_err() {
        return Ok(Some(true));
    }
    if record.verify_revocations(did).is_err() {
        return Ok(Some(true));
    }
    let opener_raw = match mb.get_device(&record.opened_by).await {
        Ok(opt) => opt,
        Err(Error::Malformed("space record")) => None,
        Err(e) => return Err(e),
    };
    let valid_physical_opener = opener_raw
        .and_then(|d| d.to_public().ok())
        .is_some_and(|p| {
            p.verify().is_ok() && !p.is_virtual && p.device_key_pub == record.opened_by
        });
    Ok(Some(!valid_physical_opener))
}

/// Forward-chains from `start` during recovery enrollment, healing at most 8
/// unanchored `[CB-40]` squatted successor records while refusing to touch any
/// directory-anchored epoch or valid sibling rotation.
pub(super) async fn chain_forward_healing_squats(
    mb: &dyn MailboxStore,
    dir: &dyn MailboxDirectory,
    did: &str,
    start: EpochSecret,
    me: &DevicePublic,
    storage: &HawkEncSecret,
    revoked: &BTreeSet<[u8; 32]>,
) -> Result<Vec<EpochSecret>> {
    let mut out = vec![start];
    let mut heals = 0usize;
    loop {
        let prev = out.last().expect("non-empty").clone();
        match step_forward(mb, dir, did, &prev, me, storage, revoked).await? {
            StepOutcome::Absent => return Ok(out),
            StepOutcome::Valid(e) => out.push(*e),
            StepOutcome::Squatted { seq, reason } => {
                if heals >= 8 {
                    return Err(Error::EpochSquatted { seq, reason });
                }
                ensure_seq_unanchored_in_directory(dir, did, seq, prev.seq).await?;
                match step_forward(mb, dir, did, &prev, me, storage, revoked).await? {
                    StepOutcome::Absent => return Ok(out),
                    StepOutcome::Valid(e) => out.push(*e),
                    StepOutcome::Squatted { .. } => match mb.delete_squatted_epoch(seq).await {
                        Ok(()) | Err(Error::NotFound("record")) => {
                            heals += 1;
                        }
                        Err(e) => return Err(e),
                    },
                }
            }
        }
    }
}

/// Clears an unanchored, cryptographically invalid successor record at
/// `prev_public.seq + 1` before OTC `atomic_enroll` opens `E + 1`.
pub(super) async fn clear_unanchored_invalid_successor(
    mb: &dyn MailboxStore,
    dir: &dyn MailboxDirectory,
    did: &str,
    prev_public: &EpochPublic,
) -> Result<()> {
    let next_seq = prev_public
        .seq
        .checked_add(1)
        .ok_or(Error::Malformed("epoch sequence overflow"))?;
    for _ in 0..4 {
        match is_epoch_header_or_opener_invalid(mb, did, prev_public, next_seq).await? {
            None | Some(false) => return Ok(()),
            Some(true) => {}
        }
        ensure_seq_unanchored_in_directory(dir, did, next_seq, prev_public.seq).await?;
        if !matches!(
            is_epoch_header_or_opener_invalid(mb, did, prev_public, next_seq).await?,
            Some(true)
        ) {
            return Ok(());
        }
        match mb.delete_squatted_epoch(next_seq).await {
            Ok(()) => return Ok(()),
            Err(Error::NotFound("record")) => continue,
            Err(e) => return Err(e),
        }
    }
    Err(Error::Conflict)
}

/// SPEC §10 epoch-integrity check ([CB-28]): the account's published latest epoch
/// (from the directory, i.e. the public `mailboxKeys` / mls-ds roster view)
/// must not be ahead of what this device reached, nor fork from it.
async fn checked_published(
    dir: &dyn MailboxDirectory,
    did: &str,
    reached: u64,
    reached_head: &[u8; 32],
) -> Result<Option<EpochPublic>> {
    let Some(published) = dir.latest(did).await? else {
        return Ok(None);
    };
    published.verify(did, None)?;
    if published.seq > reached {
        // A self-consistent ahead row can carry attacker-generated epoch
        // and transport keys. It has no authenticated chain path yet, so a
        // historically associated but removed key must not be allowed to
        // invent it and block sync/recovery. Only a current account device
        // may supply this fail-closed truncation anchor.
        let attester = published.attestation.transport_public_key;
        if !dir
            .device_transport_keys(did)
            .await?
            .iter()
            .any(|key| key.is_current() && key.key == attester)
        {
            return Err(Error::Unattested);
        }
        return Err(Error::EpochTruncated {
            published: published.seq,
            reached,
        });
    }
    // Equal or historical heads are accepted from a removed device because
    // they may genuinely predate its removal; their ancestry is checked by
    // the caller below.
    check_own_attester(dir, did, &published).await?;
    if published.seq == reached && published.head != *reached_head {
        return Err(Error::Malformed("published epoch head forks from mailbox"));
    }
    Ok(Some(published))
}

/// Checks the published epoch and proves that a lagging published head is
/// an ancestor of the candidate reached through the mailbox. Every link is
/// authenticated with the previous epoch's mailbox signing key; removed
/// historical attesters remain valid while the candidate's own attester is
/// checked separately by [`verified_own`].
pub(super) async fn check_candidate_integrity(
    mb: &dyn MailboxStore,
    dir: &dyn MailboxDirectory,
    did: &str,
    reached: u64,
    reached_head: &[u8; 32],
) -> Result<()> {
    let Some(published) = checked_published(dir, did, reached, reached_head).await? else {
        return Ok(());
    };
    if published.seq == reached {
        return Ok(());
    }

    let mut seq = reached;
    let mut child = epoch_record(mb, seq).await?.1.public;
    if child.head != *reached_head {
        return Err(Error::Malformed("published epoch head forks from mailbox"));
    }
    while seq > published.seq {
        let prev_seq = seq
            .checked_sub(1)
            .ok_or(Error::Malformed("epoch chain broken"))?;
        let prev = epoch_record(mb, prev_seq).await?.1.public;
        child.verify(did, Some(&prev))?;
        child = prev;
        seq = prev_seq;
    }
    if child.head != published.head {
        return Err(Error::Malformed("published epoch head forks from mailbox"));
    }
    Ok(())
}

impl Labyrinth {
    /// Create a new mailbox for `did`: a genesis device, epoch 0, and the
    /// public `mailboxKeys` record. Fails with [`Error::Conflict`] if the
    /// mailbox already has an epoch 0.
    ///
    /// Creating epoch 0 is the point of no return: after it, only this
    /// client holds the keys that open the mailbox. So publishing after it
    /// does not fail the call (that would discard the only copy of the
    /// genesis keys and leave epoch 0 squatted). Use
    /// [`initialize_with_report`](Self::initialize_with_report) to see such
    /// a failure, and retry with [`finish_initialize`](Self::finish_initialize).
    pub async fn initialize(
        did: &str,
        transport: Box<dyn TransportSigner>,
        b: Backends,
    ) -> Result<Self> {
        Self::initialize_at(did, 0, transport, b).await
    }

    /// Create a new mailbox for `did` starting at `start_seq` (`0` for a first
    /// mailbox, or `restartEpochNumber` returned by `purgeMailbox` after a reset).
    pub async fn initialize_at(
        did: &str,
        start_seq: u64,
        transport: Box<dyn TransportSigner>,
        b: Backends,
    ) -> Result<Self> {
        Self::initialize_at_with_report(did, start_seq, transport, b)
            .await
            .map(|(me, _)| me)
    }

    /// [`initialize`](Self::initialize), also returning the first error of
    /// the steps after epoch 0 was created (`None` when every destination
    /// took the new `mailboxKeys`).
    pub async fn initialize_with_report(
        did: &str,
        transport: Box<dyn TransportSigner>,
        b: Backends,
    ) -> Result<(Self, Option<Error>)> {
        Self::initialize_at_with_report(did, 0, transport, b).await
    }

    /// [`initialize_at`](Self::initialize_at), also returning the first error of
    /// the steps after the genesis epoch was created (`None` when every
    /// destination took the new `mailboxKeys`).
    pub async fn initialize_at_with_report(
        did: &str,
        start_seq: u64,
        transport: Box<dyn TransportSigner>,
        b: Backends,
    ) -> Result<(Self, Option<Error>)> {
        if b.mailbox.owner() != did || b.threads.author() != did {
            return Err(Error::Malformed("store handles belong to another DID"));
        }
        let device = DeviceSecrets::generate()?;
        let (pending, new) = open_genesis_at(did, start_seq, &device, transport.as_ref())?;
        let now = crate::records::datetime_from_ms(b.clock.now_ms());
        let members: Vec<_> = new
            .members
            .iter()
            .map(|m| EpochMember::from_record(m, now.clone()))
            .collect();
        let key = device.public().device_key_pub;
        let binding = ChatBinding::sign(did, &key, transport.as_ref());
        b.mailbox
            .create_device(&Device::bound(device.public(), &binding, now.clone()))
            .await?;
        let epoch = Epoch::from_record(&new.record, now);
        let id = create_epoch_reconciled(b.mailbox.as_ref(), &epoch, &members).await?;
        let mut me = Self::assemble(did, device, transport, b, [pending.assign_id(id)])?;
        // Made here, so it needs no checking.
        me.adopted(new.record.public.clone());
        me.remember_verified(start_seq, [key.0]);
        let unfinished = me.finish_initialize().await.err();
        Ok((me, unfinished))
    }

    /// The steps of [`initialize`](Self::initialize) after epoch 0: durably
    /// mark the latest head pending, then publish every epoch from 0 up in
    /// order. Safe to repeat until every configured destination succeeds.
    ///
    /// Publishing from epoch 0 matters when a rotation ran before this
    /// retry: the mls-ds head chain refuses a newer epoch until it has
    /// epoch 0, and the PDS needs every per-epoch copy for [CB-29].
    pub async fn finish_initialize(&mut self) -> Result<()> {
        self.mark_directory_publication_pending()?;
        self.retry_pending_directory_publication().await.map(|_| ())
    }

    fn mark_directory_publication_pending(&mut self) -> Result<()> {
        if self.pending_directory_publication == Some(self.latest) {
            return Ok(());
        }
        let previous = self.pending_directory_publication;
        self.pending_directory_publication = Some(self.latest);
        if let Err(error) = self.checkpoint_state() {
            self.pending_directory_publication = previous;
            return Err(error);
        }
        Ok(())
    }

    async fn clear_pending_if_two_source_superseded(&mut self, pending: u64) -> Result<bool> {
        let Some(anchored) = self.b.directory.latest_two_source(&self.did).await? else {
            return Ok(false);
        };
        if anchored.seq <= pending {
            return Ok(false);
        }

        let mut previous = self.latest_public()?;
        if previous.seq != pending {
            return Err(Error::Malformed("pending publication is not latest epoch"));
        }
        for seq in pending + 1..=anchored.seq {
            let next = self.epoch_record(seq).await?.1.public;
            next.verify(&self.did, Some(&previous))?;
            previous = next;
        }
        if previous.head != anchored.head {
            return Err(Error::Malformed(
                "superseding directory head forks from mailbox",
            ));
        }

        self.pending_directory_publication = None;
        if let Err(error) = self.checkpoint_state() {
            self.pending_directory_publication = Some(pending);
            return Err(error);
        }
        Ok(true)
    }

    /// Retry a durably pending epoch-head publication. All epochs are
    /// replayed so a destination that missed genesis can accept the head.
    ///
    /// A failed stale publication is cleared only when the strict directory
    /// independently proves that PDS and `mls-ds` share a newer head and the
    /// mailbox contains its valid chain from the pending local head.
    pub async fn retry_pending_directory_publication(&mut self) -> Result<bool> {
        let Some(pending) = self.pending_directory_publication else {
            return Ok(false);
        };
        if pending != self.latest {
            return Err(Error::Malformed("pending publication is not latest epoch"));
        }
        self.ensure_latest_revocation_safe().await?;
        let mine = self.transport.transport_public_key();
        // Walk back from `pending` to the chain's genesis (epoch 0 or a post-purge
        // restarted genesis) so we replay from the chain root without reading absent
        // pre-purge epochs.
        let mut chain = Vec::new();
        let mut cursor = pending;
        loop {
            let public = self.epoch_record(cursor).await?.1.public;
            let is_root = public.is_genesis();
            chain.push(public);
            if is_root {
                break;
            }
            cursor = cursor
                .checked_sub(1)
                .ok_or(Error::Malformed("epoch chain broken"))?;
        }
        chain.reverse();
        for public in chain {
            let seq = public.seq;
            if public.attestation.transport_public_key != mine {
                if seq == pending {
                    return Err(Error::Unattested);
                }
                continue;
            }
            match self.publish_keys(&public).await {
                Ok(()) => {}
                Err(Error::EpochRollback { pinned, .. }) if seq < pending && pinned <= pending => {}
                Err(error) => {
                    return match self.clear_pending_if_two_source_superseded(pending).await {
                        Ok(true) => Ok(true),
                        Ok(false)
                        | Err(Error::DirectoryIncomplete {
                            pds_present: true,
                            ds_present: false,
                        }) => Err(error),
                        Err(verification_error) => Err(verification_error),
                    };
                }
            }
        }
        self.pending_directory_publication = None;
        if let Err(error) = self.checkpoint_state() {
            self.pending_directory_publication = Some(pending);
            return Err(error);
        }
        Ok(true)
    }

    pub(super) async fn epoch_record(&self, seq: u64) -> Result<(String, EpochRecord)> {
        epoch_record(self.b.mailbox.as_ref(), seq).await
    }

    /// Publishes a new epoch to the mailbox and every extra publisher.
    /// Every destination is tried; the first failure is returned.
    ///
    /// A genesis (epoch 0, or the restart after a purge) is the exception: it
    /// goes to the extra publishers first and stops at the first refusal. The
    /// mailbox copy is the public per-epoch snapshot, which is create-only.
    /// Written before `mls-ds` has taken the head, the snapshot of a genesis
    /// that is then refused and abandoned would hold that epoch number on the
    /// PDS for good, and no later genesis at that number could match it
    /// ([`Error::DirectoryFork`]). A head that only `mls-ds` holds can still
    /// be purged, which raises the floor and restarts the chain above it.
    pub(super) async fn publish_keys(&self, public: &crate::mailbox::EpochPublic) -> Result<()> {
        let record = MailboxKeysRecord::from_public(public, None, self.now());
        let promotion_sig = match (
            self.transport.transport_device_id(),
            self.epochs.get(&public.seq),
        ) {
            (Some(device_id), Some(epoch)) => {
                let keys = epoch.mailbox_keys();
                Some(public.sign_promotion_sig(
                    &keys.sig_secret,
                    &self.did,
                    device_id,
                    &self.transport.transport_public_key(),
                )?)
            }
            _ => None,
        };
        if public.is_genesis() {
            for p in &self.b.publishers {
                p.publish_with_promotion_sig(&record, promotion_sig.as_ref())
                    .await?;
            }
            return self.b.mailbox.publish_mailbox_keys(&record).await;
        }
        let mut result = self.b.mailbox.publish_mailbox_keys(&record).await;
        for p in &self.b.publishers {
            let r = p
                .publish_with_promotion_sig(&record, promotion_sig.as_ref())
                .await;
            if result.is_ok() {
                result = r;
            }
        }
        result
    }

    /// Sign a canonical `PARTRIDGE-PROMOTE-V1:` `promotionSig` (also usable as a
    /// `recoveryChainProof` for MLS leaf-recovery `add` admission) for an explicit
    /// `(seq, head)` using this device's cached epoch signing secret.
    pub fn sign_promotion_sig_for_head(
        &self,
        seq: u64,
        head: &[u8; 32],
        device_id: &str,
    ) -> Result<[u8; 64]> {
        let epoch = self.epochs.get(&seq).ok_or(Error::NotFound("epoch"))?;
        let keys = epoch.mailbox_keys();
        sign_promotion_sig_for(
            &keys.sig_secret,
            &self.did,
            device_id,
            &self.transport.transport_public_key(),
            head,
        )
    }

    /// Synchronously sign `PARTRIDGE-PROMOTE-V1:` for the cached latest epoch,
    /// returning `(epoch_head, promotion_sig)`.
    pub fn sign_latest_promotion_sig(&self, device_id: &str) -> Result<([u8; 32], [u8; 64])> {
        let public = self.latest_public()?;
        let sig = self.sign_promotion_sig_for_head(public.seq, &public.head, device_id)?;
        Ok((public.head, sig))
    }

    /// Sign `PARTRIDGE-PROMOTE-V1:` for `self.latest`, loading the latest epoch
    /// header from the mailbox if not yet cached in memory.
    pub async fn sign_promotion_sig(&self, device_id: &str) -> Result<([u8; 32], [u8; 64])> {
        let head = if let Ok(public) = self.latest_public() {
            public.head
        } else {
            let (_, rec) = self.epoch_record(self.latest).await?;
            rec.public.head
        };
        let sig = self.sign_promotion_sig_for_head(self.latest, &head, device_id)?;
        Ok((head, sig))
    }

    /// Durably mark and publish the newest epoch again. This is the retry
    /// after a partial PDS/DS publication; it never clears the marker until
    /// every configured destination succeeds.
    pub async fn publish_latest_keys(&mut self) -> Result<()> {
        self.mark_directory_publication_pending()?;
        self.retry_pending_directory_publication().await.map(|_| ())
    }

    /// Publishing an inclusive head after a locally decided revocation
    /// would advertise unsafe keys even though new encryption is blocked.
    /// Re-audit the cached latest epoch and include invalid/omitted rows for
    /// keys this client already knows were members.
    async fn ensure_latest_revocation_safe(&self) -> Result<()> {
        let all_revoked = self.all_revoked_keys();
        if all_revoked.is_empty() {
            return Ok(());
        }
        let epoch = self
            .epochs
            .get(&self.latest)
            .ok_or(Error::NotFound("epoch"))?;
        let audit = self.audit_epoch(epoch).await?;
        let served_revoked = confirmed_epoch_member_keys(&audit)
            .map(|member| member.0)
            .chain(
                audit
                    .excluded
                    .iter()
                    .filter_map(|member| member.device_key.map(|key| key.0)),
            )
            .any(|key| all_revoked.contains(&key));
        let omitted_verified_revoked = self.verified.0 == epoch.seq
            && self.verified.1.iter().any(|key| all_revoked.contains(key));
        if served_revoked || omitted_verified_revoked {
            return Err(Error::EpochSquatted {
                seq: epoch.seq,
                reason: "it re-admits a device this client revoked",
            });
        }
        Ok(())
    }

    /// Forward-chain into every epoch opened since this device last synced
    /// (e.g. by a sibling device's revocation or enrollment), then run
    /// [`check_epoch_integrity`](Self::check_epoch_integrity).
    ///
    /// [`Error::NotEpochMember`] means this device has been revoked.
    pub async fn sync_epochs(&mut self) -> Result<SyncReport> {
        self.flush_cache.clear();
        // Publication failure is separately durable; callers with a status
        // surface retry it explicitly, while core sync may still reach a
        // safely verifiable mailbox chain.
        let _ = self.retry_pending_directory_publication().await;
        let opener_revoked = self.all_revoked_keys();
        self.sync_epochs_inner(&BTreeMap::new(), &opener_revoked)
            .await
    }

    /// Sync for reopening a saved client, archiving and roster resolution:
    /// permits uncommitted pending revocations only up to the epoch at which
    /// each pending revocation was decided locally, while refusing any epoch
    /// opened by a revoked/pending device and any newer epoch that re-admits a
    /// pending or revoked device.
    ///
    /// A revocation interrupted before its rotation committed leaves the
    /// current epoch still listing the revoked device. [`sync_epochs`](Self::sync_epochs)
    /// refuses that state, so a client that must reopen in order to finish the
    /// revocation ([`finish_pending_revocations`](Self::finish_pending_revocations))
    /// uses this instead.
    pub async fn sync_epochs_for_archive(&mut self) -> Result<SyncReport> {
        let _ = self.retry_pending_directory_publication().await;
        let allowed_pending = self.pending_revocations.clone();
        let opener_revoked = self.all_revoked_keys();
        self.sync_epochs_inner(&allowed_pending, &opener_revoked)
            .await
    }

    /// Catch up through epochs a sibling opened without knowing about a
    /// revocation still pending here, so that the revocation can be finished
    /// on top of them. Such an epoch still lists the revoked device; it is
    /// accepted only when the directory anchors it and neither a revoked nor a
    /// pending device opened it. Committed revocations stay refused. Each
    /// pending decision then counts from the epoch reached.
    pub async fn sync_epochs_to_finish_revocations(&mut self) -> Result<SyncReport> {
        let opener_revoked = self.all_revoked_keys();
        let published_seq = match self.b.directory.latest(&self.did).await {
            Ok(Some(pub_e)) if pub_e.verify(&self.did, None).is_ok() => pub_e.seq,
            _ => self.latest,
        };
        let max_allowed_seq = self.latest.max(published_seq);
        let mut allowed_pending = self.pending_revocations.clone();
        for val in allowed_pending.values_mut() {
            *val = (*val).max(max_allowed_seq);
        }
        let report = self
            .sync_epochs_inner(&allowed_pending, &opener_revoked)
            .await?;
        let cur = self.latest;
        for val in self.pending_revocations.values_mut() {
            *val = cur;
        }
        self.checkpoint_state()?;
        Ok(report)
    }

    async fn sync_epochs_inner(
        &mut self,
        allowed_pending_until: &BTreeMap<[u8; 32], u64>,
        opener_revoked: &BTreeSet<[u8; 32]>,
    ) -> Result<SyncReport> {
        let from = self.latest;
        let start = self
            .epochs
            .get(&from)
            .cloned()
            .ok_or(Error::NotFound("epoch"))?;
        let reached = chain_forward(
            self.b.mailbox.as_ref(),
            self.b.directory.as_ref(),
            &self.did,
            start,
            self.device.public(),
            &self.device.storage,
            opener_revoked,
        )
        .await?;
        let latest = reached.last().expect("chain contains its start");
        let latest_public = if latest.seq == self.latest {
            let public = self.latest_public()?;
            if !self.own_attester_checked {
                check_own_attester(self.b.directory.as_ref(), &self.did, &public).await?;
            }
            public
        } else {
            verified_own(
                self.b.mailbox.as_ref(),
                self.b.directory.as_ref(),
                &self.did,
                latest,
            )
            .await?
        };
        check_candidate_integrity(
            self.b.mailbox.as_ref(),
            self.b.directory.as_ref(),
            &self.did,
            latest.seq,
            &latest_public.head,
        )
        .await?;
        let all_revoked = self.all_revoked_keys();
        let mut discovered_revocations = BTreeSet::new();
        let mut verified_records = Vec::with_capacity(reached.len());
        for epoch in &reached {
            let (_, rec) = epoch_record(self.b.mailbox.as_ref(), epoch.seq).await?;
            verify_public(epoch, &rec.public)?;
            rec.verify_revocations(&self.did)?;
            discovered_revocations.extend(rec.revocations.iter().map(|k| k.0));
            verified_records.push(rec);
        }
        let first_seq = reached.first().expect("chain contains its start").seq;
        let last_seq = reached.last().expect("chain contains its start").seq;
        let snapshot = AuditSnapshot::load(
            self.b.mailbox.as_ref(),
            self.b.directory.as_ref(),
            &self.did,
            first_seq,
            last_seq,
        )
        .await?;
        let mut latest_audit = None;
        let mut views = Vec::with_capacity(reached.len());
        for (epoch, rec) in reached.iter().zip(verified_records.iter()) {
            let audit = audit_epoch_with_snapshot(
                self.b.mailbox.as_ref(),
                &self.did,
                epoch,
                rec,
                rec.public.is_genesis(),
                &all_revoked,
                &snapshot,
            )
            .await?;
            let is_disallowed_revoked = |key: &[u8; 32]| {
                if self.revoked.contains(key) {
                    return true;
                }
                if self.pending_revocations.contains_key(key) {
                    return allowed_pending_until
                        .get(key)
                        .is_none_or(|&max_seq| epoch.seq > max_seq);
                }
                false
            };
            let served_revoked = confirmed_epoch_member_keys(&audit)
                .map(|member| member.0)
                .chain(
                    audit
                        .excluded
                        .iter()
                        .filter_map(|member| member.device_key.map(|key| key.0)),
                )
                .any(|key| is_disallowed_revoked(&key));
            let omitted_verified_revoked =
                self.verified.0 == epoch.seq && self.verified.1.iter().any(is_disallowed_revoked);
            if served_revoked || omitted_verified_revoked {
                return Err(Error::EpochSquatted {
                    seq: epoch.seq,
                    reason: "it re-admits a device this client revoked",
                });
            }
            self.check_not_tampered_with_revoked(epoch.seq, &audit, &discovered_revocations)?;
            audit.verify_members_hash(epoch.seq, &rec.public)?;
            views.push(MemberView::new(&audit));
            latest_audit = Some(audit);
        }
        let audit = latest_audit.expect("chain contains its start");
        let active_in_latest: BTreeSet<[u8; 32]> =
            confirmed_epoch_member_keys(&audit).map(|k| k.0).collect();
        let readmitted = active_in_latest
            .iter()
            .filter(|k| all_revoked.contains(*k))
            .copied()
            .map(XVerifyingKey)
            .collect::<Vec<_>>();

        let mut latest_cut: Option<(u64, Option<VaultKeyTable>)> = None;
        for (epoch, rec) in reached.iter().zip(verified_records.iter()) {
            if rec.is_hard_shred_boundary() {
                let table = match &rec.compacted_key_table {
                    Some(blob) => Some(VaultKeyTable::open(
                        blob,
                        epoch.root(),
                        &self.did,
                        epoch.seq,
                        &rec.public.head,
                    )?),
                    None => None,
                };
                latest_cut = Some((epoch.seq, table));
            }
        }

        let rekey_owed = self.revocations_owing_rekey(&views).await?;
        let to = latest.seq;
        let mut state_mutated = to != from;
        for k in discovered_revocations {
            if rekey_owed.contains(&k) {
                continue;
            }
            self.pending_revocations.remove(&k);
            if self.revoked.insert(k) {
                state_mutated = true;
            }
        }
        if to > from {
            let promoted: Vec<[u8; 32]> = self
                .pending_revocations
                .keys()
                .filter(|k| !active_in_latest.contains(*k) && !rekey_owed.contains(*k))
                .copied()
                .collect();
            for k in promoted {
                self.pending_revocations.remove(&k);
                self.revoked.insert(k);
                state_mutated = true;
            }
        }
        for e in reached {
            self.epochs.insert(e.seq, e);
        }
        if let Some((cut_seq, table)) = latest_cut {
            // Sibling observed an explicit Hard Shred Compaction Cut at `cut_seq`:
            // zeroize & evict all pre-cut epoch roots and pre-cut MEKs, and adopt
            // the authenticated `VaultKeyTable`.
            let had_pre_cut = self.epochs.keys().any(|&seq| seq < cut_seq) || !self.meks.is_empty();
            self.epochs.retain(|&seq, _| seq >= cut_seq);
            self.mailbox_keys_cache.retain(|&seq, _| seq >= cut_seq);
            self.meks.clear();
            if let Some(t) = table {
                self.vault_key_table = Some(t);
                self.vault_key_table_epoch = Some(cut_seq);
                self.vault_key_table_checked_up_to = Some(to);
            } else {
                self.vault_key_table_checked_up_to = None;
            }
            if had_pre_cut {
                state_mutated = true;
            }
        } else if to > from {
            self.vault_key_table_checked_up_to = None;
        }
        self.latest = to;
        self.adopted(latest_public);
        self.remember_verified(to, audit.valid.iter().map(|v| v.record.device_key_pub.0));
        if state_mutated {
            self.checkpoint_state()?;
        }
        Ok(SyncReport {
            from,
            to,
            readmitted,
            invalid_members: audit.excluded,
        })
    }

    /// Pending revocations of physical devices that `views` (the epochs just
    /// reached, oldest first) already rotated out while a recovery method from
    /// the device's last epoch is still a member. The device could have known
    /// that method, so the revocation is unfinished until it is replaced: a
    /// sibling that only enrolls or rotates excludes the device but carries
    /// the method over.
    async fn revocations_owing_rekey(&self, views: &[MemberView]) -> Result<KeySet> {
        let mut owed = BTreeSet::new();
        let Some(latest) = views.last() else {
            return Ok(owed);
        };
        for key in self.pending_revocations.keys() {
            let last_seen = views.iter().rposition(|v| v.active.contains(key));
            if last_seen != Some(views.len() - 1)
                && !views[last_seen.unwrap_or(0)]
                    .recovery
                    .is_disjoint(&latest.recovery)
                && !self.is_virtual_device(key).await?
            {
                owed.insert(*key);
            }
        }
        Ok(owed)
    }

    /// A device whose record is missing counts as physical.
    async fn is_virtual_device(&self, key: &[u8; 32]) -> Result<bool> {
        Ok(self
            .b
            .mailbox
            .get_device(&XVerifyingKey(*key))
            .await?
            .and_then(|d| d.to_public().ok())
            .is_some_and(|p| p.is_virtual))
    }

    /// Safely clear an unanchored, unverified squatted epoch record at
    /// `seq == self.latest + 1` from the personal mailbox Space (`[CB-40]`).
    ///
    /// Returns `Ok(true)` if the squatted `epoch/<seq>` (and any planted
    /// `epochMember/<seq>-*` records) were deleted from the mailbox store,
    /// `Ok(false)` if `epoch/<seq>` was already absent or is now a valid
    /// sibling rotation (so no deletion was performed), or `Err(...)` if:
    /// - `seq <= self.latest` (local-revocation quarantine on an already-reached
    ///   epoch is never cleared),
    /// - this device's chat transport key is not currently active in the
    ///   directory (`Error::Unattested`),
    /// - `epoch/<seq>` validly chains from `self.latest` and omits this device
    ///   (`Error::NotEpochMember` — either this device was revoked or a
    ///   multi-chunk rotation is in flight), or
    /// - `self.b.directory` (`CompositeDirectory` over PDS `mailboxKeys` and
    ///   `mls-ds` `epoch_chain`) already anchors an epoch at or above `seq`
    ///   (deleting from the Space would fork against the directory).
    pub async fn clear_squatted_epoch(&mut self, seq: u64) -> Result<bool> {
        if seq <= self.latest {
            return Err(Error::EpochSquatted {
                seq,
                reason: "cannot clear an epoch at or below the locally reached head",
            });
        }

        // Caller must hold a currently active chat device key in the directory.
        let mine = self.transport.transport_public_key();
        let current_keys = self.b.directory.device_transport_keys(&self.did).await?;
        if !current_keys.iter().any(|k| k.is_current() && k.key == mine) {
            return Err(Error::Unattested);
        }

        let all_revoked = self.all_revoked_keys();
        // Step through any valid, clean intermediate epochs `self.latest + 1 .. seq`
        // so an offline device that missed a valid sibling rotation before a squat
        // can catch up to `seq - 1` without failing all-or-nothing in `sync_epochs`.
        while self.latest.saturating_add(1) < seq {
            let prev = self
                .epochs
                .get(&self.latest)
                .cloned()
                .ok_or(Error::NotFound("epoch"))?;
            match step_forward(
                self.b.mailbox.as_ref(),
                self.b.directory.as_ref(),
                &self.did,
                &prev,
                self.device.public(),
                &self.device.storage,
                &all_revoked,
            )
            .await?
            {
                StepOutcome::Absent => return Ok(false),
                StepOutcome::Squatted {
                    seq: first_squat,
                    reason,
                } => {
                    return Err(Error::EpochSquatted {
                        seq: first_squat,
                        reason,
                    });
                }
                StepOutcome::Valid(next_epoch) => {
                    let (_, rec) = epoch_record(self.b.mailbox.as_ref(), next_epoch.seq).await?;
                    verify_public(next_epoch.as_ref(), &rec.public)?;
                    rec.verify_revocations(&self.did)?;
                    let audit = self.audit_epoch(&next_epoch).await?;
                    let served_revoked = confirmed_epoch_member_keys(&audit)
                        .map(|m| m.0)
                        .chain(
                            audit
                                .excluded
                                .iter()
                                .filter_map(|m| m.device_key.map(|k| k.0)),
                        )
                        .any(|k| all_revoked.contains(&k));
                    if served_revoked {
                        return Err(Error::EpochSquatted {
                            seq: next_epoch.seq,
                            reason: "it re-admits a device this client revoked",
                        });
                    }
                    self.check_not_tampered(next_epoch.seq, &audit)?;
                    audit.verify_members_hash(next_epoch.seq, &rec.public)?;
                    let reached_seq = next_epoch.seq;
                    self.epochs.insert(reached_seq, *next_epoch);
                    self.latest = reached_seq;
                    self.adopted(rec.public);
                    self.remember_verified(
                        reached_seq,
                        audit.valid.iter().map(|v| v.record.device_key_pub.0),
                    );
                    self.checkpoint_state()?;
                }
            }
        }

        let expected_next = self
            .latest
            .checked_add(1)
            .ok_or(Error::Malformed("epoch sequence overflow"))?;
        if seq != expected_next {
            return Err(Error::EpochSquatted {
                seq,
                reason: "squatted epoch is not the immediate successor of latest",
            });
        }

        let prev = self
            .epochs
            .get(&self.latest)
            .cloned()
            .ok_or(Error::NotFound("epoch"))?;
        match step_forward(
            self.b.mailbox.as_ref(),
            self.b.directory.as_ref(),
            &self.did,
            &prev,
            self.device.public(),
            &self.device.storage,
            &all_revoked,
        )
        .await?
        {
            StepOutcome::Absent => return Ok(false),
            StepOutcome::Valid(next_epoch) => {
                let (_, rec) = epoch_record(self.b.mailbox.as_ref(), next_epoch.seq).await?;
                verify_public(next_epoch.as_ref(), &rec.public)?;
                rec.verify_revocations(&self.did)?;
                let audit = self.audit_epoch(&next_epoch).await?;
                audit.verify_members_hash(next_epoch.seq, &rec.public)?;
                let served_revoked = confirmed_epoch_member_keys(&audit)
                    .map(|m| m.0)
                    .chain(
                        audit
                            .excluded
                            .iter()
                            .filter_map(|m| m.device_key.map(|k| k.0)),
                    )
                    .any(|k| all_revoked.contains(&k));
                if !served_revoked {
                    self.sync_epochs().await?;
                    return Ok(false);
                }
                ensure_seq_unanchored_in_directory(
                    self.b.directory.as_ref(),
                    &self.did,
                    seq,
                    self.latest,
                )
                .await?;
                return Err(Error::EpochSquatted {
                    seq,
                    reason: "it re-admits a device this client revoked",
                });
            }
            StepOutcome::Squatted { .. } => {}
        }

        // Refuse deletion only if this device's own record carries a valid
        // signed revocation from an attested physical device of the account.
        if let Ok(Some(my_dev)) = self
            .b
            .mailbox
            .get_device(&self.device.public().device_key_pub)
            .await
            && my_dev.revoked_at.is_some()
        {
            let (_, prev_rec) = epoch_record(self.b.mailbox.as_ref(), prev.seq).await?;
            verify_public(&prev, &prev_rec.public)?;
            prev_rec.verify_revocations(&self.did)?;
            let mut combined_revoked = all_revoked.clone();
            combined_revoked.extend(prev_rec.revocations.iter().map(|k| k.0));
            let all_devices = self.b.mailbox.list_devices().await?;
            let current_transport: BTreeSet<[u8; 32]> = self
                .b
                .directory
                .device_transport_keys(&self.did)
                .await?
                .into_iter()
                .filter(|k| k.is_current())
                .map(|k| k.key)
                .collect();
            let raw_members = self.b.mailbox.list_epoch_members(prev.seq).await?;
            let epoch_physical = super::members::verified_physical_member_keys(&prev, &raw_members);
            let valid_revokers = super::members::valid_revoker_keys(
                &self.did,
                &all_devices,
                &current_transport,
                &epoch_physical,
                &combined_revoked,
            );
            if matches!(
                super::members::check_signed_revocation(
                    &self.did,
                    &my_dev,
                    &self.device.public().device_key_pub,
                    &valid_revokers,
                ),
                Ok(true)
            ) {
                return Err(Error::NotEpochMember);
            }
        }

        for _ in 0..4 {
            // Cross-check the directory (`CompositeDirectory` = PDS + `mls-ds`) BEFORE
            // deleting from the mailbox Space: if either directory source already anchors
            // `seq` (or is incomplete/divergent), never delete `epoch/<seq>`.
            ensure_seq_unanchored_in_directory(
                self.b.directory.as_ref(),
                &self.did,
                seq,
                self.latest,
            )
            .await?;

            // Re-verify right before deletion (and on every concurrent-delete retry)
            // so a sibling rotation that landed in the race window is never clobbered.
            match step_forward(
                self.b.mailbox.as_ref(),
                self.b.directory.as_ref(),
                &self.did,
                &prev,
                self.device.public(),
                &self.device.storage,
                &all_revoked,
            )
            .await?
            {
                StepOutcome::Absent => return Ok(false),
                StepOutcome::Valid(next_epoch) => {
                    let (_, rec) = epoch_record(self.b.mailbox.as_ref(), next_epoch.seq).await?;
                    verify_public(next_epoch.as_ref(), &rec.public)?;
                    rec.verify_revocations(&self.did)?;
                    let audit = self.audit_epoch(&next_epoch).await?;
                    audit.verify_members_hash(next_epoch.seq, &rec.public)?;
                    let served_revoked = confirmed_epoch_member_keys(&audit)
                        .map(|m| m.0)
                        .chain(
                            audit
                                .excluded
                                .iter()
                                .filter_map(|m| m.device_key.map(|k| k.0)),
                        )
                        .any(|k| all_revoked.contains(&k));
                    if !served_revoked {
                        self.sync_epochs().await?;
                        return Ok(false);
                    }
                    return Err(Error::EpochSquatted {
                        seq,
                        reason: "it re-admits a device this client revoked",
                    });
                }
                StepOutcome::Squatted { .. } => {}
            }

            match self.b.mailbox.delete_squatted_epoch(seq).await {
                Ok(()) => return Ok(true),
                Err(Error::NotFound("record")) => continue,
                Err(e) => return Err(e),
            }
        }
        Err(Error::Conflict)
    }

    /// SPEC §10 mitigation for a backend that hides newer epochs: fails with
    /// [`Error::EpochTruncated`] if the directory's published latest epoch
    /// for this account is ahead of the newest epoch this device reached.
    pub async fn check_epoch_integrity(&self) -> Result<()> {
        let head = self.latest_public()?.head;
        check_candidate_integrity(
            self.b.mailbox.as_ref(),
            self.b.directory.as_ref(),
            &self.did,
            self.latest,
            &head,
        )
        .await
    }

    /// The secret of my epoch `seq`, backward-chaining lazily from the
    /// nearest newer epoch I hold (SPEC §5.4, p.36). Each recovered epoch
    /// is authenticated against its published record.
    pub(super) async fn epoch_secret(&mut self, seq: u64) -> Result<EpochSecret> {
        if let Some(e) = self.epochs.get(&seq) {
            return Ok(e.clone());
        }
        if seq > self.latest {
            self.sync_epochs().await?;
            if let Some(e) = self.epochs.get(&seq) {
                return Ok(e.clone());
            }
        }
        let next = seq
            .checked_add(1)
            .ok_or(Error::Malformed("epoch sequence overflow"))?;
        let mut cur = self
            .epochs
            .range(next..)
            .next()
            .map(|(_, e)| e.clone())
            .ok_or(Error::NotFound("epoch"))?;
        let mut inserted = false;
        while cur.seq > seq {
            let (_, record) = self.epoch_record(cur.seq).await?;
            let prev_seq = cur
                .seq
                .checked_sub(1)
                .ok_or(Error::Malformed("epoch 0 has no predecessor"))?;
            let (prev_id, prev_record) = self.epoch_record(prev_seq).await?;
            match step_backward(&self.did, &cur, &record, &prev_id)? {
                BackwardStep::Previous(prev) => {
                    verify_public(&prev, &prev_record.public)?;
                    self.epochs.insert(prev.seq, prev.clone());
                    inserted = true;
                    cur = prev;
                }
                BackwardStep::HardShredBoundary { .. } => {
                    if inserted {
                        self.checkpoint_state()?;
                    }
                    return Err(Error::Shredded);
                }
            }
        }
        if inserted {
            self.checkpoint_state()?;
        }
        Ok(cur)
    }

    /// Revoke a device: record it in this client's local revoked set,
    /// mark it revoked in the store with a signed [`DeviceRevocation`], then
    /// open a new epoch that carries over every other unrevoked member
    /// ([CB-11], [CB-25]), re-keys recovery methods on physical revocation,
    /// and publishes its keys.
    ///
    /// Fails with [`Error::RecoveryRekeyRequired`] if an active
    /// `Mechanism::Passkey` method would be invalidated; use
    /// [`revoke_device_with_plan`](Self::revoke_device_with_plan) to supply
    /// fresh passkey PRF material or explicitly approve downgrade/removal.
    ///
    /// If the new epoch is written to the mailbox store but directory
    /// publication fails, returns [`Error::EpochUnanchored`] carrying the
    /// completed [`RotationReport`] directly (and also retains it via
    /// [`last_unanchored_rotation`](Self::last_unanchored_rotation)).
    pub async fn revoke_device(&mut self, target: &XVerifyingKey) -> Result<RotationReport> {
        self.revoke_device_with_plan(target, &RecoveryRekeyPlan::default())
            .await
    }

    /// [`revoke_device`](Self::revoke_device) with a caller-supplied
    /// [`RecoveryRekeyPlan`] mapping active recovery methods to replacement
    /// material (such as fresh WebAuthn PRF output and `rp_id` for passkeys)
    /// or explicit downgrade/drop choices.
    pub async fn revoke_device_with_plan(
        &mut self,
        target: &XVerifyingKey,
        rekey_plan: &RecoveryRekeyPlan,
    ) -> Result<RotationReport> {
        match self
            .revoke_device_with_plan_and_report(target, rekey_plan)
            .await?
        {
            (report, None) => {
                self.last_unanchored_rotation = None;
                Ok(report)
            }
            (report, Some(err)) => {
                let seq = report.new_epoch;
                self.last_unanchored_rotation = Some(report.clone());
                Err(Error::EpochUnanchored {
                    seq,
                    reason: err.to_string(),
                    report: Box::new(report),
                })
            }
        }
    }

    /// [`revoke_device`](Self::revoke_device), returning `(report, Some(err))`
    /// instead of [`Error::EpochUnanchored`] when the mailbox rotation succeeded
    /// and only directory publication remained pending.
    pub async fn revoke_device_with_report(
        &mut self,
        target: &XVerifyingKey,
    ) -> Result<(RotationReport, Option<Error>)> {
        self.revoke_device_with_plan_and_report(target, &RecoveryRekeyPlan::default())
            .await
    }

    /// [`revoke_device_with_plan`](Self::revoke_device_with_plan), returning
    /// `(report, Some(err))` instead of [`Error::EpochUnanchored`] when the
    /// mailbox rotation succeeded and only directory publication remained pending.
    pub async fn revoke_device_with_plan_and_report(
        &mut self,
        target: &XVerifyingKey,
        rekey_plan: &RecoveryRekeyPlan,
    ) -> Result<(RotationReport, Option<Error>)> {
        if *target == self.device.public().device_key_pub {
            return Err(Error::Malformed("a device cannot revoke itself"));
        }
        if self.outbox.values().any(|items| !items.is_empty())
            || self.owner_outbox.values().any(|items| !items.is_empty())
        {
            return Err(Error::PendingWrites);
        }
        self.flush_cache.clear();
        let already_known =
            self.pending_revocations.contains_key(&target.0) || self.revoked.contains(&target.0);
        // A missing prompt is not a removal decision. Check before recording
        // a new decision locally, and again below if sync advances the epoch.
        let preflight_epoch = self.latest;
        if !already_known {
            self.preflight_recovery_rekey(target, rekey_plan).await?;
            // Allow catching up through epochs already anchored in the directory
            // before this local revocation decision, while refusing any
            // unanchored Space-only race opened by `target` or any previously
            // revoked/pending key.
            let pre_existing_revoked = self.all_revoked_keys();
            let published_seq = match self.b.directory.latest(&self.did).await {
                Ok(Some(pub_e)) if pub_e.verify(&self.did, None).is_ok() => pub_e.seq,
                _ => self.latest,
            };
            let max_decision_seq = self.latest.max(published_seq);
            self.pending_revocations.insert(target.0, max_decision_seq);
            self.checkpoint_state()?;
            let mut allowed_pending = self.pending_revocations.clone();
            allowed_pending.insert(target.0, max_decision_seq);
            // Check that no epoch above `published_seq` in the mailbox was opened by `target`.
            if let Ok(Some(unanchored_next)) = self
                .b
                .mailbox
                .get_epoch(max_decision_seq.saturating_add(1))
                .await
                && let Ok(rec) = unanchored_next.value.to_record()
                && rec.opened_by == *target
            {
                return Err(Error::EpochSquatted {
                    seq: max_decision_seq.saturating_add(1),
                    reason: "it was opened by a device this client revoked",
                });
            }
            self.sync_epochs_inner(&allowed_pending, &pre_existing_revoked)
                .await?;
            if self.pending_revocations.contains_key(&target.0) {
                self.pending_revocations.insert(target.0, self.latest);
                self.checkpoint_state()?;
            }
        } else {
            let allowed_pending = self.pending_revocations.clone();
            let opener_revoked = self.all_revoked_keys();
            self.sync_epochs_inner(&allowed_pending, &opener_revoked)
                .await?;
        }

        if (already_known || self.latest != preflight_epoch)
            && let Err(error) = self.preflight_recovery_rekey(target, rekey_plan).await
        {
            // No signed stamp has been sent for this new request. Preserve
            // any earlier, interrupted decision and its durable retry.
            if !already_known && error == Error::RecoveryRekeyRequired {
                self.cancel_pending_revocation(target)?;
            }
            return Err(error);
        }
        let now = self.now();
        let mut to_stamp: BTreeSet<[u8; 32]> = self.pending_revocations.keys().copied().collect();
        to_stamp.insert(target.0);
        let mut rekey_virtual_methods = false;
        for key_bytes in &to_stamp {
            let key = XVerifyingKey(*key_bytes);
            let device = self.b.mailbox.get_device(&key).await?;
            let missing = device.is_none();
            let is_virtual = device
                .and_then(|d| d.to_public().ok())
                .is_some_and(|p| p.is_virtual);
            if !is_virtual {
                rekey_virtual_methods = true;
            }
            if missing && already_known {
                // Nothing to stamp. The rotation below still excludes the key, and
                // failing here would leave the saved decision impossible to finish.
                continue;
            }
            let rev = DeviceRevocation::sign(&self.did, &key, &now, &self.device.device_key)?;
            let rev_def = crate::records::DeviceRevocationDef::from_revocation(&rev);
            for attempt in 1.. {
                match self
                    .b
                    .mailbox
                    .set_device_revocation(&key, &now, &rev_def)
                    .await
                {
                    // Another writer won this commit; the store re-reads the record.
                    Err(Error::Conflict) if attempt < ROTATE_ATTEMPTS => {}
                    Err(error) => return Err(error),
                    Ok(()) => break,
                }
            }
        }

        for _ in 0..ROTATE_ATTEMPTS {
            let exclude = self.all_revoked_keys();
            match self
                .rotate_inner(
                    &exclude,
                    Some(*target),
                    rekey_virtual_methods,
                    None,
                    rekey_plan,
                    None,
                )
                .await
            {
                Err(Error::Conflict) => {
                    self.sync_epochs_to_finish_revocations().await?;
                }
                Ok((report, unfinished, _)) => return Ok((report, unfinished)),
                Err(e) => return Err(e),
            }
        }
        Err(Error::Conflict)
    }

    async fn preflight_recovery_rekey(
        &self,
        target: &XVerifyingKey,
        plan: &RecoveryRekeyPlan,
    ) -> Result<()> {
        if !plan.needs_preflight() {
            return Ok(());
        }
        let mut physical = !self.is_virtual_device(&target.0).await?;
        for key in self.pending_revocations.keys() {
            physical = physical || !self.is_virtual_device(key).await?;
        }
        if physical {
            let now = self.b.clock.now_ms();
            let mut issued_code = false;
            for method in self.list_recovery_methods().await? {
                if !method.revoked
                    && !method.stale_at(now)
                    && method.device_key != *target
                    && !self.revoked.contains(&method.device_key.0)
                    && !self.pending_revocations.contains_key(&method.device_key.0)
                {
                    plan.action_for(&method.vdevice_id, method.mechanism, &mut issued_code)?;
                }
            }
        }
        Ok(())
    }

    /// Finish every revocation this client decided but whose rotation never
    /// committed (a failed request, or the process ended). Returns the rotation
    /// that finished them, or `None` when nothing was pending or another device
    /// already rotated the revoked devices out and replaced the recovery methods
    /// they could have known.
    ///
    /// The report can carry a replacement recovery code
    /// ([`RotationReport::rekeyed_recovery`]) that no one has seen yet.
    /// Directory publication failure is reported as in
    /// [`revoke_device`](Self::revoke_device).
    pub async fn finish_pending_revocations(&mut self) -> Result<Option<RotationReport>> {
        self.finish_pending_revocations_with_plan(&RecoveryRekeyPlan::default())
            .await
    }

    /// Retry a previous removal with the same recovery choices.
    pub async fn finish_pending_revocations_with_plan(
        &mut self,
        plan: &RecoveryRekeyPlan,
    ) -> Result<Option<RotationReport>> {
        if self.pending_revocations.is_empty() {
            return Ok(None);
        }
        self.sync_epochs_to_finish_revocations().await?;
        let Some(target) = self.pending_revocations.keys().next().copied() else {
            return Ok(None);
        };
        self.revoke_device_with_plan(&XVerifyingKey(target), plan)
            .await
            .map(Some)
    }

    /// Delete the erasable share, then the bundle, of every recovery method
    /// this client knows a committed epoch revoked. A bundle outlives its
    /// revocation only while its share could not be deleted, so the bundle
    /// itself records the unfinished deletion and any enrolled device can
    /// finish it. Returns how many methods were removed.
    ///
    /// Fails with [`Error::RecoveryShareUnavailable`], keeping the bundle, when
    /// a method may have a share and no share store is configured
    /// ([`set_recovery_shares`](Self::set_recovery_shares)).
    pub async fn finish_revoked_recovery_deletions(&self) -> Result<usize> {
        let mut removed = 0;
        for entry in self.b.mailbox.list_virtual_device_records().await? {
            let Ok(vdev) = entry else { continue };
            let Ok((record, _)) = vdev.to_bundle_for_did(&self.did) else {
                continue;
            };
            if self.revoked.contains(&record.public.device_key_pub.0) {
                if self.shares.is_none() && record.mechanism != Mechanism::Keychain {
                    return Err(Error::RecoveryShareUnavailable);
                }
                self.delete_recovery_material(&record.vdevice_id).await?;
                removed += 1;
            }
        }
        Ok(removed)
    }

    /// Locally tracked `vdevice_id`s whose V3 recovery shares were staged
    /// before a commit finished and have not yet been committed or rolled back.
    pub fn staged_recovery_shares(&self) -> BTreeSet<[u8; 16]> {
        self.staged_recovery_shares.keys().copied().collect()
    }

    /// Register a confirmed abandoned upload from this device for cleanup.
    pub fn track_staged_recovery_share(&mut self, id: [u8; 16]) -> Result<()> {
        self.record_staged_recovery_share(id, 0)
    }

    pub(super) fn stage_recovery_share(
        &mut self,
        id: [u8; 16],
        after_epoch: u64,
    ) -> Result<&crate::recovery_share::RecoveryShares> {
        if self.shares.is_none() {
            return Err(Error::RecoveryShareUnavailable);
        }
        self.record_staged_recovery_share(id, after_epoch)?;
        self.shares.as_ref().ok_or(Error::RecoveryShareUnavailable)
    }

    fn record_staged_recovery_share(&mut self, id: [u8; 16], after_epoch: u64) -> Result<()> {
        if let Some(sink) = &self.state_sink {
            sink.checkpoint_recovery_share(id, Some(after_epoch))?;
        }
        self.staged_recovery_shares.insert(id, after_epoch);
        Ok(())
    }

    pub(super) fn retire_staged_share(&mut self, id: [u8; 16]) -> Result<()> {
        if self.staged_recovery_shares.contains_key(&id) {
            if let Some(sink) = &self.state_sink {
                sink.checkpoint_recovery_share(id, None)?;
            }
            self.staged_recovery_shares.remove(&id);
        }
        Ok(())
    }

    /// Retry cleanup only for setups staged by this device. Never infer that
    /// a sibling's share is disposable from its absence in a local view.
    pub async fn reconcile_recovery_shares(&mut self) -> Result<usize> {
        if let Some(sink) = &self.state_sink {
            self.staged_recovery_shares
                .extend(sink.staged_recovery_shares()?);
        }
        if self.staged_recovery_shares.is_empty() {
            return Ok(0);
        }
        self.sync_epochs().await?;
        let epoch = self
            .epochs
            .get(&self.latest)
            .ok_or(Error::NotFound("epoch"))?;
        let audit = self.audit_epoch(epoch).await?;
        self.check_not_tampered(epoch.seq, &audit)?;
        let (_, record) = epoch_record(self.b.mailbox.as_ref(), epoch.seq).await?;
        verify_public(epoch, &record.public)?;
        audit.verify_members_hash(epoch.seq, &record.public)?;
        let live: BTreeSet<_> = audit
            .valid
            .iter()
            .filter_map(|member| member.vdevice_meta.map(|(vid, _)| vid))
            .collect();
        let mut removed = 0;
        for (vid, after_epoch) in self.staged_recovery_shares.clone() {
            if live.contains(&vid) {
                self.retire_staged_share(vid)?;
                continue;
            }
            // Another process may be between the upload and the mailbox
            // commit. Never race it until its intended epoch has settled.
            if self.latest < after_epoch {
                continue;
            }
            let shares = self
                .shares
                .as_ref()
                .ok_or(Error::RecoveryShareUnavailable)?;
            shares.store.delete_share(&vid).await?;
            if self.b.mailbox.get_virtual_device(&vid).await?.is_some() {
                self.b.mailbox.delete_virtual_device(&vid).await?;
            }
            self.retire_staged_share(vid)?;
            removed += 1;
        }
        Ok(removed)
    }

    /// Share first: the bundle must survive a failed share deletion, or
    /// nothing would record that the share is still there.
    async fn delete_recovery_material(&self, vdevice_id: &[u8; 16]) -> Result<()> {
        if let Some(shares) = &self.shares {
            shares.store.delete_share(vdevice_id).await?;
        }
        self.b.mailbox.delete_virtual_device(vdevice_id).await
    }

    /// Report from the most recent rotation whose mailbox write committed while
    /// directory publication remained pending.
    pub fn last_unanchored_rotation(&self) -> Option<&RotationReport> {
        self.last_unanchored_rotation.as_ref()
    }

    /// Cancel an uncommitted local revocation decision before its rotation
    /// completes. Returns `Ok(true)` if `target` was pending and removed, or
    /// `Ok(false)` if `target` was not pending (including if already rotated out).
    pub fn cancel_pending_revocation(&mut self, target: &XVerifyingKey) -> Result<bool> {
        let Some(prev_seq) = self.pending_revocations.remove(&target.0) else {
            return Ok(false);
        };
        if let Err(err) = self.checkpoint_state() {
            self.pending_revocations.insert(target.0, prev_seq);
            return Err(err);
        }
        Ok(true)
    }

    /// Devices whose revocation rotation has not yet committed.
    pub fn pending_revocation_devices(&self) -> impl Iterator<Item = XVerifyingKey> + '_ {
        self.pending_revocations.keys().copied().map(XVerifyingKey)
    }

    /// Devices this client has revoked (committed or pending). Part of the
    /// persisted client state ([`Labyrinth::export_state`]).
    pub fn revoked_devices(&self) -> impl Iterator<Item = XVerifyingKey> + '_ {
        self.all_revoked_keys().into_iter().map(XVerifyingKey)
    }

    /// Recover from losing an unanchored directory publication race: if this
    /// client holds an unanchored local tip `self.latest` (`pending_directory_publication == Some(self.latest)`)
    /// and the directory independently anchors a competing chain from `self.latest - 1`,
    /// roll back the unanchored local tip, adopt the anchored chain, and
    /// immediately rotate to evict any locally revoked device still present on
    /// the anchored chain.
    pub async fn recover_unanchored_fork(&mut self) -> Result<Option<RotationReport>> {
        self.recover_unanchored_fork_with_plan(&RecoveryRekeyPlan::default())
            .await
    }

    /// Reconcile a competing anchor while honoring the caller's recovery choices.
    pub async fn recover_unanchored_fork_with_plan(
        &mut self,
        rekey_plan: &RecoveryRekeyPlan,
    ) -> Result<Option<RotationReport>> {
        let Some(pending) = self.pending_directory_publication else {
            return Ok(None);
        };
        if pending != self.latest || pending == 0 {
            return Ok(None);
        }
        let anchored = match self.b.directory.latest_two_source(&self.did).await? {
            Some(a) => Some(a),
            None => self.b.directory.latest(&self.did).await?,
        };
        let Some(anchored) = anchored else {
            return Ok(None);
        };
        anchored.verify(&self.did, None)?;
        check_own_attester(self.b.directory.as_ref(), &self.did, &anchored).await?;
        if anchored.seq < pending {
            return Ok(None);
        }
        let my_pending_head = self.latest_public().ok().map(|p| p.head);
        if anchored.seq == pending && my_pending_head == Some(anchored.head) {
            let _ = self.retry_pending_directory_publication().await?;
            return Ok(None);
        }

        let base_seq = pending - 1;
        let base_secret = self.epoch_secret(base_seq).await?;
        let (_, base_rec) = epoch_record(self.b.mailbox.as_ref(), base_seq).await?;
        verify_public(&base_secret, &base_rec.public)?;

        // Verify the mailbox holds a continuous chain from `base_seq` to `anchored.head`.
        let mut cursor_pub = base_rec.public.clone();
        for seq in pending..=anchored.seq {
            let (_, next_rec) = epoch_record(self.b.mailbox.as_ref(), seq).await?;
            next_rec.public.verify(&self.did, Some(&cursor_pub))?;
            next_rec.verify_revocations(&self.did)?;
            cursor_pub = next_rec.public;
        }
        if cursor_pub.head != anchored.head {
            return Err(Error::Malformed(
                "anchored directory head does not match mailbox chain",
            ));
        }

        let must_evict = self.all_revoked_keys();
        let saved_epochs = self.epochs.clone();
        let saved_latest = self.latest;
        let saved_own = self.own_latest.clone();
        let saved_attester = self.own_attester_checked;
        let saved_pending_pub = self.pending_directory_publication;
        let saved_verified = self.verified.clone();
        let saved_revoked = self.revoked.clone();
        let saved_pending_rev = self.pending_revocations.clone();

        let adopt_res: Result<(Audit, KeySet, KeySet)> = async {
            self.epochs.retain(|&seq, _| seq <= base_seq);
            self.latest = base_seq;
            self.own_latest = Some(base_rec.public.clone());
            self.own_attester_checked = true;
            self.pending_directory_publication = None;
            self.verified = (base_seq, BTreeSet::new());

            let reached = chain_forward(
                self.b.mailbox.as_ref(),
                self.b.directory.as_ref(),
                &self.did,
                base_secret,
                self.device.public(),
                &self.device.storage,
                &BTreeSet::new(),
            )
            .await?;
            let tip = reached.last().expect("non-empty");
            if tip.seq < anchored.seq {
                return Err(Error::EpochTruncated {
                    published: anchored.seq,
                    reached: tip.seq,
                });
            }
            let mut chain_revoked = BTreeSet::new();
            let mut latest_audit = None;
            let mut views = Vec::with_capacity(reached.len());
            for ep in &reached {
                let (_, rec) = epoch_record(self.b.mailbox.as_ref(), ep.seq).await?;
                verify_public(ep, &rec.public)?;
                rec.verify_revocations(&self.did)?;
                chain_revoked.extend(rec.revocations.iter().map(|k| k.0));
                let audit = self.audit_epoch(ep).await?;
                audit.verify_members_hash(ep.seq, &rec.public)?;
                views.push(MemberView::new(&audit));
                latest_audit = Some(audit);
            }
            let tip_pub = verified_own(
                self.b.mailbox.as_ref(),
                self.b.directory.as_ref(),
                &self.did,
                tip,
            )
            .await?;
            check_candidate_integrity(
                self.b.mailbox.as_ref(),
                self.b.directory.as_ref(),
                &self.did,
                tip.seq,
                &tip_pub.head,
            )
            .await?;
            let audit = latest_audit.expect("non-empty");
            let rekey_owed = self.revocations_owing_rekey(&views).await?;
            let to = tip.seq;
            for e in reached {
                self.epochs.insert(e.seq, e);
            }
            self.latest = to;
            self.adopted(tip_pub);
            self.remember_verified(to, audit.valid.iter().map(|v| v.record.device_key_pub.0));
            // A competing anchor can introduce a new passkey. Refuse an
            // incomplete plan while the adopted state can still be restored.
            if rekey_plan.needs_preflight() {
                for key in confirmed_epoch_member_keys(&audit) {
                    if must_evict.contains(&key.0) && !self.is_virtual_device(&key.0).await? {
                        self.preflight_recovery_rekey(&key, rekey_plan).await?;
                        break;
                    }
                }
            }
            Ok((audit, chain_revoked, rekey_owed))
        }
        .await;

        let (audit, chain_revoked, rekey_owed) = match adopt_res {
            Ok(v) => v,
            Err(err) => {
                self.epochs = saved_epochs;
                self.latest = saved_latest;
                self.own_latest = saved_own;
                self.own_attester_checked = saved_attester;
                self.pending_directory_publication = saved_pending_pub;
                self.verified = saved_verified;
                self.revoked = saved_revoked;
                self.pending_revocations = saved_pending_rev;
                return Err(err);
            }
        };

        for k in chain_revoked {
            if rekey_owed.contains(&k) {
                continue;
            }
            self.pending_revocations.remove(&k);
            self.revoked.insert(k);
        }

        let active_in_tip: BTreeSet<[u8; 32]> =
            confirmed_epoch_member_keys(&audit).map(|k| k.0).collect();
        let still_present: Vec<XVerifyingKey> = must_evict
            .iter()
            .filter(|k| active_in_tip.contains(*k))
            .copied()
            .map(XVerifyingKey)
            .collect();
        if still_present.is_empty() {
            for k in must_evict {
                if rekey_owed.contains(&k) {
                    continue;
                }
                self.pending_revocations.remove(&k);
                self.revoked.insert(k);
            }
            self.flush_cache.clear();
            self.checkpoint_state()?;
            return Ok(None);
        }

        // At least one locally revoked device is still active on the winning
        // anchored fork: stamp signed revocations and rotate immediately!
        for k in &still_present {
            self.revoked.remove(&k.0);
            self.pending_revocations.insert(k.0, self.latest);
        }
        let now = self.now();
        let mut rekey_virtual_methods = false;
        for k in &still_present {
            let is_virtual = self
                .b
                .mailbox
                .get_device(k)
                .await?
                .and_then(|d| d.to_public().ok())
                .is_some_and(|p| p.is_virtual);
            if !is_virtual {
                rekey_virtual_methods = true;
            }
            let rev = DeviceRevocation::sign(&self.did, k, &now, &self.device.device_key)?;
            let rev_def = crate::records::DeviceRevocationDef::from_revocation(&rev);
            self.b
                .mailbox
                .set_device_revocation(k, &now, &rev_def)
                .await?;
        }
        let exclude = self.all_revoked_keys();
        let primary = still_present.first().copied();
        let (report, unfinished, _) = self
            .rotate_inner(
                &exclude,
                primary,
                rekey_virtual_methods,
                None,
                rekey_plan,
                None,
            )
            .await?;
        if let Some(err) = unfinished {
            let seq = report.new_epoch;
            self.last_unanchored_rotation = Some(report.clone());
            return Err(Error::EpochUnanchored {
                seq,
                reason: err.to_string(),
                report: Box::new(report),
            });
        }
        self.last_unanchored_rotation = None;
        Ok(Some(report))
    }

    /// Rotate the mailbox to the next epoch while carrying over unrevoked
    /// members, and report every member the rotation dropped.
    pub async fn rotate_epoch(&mut self) -> Result<RotationReport> {
        if self.outbox.values().any(|items| !items.is_empty())
            || self.owner_outbox.values().any(|items| !items.is_empty())
        {
            return Err(Error::PendingWrites);
        }
        self.flush_cache.clear();
        self.sync_epochs().await?;
        for _ in 0..ROTATE_ATTEMPTS {
            let exclude = self.all_revoked_keys();
            match self
                .rotate_inner(
                    &exclude,
                    None,
                    false,
                    None,
                    &RecoveryRekeyPlan::default(),
                    None,
                )
                .await
            {
                Err(Error::Conflict) => {
                    self.sync_epochs_to_finish_revocations().await?;
                }
                Ok((report, None, _)) => return Ok(report),
                Ok((report, Some(err), _)) => {
                    self.last_unanchored_rotation = Some(report);
                    return Err(err);
                }
                Err(error) => return Err(error),
            }
        }
        Err(Error::Conflict)
    }

    /// Atomically stage a new passkey virtual device and its V3 custodian share
    /// directly inside a single epoch rotation (`E -> E + 1`), rolling back the
    /// staged virtual device bundle and custodian share if epoch commit fails.
    pub(super) async fn stage_passkey_in_rotation(
        &mut self,
        material: &PasskeyRekeyMaterial,
    ) -> Result<RecoverySetup> {
        if self.outbox.values().any(|items| !items.is_empty())
            || self.owner_outbox.values().any(|items| !items.is_empty())
        {
            return Err(Error::PendingWrites);
        }
        self.flush_cache.clear();
        self.sync_epochs().await?;
        let default_plan = RecoveryRekeyPlan::default();
        for _ in 0..ROTATE_ATTEMPTS {
            let exclude = self.all_revoked_keys();
            match self
                .rotate_inner(
                    &exclude,
                    None,
                    false,
                    None,
                    &default_plan,
                    Some(StagedNewRecovery::Passkey(material)),
                )
                .await
            {
                Err(Error::Conflict) => {
                    self.sync_epochs_to_finish_revocations().await?;
                }
                Ok((report, None, _)) => {
                    self.last_unanchored_rotation = None;
                    return report.staged_passkey_recovery.ok_or(Error::Malformed(
                        "staged passkey setup missing from rotation",
                    ));
                }
                Ok((report, Some(err), _)) => {
                    let seq = report.new_epoch;
                    self.last_unanchored_rotation = Some(report.clone());
                    return Err(Error::EpochUnanchored {
                        seq,
                        reason: err.to_string(),
                        report: Box::new(report),
                    });
                }
                Err(error) => return Err(error),
            }
        }
        Err(Error::Conflict)
    }

    /// Atomically stage a new V3 `Mechanism::Code` virtual device and its
    /// custodian share inside a single epoch rotation (`E -> E + 1`) so an
    /// in-flight rotation cannot drop the returned code. On conflict, re-reads
    /// the winning epoch (honoring any concurrent revocations) before retrying
    /// with fresh virtual device keys and share material.
    pub(super) async fn stage_code_in_rotation(&mut self) -> Result<RecoverySetup> {
        if self.outbox.values().any(|items| !items.is_empty())
            || self.owner_outbox.values().any(|items| !items.is_empty())
        {
            return Err(Error::PendingWrites);
        }
        self.flush_cache.clear();
        self.sync_epochs().await?;
        let default_plan = RecoveryRekeyPlan::default();
        for _ in 0..ROTATE_ATTEMPTS {
            let exclude = self.all_revoked_keys();
            match self
                .rotate_inner(
                    &exclude,
                    None,
                    false,
                    None,
                    &default_plan,
                    Some(StagedNewRecovery::Code),
                )
                .await
            {
                Err(Error::Conflict) => {
                    self.sync_epochs_to_finish_revocations().await?;
                }
                Ok((_, None, Some(setup))) => {
                    self.last_unanchored_rotation = None;
                    return Ok(setup);
                }
                Ok((_, None, None)) => {
                    return Err(Error::Malformed(
                        "staged recovery code setup missing from rotation",
                    ));
                }
                Ok((report, Some(err), _)) => {
                    let seq = report.new_epoch;
                    self.last_unanchored_rotation = Some(report.clone());
                    return Err(Error::EpochUnanchored {
                        seq,
                        reason: err.to_string(),
                        report: Box::new(report),
                    });
                }
                Err(error) => return Err(error),
            }
        }
        Err(Error::Conflict)
    }

    /// **Explicit user-triggered Hard Shred Compaction Cut** (`Workstream D §2`).
    ///
    /// Never triggered automatically. Opens and publishes Epoch `k + 1` with
    /// `compaction_cut = true`, `encrypted_prev_root = None`, and the
    /// authenticated `AES-256-DNDK-GCM`-sealed `table` (carrying surviving GGM
    /// subtrees and ingested Conversation Space MEKs), zeroizes and evicts all
    /// cached pre-cut epoch roots (`0..=k`) and pre-cut MEKs from local state,
    /// and re-targets active virtual recovery devices directly to Epoch `k + 1`
    /// while revoking and deleting pre-cut recovery bundles.
    ///
    /// Fails with [`Error::RecoveryRekeyRequired`] if an active
    /// `Mechanism::Passkey` method would be invalidated; use
    /// [`hard_shred_compaction_cut_with_plan`](Self::hard_shred_compaction_cut_with_plan)
    /// to supply fresh passkey PRF material or approve downgrade/removal.
    pub async fn hard_shred_compaction_cut(
        &mut self,
        table: &VaultKeyTable,
    ) -> Result<RotationReport> {
        self.hard_shred_compaction_cut_with_plan(table, &RecoveryRekeyPlan::default())
            .await
    }

    /// [`hard_shred_compaction_cut`](Self::hard_shred_compaction_cut) with a
    /// caller-supplied [`RecoveryRekeyPlan`].
    pub async fn hard_shred_compaction_cut_with_plan(
        &mut self,
        table: &VaultKeyTable,
        rekey_plan: &RecoveryRekeyPlan,
    ) -> Result<RotationReport> {
        match self
            .hard_shred_compaction_cut_with_plan_and_report(table, rekey_plan)
            .await?
        {
            (report, None) => {
                self.last_unanchored_rotation = None;
                Ok(report)
            }
            (report, Some(err)) => {
                let seq = report.new_epoch;
                self.last_unanchored_rotation = Some(report.clone());
                Err(Error::EpochUnanchored {
                    seq,
                    reason: err.to_string(),
                    report: Box::new(report),
                })
            }
        }
    }

    /// [`hard_shred_compaction_cut`](Self::hard_shred_compaction_cut), returning
    /// `(report, Some(err))` instead of [`Error::EpochUnanchored`] when the
    /// mailbox write committed and only directory publication remained pending.
    pub async fn hard_shred_compaction_cut_with_report(
        &mut self,
        table: &VaultKeyTable,
    ) -> Result<(RotationReport, Option<Error>)> {
        self.hard_shred_compaction_cut_with_plan_and_report(table, &RecoveryRekeyPlan::default())
            .await
    }

    /// [`hard_shred_compaction_cut_with_plan`](Self::hard_shred_compaction_cut_with_plan),
    /// returning `(report, Some(err))` instead of [`Error::EpochUnanchored`] when
    /// the mailbox write committed and only directory publication remained pending.
    pub async fn hard_shred_compaction_cut_with_plan_and_report(
        &mut self,
        table: &VaultKeyTable,
        rekey_plan: &RecoveryRekeyPlan,
    ) -> Result<(RotationReport, Option<Error>)> {
        if self.outbox.values().any(|items| !items.is_empty())
            || self.owner_outbox.values().any(|items| !items.is_empty())
        {
            return Err(Error::PendingWrites);
        }
        self.flush_cache.clear();
        self.sync_epochs().await?;
        for _ in 0..ROTATE_ATTEMPTS {
            let exclude = self.all_revoked_keys();
            match self
                .rotate_inner(&exclude, None, true, Some(table), rekey_plan, None)
                .await
            {
                Err(Error::Conflict) => {
                    self.sync_epochs_to_finish_revocations().await?;
                }
                Ok((report, unfinished, _)) => return Ok((report, unfinished)),
                Err(error) => return Err(error),
            }
        }
        Err(Error::Conflict)
    }

    /// [CB-39] Virtual devices of automatically stored recovery bundles
    /// (keychain, passkey) unused past their TTL. A bundle that does not
    /// parse opens nothing and never blocks a rotation.
    async fn expired_recovery_devices(&self) -> Result<BTreeSet<[u8; 32]>> {
        let now = self.b.clock.now_ms();
        let mut expired = BTreeSet::new();
        for entry in self.b.mailbox.list_virtual_device_records().await? {
            let Ok(vdev) = entry else { continue };
            let Ok((record, _)) = vdev.to_bundle_for_did(&self.did) else {
                continue;
            };
            match super::enroll::vdevice_stale_at_ms(record.mechanism, &vdev, now) {
                Ok(Some(stale_at)) if now >= stale_at => {
                    expired.insert(record.public.device_key_pub.0);
                }
                Err(_) if matches!(record.mechanism, Mechanism::Keychain | Mechanism::Passkey) => {
                    expired.insert(record.public.device_key_pub.0);
                }
                Ok(_) | Err(_) => {}
            }
        }
        Ok(expired)
    }

    pub(super) async fn rollback_staged_recovery(
        &mut self,
        staged_bundles: &[[u8; 16]],
        staged_shares: &[[u8; 16]],
    ) {
        // Keep the bundle as evidence if deleting its share fails. A failed
        // bundle deletion also stays tracked so it can be retried safely.
        for vid in staged_shares {
            if let Some(shares) = &self.shares
                && shares.store.delete_share(vid).await.is_ok()
                && (!staged_bundles.contains(vid)
                    || self.b.mailbox.delete_virtual_device(vid).await.is_ok())
            {
                let _ = self.retire_staged_share(*vid);
            } else {
                // This operation is known not to have committed. Permit
                // immediate cleanup, including after an application restart.
                let _ = self.track_staged_recovery_share(*vid);
            }
        }
        for vid in staged_bundles {
            if !staged_shares.contains(vid) {
                let _ = self.b.mailbox.delete_virtual_device(vid).await;
            }
        }
    }

    /// Open the epoch after `self.latest`, carrying over every member of
    /// the previous epoch except this device (the opener is added by
    /// [`open_next_with_additions`]), the devices in `exclude`, devices the
    /// store reports as validly revoked, and expired recovery bundles ([CB-39]).
    async fn rotate_inner(
        &mut self,
        exclude: &BTreeSet<[u8; 32]>,
        primary_revoked: Option<XVerifyingKey>,
        rekey_virtual_methods: bool,
        hard_shred_table: Option<&VaultKeyTable>,
        rekey_plan: &RecoveryRekeyPlan,
        staged_new: Option<StagedNewRecovery<'_>>,
    ) -> Result<(RotationReport, Option<Error>, Option<RecoverySetup>)> {
        struct StagedReplacement {
            replaced_vdevice_id: Option<[u8; 16]>,
            mechanism: Mechanism,
            rp_id: Option<String>,
            passkey: Option<(Zeroizing<[u8; 32]>, Vec<u8>)>,
            code: RecoveryCode,
            share: Option<crate::recovery_share::RecoveryShare>,
            vsecrets: DeviceSecrets,
        }

        let prev = self.epoch_secret(self.latest).await?;
        let mine = self.transport.transport_public_key();
        let current = self.b.directory.device_transport_keys(&self.did).await?;
        if !current.iter().any(|k| k.is_current() && k.key == mine) {
            // Without our own chat device the directory view is wrong (or
            // we were removed); a rotation would drop every sibling.
            return Err(Error::Unattested);
        }
        let mb = self.b.mailbox.as_ref();
        let (_, prev_record) = epoch_record(mb, prev.seq).await?;
        verify_public(&prev, &prev_record.public)?;
        prev_record.verify_revocations(&self.did)?;
        let audit = self.audit_epoch(&prev).await?;
        self.check_not_tampered(prev.seq, &audit)?;
        audit.verify_members_hash(prev.seq, &prev_record.public)?;
        if audit.excluded.iter().any(|x| {
            x.reason == ExclusionReason::UnsignedRevocation
                && x.device_key.is_none_or(|k| !exclude.contains(&k.0))
        }) {
            return Err(Error::DeviceTampered);
        }
        let expired = self.expired_recovery_devices().await?;
        let me = self.device.public().device_key_pub;
        let now = self.now();

        let mut invalidated_recovery_methods = Vec::new();
        let mut invalidated_vkeys = BTreeSet::new();
        // This commit completes every pending revocation, whoever asked for it.
        let mut rekey_virtual_methods = rekey_virtual_methods;
        for key in self.pending_revocations.keys() {
            rekey_virtual_methods = rekey_virtual_methods || !self.is_virtual_device(key).await?;
        }
        if rekey_virtual_methods {
            for v in &audit.valid {
                let k = v.record.device_key_pub;
                if v.public.is_virtual
                    && k != me
                    && !exclude.contains(&k.0)
                    && !v.revoked
                    && !expired.contains(&k.0)
                {
                    let (vdevice_id, mechanism) = v
                        .vdevice_meta
                        .ok_or(Error::Malformed("virtual member missing bundle metadata"))?;
                    invalidated_vkeys.insert(k.0);
                    invalidated_recovery_methods.push(InvalidatedRecoveryMethod {
                        vdevice_id,
                        mechanism,
                        device_key: k,
                    });
                }
            }
        }

        // Resolve every invalidated recovery method against `rekey_plan` BEFORE
        // touching the mailbox or custodian so missing passkey material fails
        // cleanly without mutating state or deleting old methods.
        let mut staged_replacements: Vec<StagedReplacement> = Vec::new();
        let mut unreplaced_recovery_methods: Vec<InvalidatedRecoveryMethod> = Vec::new();
        let mut added_virtual_pubs = Vec::new();

        let mint_code_and_share =
            |mech: Mechanism,
             has_shares: bool|
             -> Result<(RecoveryCode, Option<crate::recovery_share::RecoveryShare>)> {
                let use_v3 = has_shares && matches!(mech, Mechanism::Code | Mechanism::Passkey);
                if use_v3 {
                    Ok((
                        RecoveryCode::generate()?,
                        Some(crate::recovery_share::RecoveryShare::generate()?),
                    ))
                } else {
                    Ok((RecoveryCode::generate_v2()?, None))
                }
            };

        let mut issued_code = false;
        for inv in &invalidated_recovery_methods {
            let action = rekey_plan.action_for(&inv.vdevice_id, inv.mechanism, &mut issued_code)?;
            match action {
                RecoveryRekeyAction::RekeyPasskey(mat) => {
                    if let Some(ref rp) = mat.rp_id {
                        virtual_device::validate_rp_id(rp)?;
                    }
                    let (new_code, new_share) =
                        mint_code_and_share(Mechanism::Passkey, self.shares.is_some())?;
                    let new_vsecrets = DeviceSecrets::generate_virtual()?;
                    added_virtual_pubs.push(new_vsecrets.public().clone());
                    staged_replacements.push(StagedReplacement {
                        replaced_vdevice_id: Some(inv.vdevice_id),
                        mechanism: Mechanism::Passkey,
                        rp_id: mat.rp_id.clone(),
                        passkey: Some((mat.prf_output.clone(), mat.credential_id.clone())),
                        code: new_code,
                        share: new_share,
                        vsecrets: new_vsecrets,
                    });
                }
                RecoveryRekeyAction::RekeyKeychain => {
                    let (new_code, new_share) =
                        mint_code_and_share(Mechanism::Keychain, self.shares.is_some())?;
                    let new_vsecrets = DeviceSecrets::generate_virtual()?;
                    added_virtual_pubs.push(new_vsecrets.public().clone());
                    staged_replacements.push(StagedReplacement {
                        replaced_vdevice_id: Some(inv.vdevice_id),
                        mechanism: Mechanism::Keychain,
                        rp_id: None,
                        passkey: None,
                        code: new_code,
                        share: new_share,
                        vsecrets: new_vsecrets,
                    });
                }
                RecoveryRekeyAction::RekeyCode => {
                    if inv.mechanism != Mechanism::Code {
                        unreplaced_recovery_methods.push(inv.clone());
                    }
                    let (new_code, new_share) =
                        mint_code_and_share(Mechanism::Code, self.shares.is_some())?;
                    let new_vsecrets = DeviceSecrets::generate_virtual()?;
                    added_virtual_pubs.push(new_vsecrets.public().clone());
                    staged_replacements.push(StagedReplacement {
                        replaced_vdevice_id: Some(inv.vdevice_id),
                        mechanism: Mechanism::Code,
                        rp_id: None,
                        passkey: None,
                        code: new_code,
                        share: new_share,
                        vsecrets: new_vsecrets,
                    });
                }
                RecoveryRekeyAction::DowngradeToCode => {
                    unreplaced_recovery_methods.push(inv.clone());
                    let (new_code, new_share) =
                        mint_code_and_share(Mechanism::Code, self.shares.is_some())?;
                    let new_vsecrets = DeviceSecrets::generate_virtual()?;
                    added_virtual_pubs.push(new_vsecrets.public().clone());
                    staged_replacements.push(StagedReplacement {
                        replaced_vdevice_id: Some(inv.vdevice_id),
                        mechanism: Mechanism::Code,
                        rp_id: None,
                        passkey: None,
                        code: new_code,
                        share: new_share,
                        vsecrets: new_vsecrets,
                    });
                }
                RecoveryRekeyAction::DropWithoutReplacement => {
                    unreplaced_recovery_methods.push(inv.clone());
                }
            }
        }

        match staged_new {
            Some(StagedNewRecovery::Passkey(mat)) => {
                if let Some(ref rp) = mat.rp_id {
                    virtual_device::validate_rp_id(rp)?;
                }
                let (new_code, new_share) =
                    mint_code_and_share(Mechanism::Passkey, self.shares.is_some())?;
                let new_vsecrets = DeviceSecrets::generate_virtual()?;
                added_virtual_pubs.push(new_vsecrets.public().clone());
                staged_replacements.push(StagedReplacement {
                    replaced_vdevice_id: None,
                    mechanism: Mechanism::Passkey,
                    rp_id: mat.rp_id.clone(),
                    passkey: Some((mat.prf_output.clone(), mat.credential_id.clone())),
                    code: new_code,
                    share: new_share,
                    vsecrets: new_vsecrets,
                });
            }
            Some(StagedNewRecovery::Code) => {
                let (new_code, new_share) =
                    mint_code_and_share(Mechanism::Code, self.shares.is_some())?;
                let new_vsecrets = DeviceSecrets::generate_virtual()?;
                added_virtual_pubs.push(new_vsecrets.public().clone());
                staged_replacements.push(StagedReplacement {
                    replaced_vdevice_id: None,
                    mechanism: Mechanism::Code,
                    rp_id: None,
                    passkey: None,
                    code: new_code,
                    share: new_share,
                    vsecrets: new_vsecrets,
                });
            }
            None => {}
        }

        let mut cumulative_revoked: BTreeSet<[u8; 32]> =
            prev_record.revocations.iter().map(|k| k.0).collect();
        cumulative_revoked.extend(exclude.iter().copied());
        cumulative_revoked.extend(invalidated_vkeys.iter().copied());

        let mut evicted_set = BTreeSet::new();
        for v in &audit.valid {
            let k = v.record.device_key_pub;
            if k != me
                && (exclude.contains(&k.0)
                    || v.revoked
                    || cumulative_revoked.contains(&k.0)
                    || invalidated_vkeys.contains(&k.0))
            {
                cumulative_revoked.insert(k.0);
                if Some(k) != primary_revoked {
                    evicted_set.insert(k.0);
                }
            }
        }
        for &k in exclude {
            if Some(XVerifyingKey(k)) != primary_revoked {
                evicted_set.insert(k);
            }
        }

        let carried = |v: &&super::members::ValidMember| {
            let k = v.record.device_key_pub;
            k != me
                && !exclude.contains(&k.0)
                && !v.revoked
                && !cumulative_revoked.contains(&k.0)
                && !invalidated_vkeys.contains(&k.0)
        };
        let continuing: Vec<DevicePublic> = audit
            .valid
            .iter()
            .filter(carried)
            .filter(|v| !expired.contains(&v.record.device_key_pub.0))
            .map(|v| v.public.clone())
            .collect();
        let expired_members: Vec<ExcludedMember> = audit
            .valid
            .iter()
            .filter(carried)
            .filter(|v| expired.contains(&v.record.device_key_pub.0))
            .map(|v| ExcludedMember {
                device_key: Some(v.record.device_key_pub),
                reason: ExclusionReason::RecoveryExpired,
            })
            .collect();
        let prev_members: Vec<EpochMemberRecord> =
            audit.valid.iter().map(|v| v.record.clone()).collect();
        let (pending, mut new) = match hard_shred_table {
            Some(table) => open_hard_shred_epoch(
                &self.did,
                &prev,
                &prev_record.public,
                &prev_members,
                &continuing,
                &added_virtual_pubs,
                table,
                &self.device,
                self.transport.as_ref(),
            )?,
            None => open_next_with_additions(
                &self.did,
                &prev,
                &prev_record.public,
                &prev_members,
                &continuing,
                &added_virtual_pubs,
                &self.device,
                self.transport.as_ref(),
            )?,
        };
        if !cumulative_revoked.is_empty() {
            new.record.sign_revocations(
                &self.did,
                &pending.mailbox_keys().sig_secret,
                cumulative_revoked.iter().copied().map(XVerifyingKey),
            )?;
        }
        if new.members.iter().any(|m| {
            exclude.contains(&m.device_key_pub.0) || invalidated_vkeys.contains(&m.device_key_pub.0)
        }) {
            return Err(Error::Malformed("rotation would re-admit a revoked device"));
        }

        struct PostCommitRecoveryCheck {
            vdevice_id: [u8; 16],
            device_key_pub: XVerifyingKey,
            expected_record: crate::virtual_device::VirtualDeviceRecord,
            expected_wrap: Option<PasskeyWrap>,
            code: RecoveryCode,
            share_check: Option<(Zeroizing<[u8; 32]>, crate::recovery_share::RecoveryShare)>,
        }

        // Stage every replacement / new passkey bundle and verify each newly
        // stored V3 share with `get_share` readback BEFORE committing the epoch.
        let shares_to_stage = staged_replacements
            .iter()
            .filter(|staged| staged.share.is_some())
            .count();
        if shares_to_stage > 0
            && let Some(shares) = &self.shares
            && let Some(quota) = shares.store.share_quota().await?
        {
            if shares_to_stage > quota.remaining_live_shares {
                return Err(Error::RecoveryShareLimitReached);
            }
            if shares_to_stage > quota.remaining_tombstones {
                return Err(Error::RecoveryTombstoneLimitReached);
            }
        }

        let mut staged_bundles: Vec<[u8; 16]> = Vec::new();
        let mut staged_shares: Vec<[u8; 16]> = Vec::new();
        let mut committed_rekeyed: Vec<RekeyedRecovery> = Vec::new();
        let mut committed_passkey_setup: Option<RecoverySetup> = None;
        let mut committed_code_setup: Option<RecoverySetup> = None;
        let mut post_commit_check: Option<PostCommitRecoveryCheck> = None;

        for staged in staged_replacements {
            let vrec = match virtual_device::seal_virtual_device_with_options(
                &self.did,
                &staged.code,
                staged.share.as_ref(),
                &staged.vsecrets,
                &pending,
                staged.mechanism,
                Some(now.as_str()),
                staged.rp_id.as_deref(),
            ) {
                Ok(vrec) => vrec,
                Err(err) => {
                    self.rollback_staged_recovery(&staged_bundles, &staged_shares)
                        .await;
                    return Err(err);
                }
            };
            let wrap = match &staged.passkey {
                Some((prf, cred_id)) => match passkey::wrap_code(prf.as_slice(), &staged.code) {
                    Ok(wrapped_code) => Some(PasskeyWrap {
                        wrapped_code,
                        credential_id: cred_id.clone(),
                        rp_id: staged.rp_id.clone(),
                    }),
                    Err(err) => {
                        self.rollback_staged_recovery(&staged_bundles, &staged_shares)
                            .await;
                        return Err(err);
                    }
                },
                None => None,
            };

            if let Some(share) = &staged.share {
                let d = match staged.code.derive_v3(&self.did) {
                    Ok(d) => d,
                    Err(err) => {
                        self.rollback_staged_recovery(&staged_bundles, &staged_shares)
                            .await;
                        return Err(err);
                    }
                };
                let verifier = d.fetch_verifier(&self.did);
                let shares = match self.stage_recovery_share(d.vdevice_id, new.record.public.seq) {
                    Ok(shares) => shares,
                    Err(error) => {
                        self.rollback_staged_recovery(&staged_bundles, &staged_shares)
                            .await;
                        return Err(error);
                    }
                };
                staged_shares.push(d.vdevice_id);
                if let Err(err) = shares
                    .store
                    .put_share(&d.vdevice_id, share, &verifier, staged.mechanism)
                    .await
                {
                    self.rollback_staged_recovery(&staged_bundles, &staged_shares)
                        .await;
                    return Err(err);
                }
                match shares.store.get_share(&d.vdevice_id, &d.fetch_token).await {
                    Ok(Some(got)) if got == *share => {}
                    Ok(_) => {
                        self.rollback_staged_recovery(&staged_bundles, &staged_shares)
                            .await;
                        return Err(Error::RecoveryShareUnavailable);
                    }
                    Err(err) => {
                        self.rollback_staged_recovery(&staged_bundles, &staged_shares)
                            .await;
                        return Err(err);
                    }
                }
            }

            let bundle = VirtualDevice::from_bundle(&vrec, wrap.as_ref(), now.clone());
            if let Err(err) = self
                .b
                .mailbox
                .create_device(&Device::from_public(staged.vsecrets.public(), now.clone()))
                .await
            {
                self.rollback_staged_recovery(&staged_bundles, &staged_shares)
                    .await;
                return Err(err);
            }
            if let Err(err) = self.b.mailbox.create_virtual_device(&bundle).await {
                self.rollback_staged_recovery(&staged_bundles, &staged_shares)
                    .await;
                return Err(err);
            }
            staged_bundles.push(vrec.vdevice_id);

            // Read back and cryptographically verify the staged bundle before
            // committing the new epoch.
            let verify_staged: Result<()> = async {
                let persisted_device = self
                    .b
                    .mailbox
                    .get_device(&vrec.public.device_key_pub)
                    .await?
                    .ok_or(Error::NotFound("persisted recovery device"))?;
                let persisted_public = persisted_device.to_public()?;
                persisted_public.verify()?;
                let persisted_bundle = self
                    .b
                    .mailbox
                    .get_virtual_device(&vrec.vdevice_id)
                    .await?
                    .ok_or(Error::NotFound("persisted recovery bundle"))?;
                let (persisted_record, persisted_wrap) =
                    persisted_bundle.to_bundle_for_did(&self.did)?;
                let _ = virtual_device::open_with_share(
                    &persisted_record,
                    &staged.code,
                    staged.share.as_ref(),
                    &self.did,
                )?;
                if persisted_public != vrec.public
                    || persisted_record != vrec
                    || persisted_wrap.as_ref() != wrap.as_ref()
                {
                    return Err(Error::Conflict);
                }
                Ok(())
            }
            .await;
            if let Err(err) = verify_staged {
                self.rollback_staged_recovery(&staged_bundles, &staged_shares)
                    .await;
                return Err(err);
            }

            if staged.replaced_vdevice_id.is_none() {
                let share_check = match staged.share {
                    Some(share) => {
                        let d = match staged.code.derive_v3(&self.did) {
                            Ok(d) => d,
                            Err(err) => {
                                self.rollback_staged_recovery(&staged_bundles, &staged_shares)
                                    .await;
                                return Err(err);
                            }
                        };
                        Some((d.fetch_token, share))
                    }
                    None => None,
                };
                post_commit_check = Some(PostCommitRecoveryCheck {
                    vdevice_id: vrec.vdevice_id,
                    device_key_pub: vrec.public.device_key_pub,
                    expected_record: vrec.clone(),
                    expected_wrap: wrap,
                    code: staged.code.clone(),
                    share_check,
                });
            }

            let setup = RecoverySetup {
                vdevice_id: vrec.vdevice_id,
                code: staged.code,
            };
            match staged.replaced_vdevice_id {
                Some(replaced_vdevice_id) => {
                    committed_rekeyed.push(RekeyedRecovery {
                        replaced_vdevice_id,
                        mechanism: staged.mechanism,
                        rp_id: staged.rp_id,
                        setup,
                    });
                }
                None if staged.mechanism == Mechanism::Passkey => {
                    committed_passkey_setup = Some(setup);
                }
                None => {
                    committed_code_setup = Some(setup);
                }
            }
        }

        let members: Vec<_> = new
            .members
            .iter()
            .map(|m| EpochMember::from_record(m, now.clone()))
            .collect();
        let epoch = Epoch::from_record(&new.record, now.clone());
        let id = match create_epoch_reconciled(self.b.mailbox.as_ref(), &epoch, &members).await {
            Ok(id) => id,
            // Preserve staged material until a later authenticated sync settles
            // whether the mailbox committed. Never retry an ambiguous conflict
            // as another enrollment in the same call.
            Err(EpochWriteFailure::Unknown(Error::Conflict)) => {
                return Err(Error::Backend("epoch write awaits reconciliation".into()));
            }
            Err(EpochWriteFailure::Unknown(error)) => return Err(error),
            Err(EpochWriteFailure::Uncommitted(err)) => {
                self.rollback_staged_recovery(&staged_bundles, &staged_shares)
                    .await;
                return Err(err);
            }
        };
        let deferred_retire_vid = post_commit_check
            .as_ref()
            .filter(|check| check.share_check.is_some())
            .map(|check| check.vdevice_id);
        for vid in &staged_shares {
            if deferred_retire_vid == Some(*vid) {
                continue;
            }
            // A journal outage must not discard a committed recovery receipt.
            // A later sync recognizes this ID in the verified member set.
            let _ = self.retire_staged_share(*vid);
        }
        let e = pending.assign_id(id);
        let new_seq = e.seq;

        for k in cumulative_revoked {
            self.pending_revocations.remove(&k);
            self.revoked.insert(k);
        }
        self.latest = new_seq;
        self.epochs.insert(new_seq, e);
        if let Some(table) = hard_shred_table {
            // Hard Shred Compaction Cut committed: zeroize & evict all pre-cut
            // epoch roots (`0..=prev.seq`) and pre-cut cached MEKs from memory
            // and persisted state, retaining only the authenticated `VaultKeyTable`.
            self.epochs.retain(|&seq, _| seq >= new_seq);
            self.mailbox_keys_cache.retain(|&seq, _| seq >= new_seq);
            self.meks.clear();
            let mut stamped = table.clone();
            stamped.compacted_through_epoch = Some(prev.seq);
            self.vault_key_table = Some(stamped);
            self.vault_key_table_epoch = Some(new_seq);
            self.vault_key_table_checked_up_to = Some(new_seq);
        } else {
            self.vault_key_table_checked_up_to = None;
        }
        // Made here, so it needs no checking.
        self.adopted(new.record.public.clone());
        self.remember_verified(self.latest, new.members.iter().map(|m| m.device_key_pub.0));
        self.pending_directory_publication = Some(self.latest);
        self.flush_cache.clear();
        self.checkpoint_state()?;

        for inv in &invalidated_recovery_methods {
            if let Ok(rev) =
                DeviceRevocation::sign(&self.did, &inv.device_key, &now, &self.device.device_key)
            {
                let rev_def = crate::records::DeviceRevocationDef::from_revocation(&rev);
                let _ = self
                    .b
                    .mailbox
                    .set_device_revocation(&inv.device_key, &now, &rev_def)
                    .await;
            }
            // On failure the bundle stays, revoked, as the record of a share
            // `finish_revoked_recovery_deletions` still has to delete.
            let _ = self.delete_recovery_material(&inv.vdevice_id).await;
        }

        let rekeyed_recovery = committed_rekeyed
            .iter()
            .find(|r| r.mechanism == Mechanism::Code)
            .or_else(|| committed_rekeyed.first())
            .map(|r| r.setup.clone());
        let unfinished = self.retry_pending_directory_publication().await.err();
        if let Some(check) = post_commit_check {
            // Confirm the winning membership, bundle, and share are still held
            // before handing out a recovery code. The epoch and virtual device
            // are already published, so a verification failure must NEVER roll
            // back the bundle or share: leave any staged share tracked for
            // reconciliation and return no code.
            let persisted_member = self
                .b
                .mailbox
                .get_epoch_member(new_seq, &check.device_key_pub)
                .await?
                .ok_or(Error::NotFound("persisted recovery member"))?
                .to_record()?;
            let committed_epoch = self.epoch_secret(new_seq).await?;
            verify_member(&committed_epoch, &persisted_member, true)?;
            let expected_member = new
                .members
                .iter()
                .find(|m| m.device_key_pub == check.device_key_pub)
                .ok_or(Error::Malformed(
                    "staged recovery member missing from committed epoch",
                ))?;
            if &persisted_member != expected_member {
                return Err(Error::Conflict);
            }
            let persisted_bundle = self
                .b
                .mailbox
                .get_virtual_device(&check.vdevice_id)
                .await?
                .ok_or(Error::NotFound("persisted recovery bundle"))?;
            let (persisted_record, persisted_wrap) =
                persisted_bundle.to_bundle_for_did(&self.did)?;
            let expected_share_ref = check.share_check.as_ref().map(|(_, s)| s);
            let _ = virtual_device::open_with_share(
                &persisted_record,
                &check.code,
                expected_share_ref,
                &self.did,
            )?;
            if persisted_record != check.expected_record || persisted_wrap != check.expected_wrap {
                return Err(Error::Conflict);
            }
            if let Some((fetch_token, expected_share)) = check.share_check {
                let shares = self
                    .shares
                    .as_ref()
                    .ok_or(Error::RecoveryShareUnavailable)?;
                match shares
                    .store
                    .get_share(&check.vdevice_id, &fetch_token)
                    .await?
                {
                    Some(got) if got == expected_share => {
                        let _ = self.retire_staged_share(check.vdevice_id);
                    }
                    _ => return Err(Error::RecoveryShareUnavailable),
                }
            }
        }
        let excluded = audit
            .excluded
            .into_iter()
            .filter(|x| x.device_key.is_none_or(|k| !exclude.contains(&k.0)))
            .chain(expired_members)
            .collect();
        let evicted_revoked = evicted_set.into_iter().map(XVerifyingKey).collect();
        Ok((
            RotationReport {
                new_epoch: self.latest,
                revoked: primary_revoked,
                evicted_revoked,
                excluded,
                invalidated_recovery_methods,
                rekeyed_recovery,
                rekeyed_recoveries: committed_rekeyed,
                staged_passkey_recovery: committed_passkey_setup,
                unreplaced_recovery_methods,
            },
            unfinished,
            committed_code_setup,
        ))
    }
}
