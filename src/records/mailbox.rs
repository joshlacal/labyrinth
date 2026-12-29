//! Records in the personal mailbox space (and the public `mailboxKeys`).

use serde::{Deserialize, Serialize};

use super::defs::{DeviceRevocationDef, EpochPublicDef, OwnerMessageDef, TransportAttestationDef};
use super::{Bytes, check_type, nsid};
use crate::device::{ChatBinding, DevicePublic, DeviceRevocation};
use crate::epoch::{EpochMemberRecord, EpochRecord};
use crate::hpke::X25519Public;
use crate::hpke::hawk::HawkEncPublic;
use crate::mailbox::EpochPublic;
use crate::message::OwnerMessage;
use crate::sign::XVerifyingKey;
use crate::virtual_device::{Mechanism, RECORD_FORMAT_VERSION, VirtualDeviceRecord};
use crate::{Error, Result};

/// `blue.catbird.partridge.device`, rkey = `hex(deviceKeyPubkey)`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Device {
    #[serde(rename = "$type")]
    pub type_: String,
    pub device_key_pubkey: Bytes,
    pub epoch_storage_key_pubkey: Bytes,
    pub epoch_storage_key_sig: Bytes,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub epoch_storage_auth_key_pubkey: Option<Bytes>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub epoch_storage_auth_key_sig: Option<Bytes>,
    pub r#virtual: bool,
    /// [CB-36] The enrolling chat device's binding; physical devices only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chat_binding: Option<TransportAttestationDef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revocation: Option<DeviceRevocationDef>,
    pub created_at: String,
}

impl Device {
    pub fn from_public(p: &DevicePublic, created_at: String) -> Self {
        Self {
            type_: nsid::DEVICE.into(),
            device_key_pubkey: Bytes::from_slice(&p.device_key_pub.0),
            epoch_storage_key_pubkey: Bytes(p.epoch_storage_key_pub.to_bytes()),
            epoch_storage_key_sig: Bytes::from_slice(&p.sig_storage),
            epoch_storage_auth_key_pubkey: p
                .epoch_storage_auth_key_pub
                .map(|k| Bytes::from_slice(&k.0)),
            epoch_storage_auth_key_sig: p.sig_0x31.map(|s| Bytes::from_slice(&s)),
            r#virtual: p.is_virtual,
            chat_binding: None,
            revoked_at: None,
            revocation: None,
            created_at,
        }
    }

    /// A physical device record carrying its [CB-36] chat binding.
    pub fn bound(p: &DevicePublic, binding: &ChatBinding, created_at: String) -> Self {
        let mut d = Self::from_public(p, created_at);
        d.chat_binding = Some(TransportAttestationDef {
            transport_pubkey: Bytes::from_slice(&binding.transport_public_key),
            sig: Bytes::from_slice(&binding.sig),
        });
        d
    }

    /// The [CB-36] chat binding, parsed (not verified).
    pub fn chat_binding(&self) -> Result<Option<ChatBinding>> {
        self.chat_binding
            .as_ref()
            .map(|b| {
                Ok(ChatBinding {
                    transport_public_key: b.transport_pubkey.array("chatBinding key length")?,
                    sig: b.sig.array("chatBinding sig length")?,
                })
            })
            .transpose()
    }

    /// The revocation statement, parsed (not verified).
    pub fn revocation(&self) -> Result<Option<DeviceRevocation>> {
        self.revocation
            .as_ref()
            .map(DeviceRevocationDef::to_revocation)
            .transpose()
    }

    /// Parses the record; call [`DevicePublic::verify`] on the result.
    pub fn to_public(&self) -> Result<DevicePublic> {
        check_type(&self.type_, nsid::DEVICE)?;
        Ok(DevicePublic {
            device_key_pub: XVerifyingKey(self.device_key_pubkey.array("deviceKeyPubkey")?),
            epoch_storage_key_pub: HawkEncPublic::from_bytes(&self.epoch_storage_key_pubkey.0)?,
            sig_storage: self.epoch_storage_key_sig.array("epochStorageKeySig")?,
            epoch_storage_auth_key_pub: self
                .epoch_storage_auth_key_pubkey
                .as_ref()
                .map(|b| b.array("epochStorageAuthKeyPubkey").map(X25519Public))
                .transpose()?,
            sig_0x31: self
                .epoch_storage_auth_key_sig
                .as_ref()
                .map(|b| b.array("epochStorageAuthKeySig"))
                .transpose()?,
            is_virtual: self.r#virtual,
        })
    }

    pub fn device_key(&self) -> Result<XVerifyingKey> {
        Ok(XVerifyingKey(
            self.device_key_pubkey.array("deviceKeyPubkey")?,
        ))
    }
}

/// Whether `set_device_revocation` should overwrite `current`'s `(revoked_at, revocation)`:
/// - Identical `(revoked_at, revocation)` is a no-op (`false`).
/// - Any missing, malformed, bad-signature, or unbound existing revocation is always replaced (`true`).
/// - An existing revocation signed by a bound physical device in `all_devices` may only be
///   replaced by another revocation signed by a bound physical device in `all_devices`.
pub(crate) fn should_replace_device_revocation(
    owner_did: &str,
    device_key: &XVerifyingKey,
    current: &Device,
    all_devices: &[Device],
    new_revoked_at: &str,
    new_revocation: &DeviceRevocationDef,
) -> bool {
    if current.revoked_at.as_deref() == Some(new_revoked_at)
        && current.revocation.as_ref() == Some(new_revocation)
    {
        return false;
    }
    let is_bound_revocation = |ts: &str, rev_def: &DeviceRevocationDef| -> bool {
        if super::ms_from_datetime(ts).is_err() {
            return false;
        }
        let Ok(rev) = rev_def.to_revocation() else {
            return false;
        };
        if rev.verify(owner_did, device_key, ts).is_err() {
            return false;
        }
        all_devices.iter().any(|cand| {
            cand.to_public().is_ok_and(|p| {
                !p.is_virtual
                    && p.verify().is_ok()
                    && p.device_key_pub == rev.revoked_by
                    && cand
                        .chat_binding()
                        .ok()
                        .flatten()
                        .is_some_and(|b| b.verify(owner_did, &p.device_key_pub).is_ok())
            })
        })
    };
    let existing_valid = match (&current.revoked_at, &current.revocation) {
        (Some(ts), Some(rev_def)) => is_bound_revocation(ts, rev_def),
        _ => false,
    };
    if !existing_valid {
        return true;
    }
    is_bound_revocation(new_revoked_at, new_revocation)
}

/// `blue.catbird.partridge.epoch`, rkey = the backend's `epochID` ([CB-9]).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Epoch {
    #[serde(rename = "$type")]
    pub type_: String,
    pub public: EpochPublicDef,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encrypted_previous_epoch_number: Option<Bytes>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encrypted_previous_epoch_root_key: Option<Bytes>,
    pub opened_by: Bytes,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub revocations: Vec<Bytes>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revocations_sig: Option<Bytes>,
    #[serde(default, skip_serializing_if = "core::ops::Not::not")]
    pub compaction_cut: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compacted_key_table: Option<Bytes>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compacted_key_table_cid: Option<String>,
    pub created_at: String,
}

impl Epoch {
    pub fn from_record(r: &EpochRecord, created_at: String) -> Self {
        Self {
            type_: nsid::EPOCH.into(),
            public: EpochPublicDef::from_public(&r.public),
            encrypted_previous_epoch_number: r.encrypted_prev_seq.clone().map(Bytes),
            encrypted_previous_epoch_root_key: r.encrypted_prev_root.clone().map(Bytes),
            opened_by: Bytes::from_slice(&r.opened_by.0),
            revocations: r
                .revocations
                .iter()
                .map(|k| Bytes::from_slice(&k.0))
                .collect(),
            revocations_sig: r.revocations_sig.map(|s| Bytes::from_slice(&s)),
            compaction_cut: r.compaction_cut,
            compacted_key_table: r.compacted_key_table.clone().map(Bytes),
            compacted_key_table_cid: r.compacted_key_table_cid.clone(),
            created_at,
        }
    }

    pub fn to_record(&self) -> Result<EpochRecord> {
        check_type(&self.type_, nsid::EPOCH)?;
        if self.revocations.len() > 256 {
            return Err(Error::Malformed("epoch revocations count"));
        }
        let revocations = self
            .revocations
            .iter()
            .map(|b| b.array("epoch revocation key length").map(XVerifyingKey))
            .collect::<Result<Vec<_>>>()?;
        if !revocations.windows(2).all(|w| w[0].0 < w[1].0) {
            return Err(Error::Malformed("unsorted epoch revocations"));
        }
        let revocations_sig = self
            .revocations_sig
            .as_ref()
            .map(|b| b.array("epoch revocationsSig length"))
            .transpose()?;
        if let Some(ref table) = self.compacted_key_table
            && (table.0.is_empty() || table.0.len() > 1_048_576)
        {
            return Err(Error::Malformed("epoch compactedKeyTable length"));
        }
        if let Some(ref cid) = self.compacted_key_table_cid
            && (cid.is_empty() || cid.len() > 128)
        {
            return Err(Error::Malformed("epoch compactedKeyTableCid length"));
        }
        let r = EpochRecord {
            public: self.public.to_public()?,
            encrypted_prev_seq: self.encrypted_previous_epoch_number.clone().map(|b| b.0),
            encrypted_prev_root: self.encrypted_previous_epoch_root_key.clone().map(|b| b.0),
            opened_by: XVerifyingKey(self.opened_by.array("openedBy length")?),
            revocations,
            revocations_sig,
            compaction_cut: self.compaction_cut,
            compacted_key_table: self.compacted_key_table.clone().map(|b| b.0),
            compacted_key_table_cid: self.compacted_key_table_cid.clone(),
        };
        let genesis = r.public.is_genesis();
        if r.compaction_cut {
            if !r.is_hard_shred_boundary() {
                return Err(Error::Malformed("invalid compaction cut epoch"));
            }
        } else if genesis == r.encrypted_prev_seq.is_some()
            || genesis == r.encrypted_prev_root.is_some()
            || r.compacted_key_table.is_some()
            || r.compacted_key_table_cid.is_some()
        {
            return Err(Error::Malformed("epoch back-link presence"));
        }
        Ok(r)
    }

    pub fn seq(&self) -> u64 {
        self.public.epoch_number
    }
}

/// `blue.catbird.partridge.epochMember`, rkey = [`EpochMember::rkey`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EpochMember {
    #[serde(rename = "$type")]
    pub type_: String,
    pub epoch_number: u64,
    pub device_key_pubkey: Bytes,
    pub device_mac: Bytes,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encrypted_entropy: Option<Bytes>,
    pub created_at: String,
}

impl EpochMember {
    pub fn from_record(r: &EpochMemberRecord, created_at: String) -> Self {
        Self {
            type_: nsid::EPOCH_MEMBER.into(),
            epoch_number: r.seq,
            device_key_pubkey: Bytes::from_slice(&r.device_key_pub.0),
            device_mac: Bytes::from_slice(&r.device_mac),
            encrypted_entropy: r.encrypted_entropy.clone().map(Bytes),
            created_at,
        }
    }

    pub fn to_record(&self) -> Result<EpochMemberRecord> {
        check_type(&self.type_, nsid::EPOCH_MEMBER)?;
        Ok(EpochMemberRecord {
            seq: super::check_epoch_number(self.epoch_number)?,
            device_key_pub: XVerifyingKey(self.device_key_pubkey.array("deviceKeyPubkey")?),
            device_mac: self.device_mac.array("deviceMac length")?,
            encrypted_entropy: self.encrypted_entropy.clone().map(|b| b.0),
        })
    }

    /// `<12-digit epoch>-<hex deviceKeyPubkey>`.
    pub fn rkey(&self) -> String {
        format!(
            "{:012}-{}",
            self.epoch_number,
            hex::encode(&self.device_key_pubkey.0)
        )
    }
}

/// Passkey PRF wrap stored next to a bundle ([CB-13]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PasskeyWrap {
    /// `virtual_device::passkey::wrap_code` output.
    pub wrapped_code: Vec<u8>,
    /// WebAuthn credential id the PRF output came from.
    pub credential_id: Vec<u8>,
    /// Optional WebAuthn Relying Party ID (e.g. `"passkey.catbird.blue"`).
    pub rp_id: Option<String>,
}

/// `blue.catbird.partridge.virtualDevice`, rkey = `hex(vdeviceId)`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct VirtualDevice {
    #[serde(rename = "$type")]
    pub type_: String,
    pub format_version: u8,
    pub vdevice_id: Bytes,
    pub device_key_pubkey: Bytes,
    pub epoch_storage_key_pubkey: Bytes,
    pub epoch_storage_key_sig: Bytes,
    pub encrypted_device_key_priv: Bytes,
    pub encrypted_epoch_storage_key_priv: Bytes,
    pub encrypted_epoch_root_key: Bytes,
    pub encrypted_epoch_number: Bytes,
    pub mechanism: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passkey_wrapped_code: Option<Bytes>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passkey_credential_id: Option<Bytes>,
    /// Optional WebAuthn Relying Party ID for passkey bundles (e.g. `"passkey.catbird.blue"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rp_id: Option<String>,
    pub created_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata_sig: Option<Bytes>,
    /// Last successful restore or keep-alive ([CB-39]); stamped by the
    /// server (clients never write it).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_used_at: Option<String>,
}

impl VirtualDevice {
    pub fn from_bundle(
        r: &VirtualDeviceRecord,
        passkey: Option<&PasskeyWrap>,
        created_at: String,
    ) -> Self {
        let rp_id = r
            .rp_id
            .clone()
            .or_else(|| passkey.and_then(|p| p.rp_id.clone()));
        Self {
            type_: nsid::VIRTUAL_DEVICE.into(),
            format_version: RECORD_FORMAT_VERSION,
            vdevice_id: Bytes::from_slice(&r.vdevice_id),
            device_key_pubkey: Bytes::from_slice(&r.public.device_key_pub.0),
            epoch_storage_key_pubkey: Bytes(r.public.epoch_storage_key_pub.to_bytes()),
            epoch_storage_key_sig: Bytes::from_slice(&r.public.sig_storage),
            encrypted_device_key_priv: Bytes(r.encrypted_device_key_priv.clone()),
            encrypted_epoch_storage_key_priv: Bytes(r.encrypted_epoch_storage_key_priv.clone()),
            encrypted_epoch_root_key: Bytes(r.encrypted_epoch_root_key.clone()),
            encrypted_epoch_number: Bytes(r.encrypted_epoch_number.clone()),
            mechanism: r.mechanism.as_str().into(),
            passkey_wrapped_code: passkey.map(|p| Bytes(p.wrapped_code.clone())),
            passkey_credential_id: passkey.map(|p| Bytes(p.credential_id.clone())),
            rp_id,
            created_at,
            metadata_sig: r.metadata_sig.map(|s| Bytes::from_slice(&s)),
            last_used_at: None,
        }
    }

    pub fn to_bundle(&self) -> Result<(VirtualDeviceRecord, Option<PasskeyWrap>)> {
        check_type(&self.type_, nsid::VIRTUAL_DEVICE)?;
        if self.format_version != RECORD_FORMAT_VERSION {
            return Err(Error::Unsupported(self.format_version));
        }
        let public = DevicePublic {
            device_key_pub: XVerifyingKey(self.device_key_pubkey.array("deviceKeyPubkey")?),
            epoch_storage_key_pub: HawkEncPublic::from_bytes(&self.epoch_storage_key_pubkey.0)?,
            sig_storage: self.epoch_storage_key_sig.array("epochStorageKeySig")?,
            epoch_storage_auth_key_pub: None,
            sig_0x31: None,
            is_virtual: true,
        };
        public.verify()?;
        if let Some(ref rp) = self.rp_id {
            crate::virtual_device::validate_rp_id(rp)?;
            if self.passkey_wrapped_code.is_none() || self.passkey_credential_id.is_none() {
                return Err(Error::Malformed("rpId requires passkey wrap fields"));
            }
        }
        let passkey = match (&self.passkey_wrapped_code, &self.passkey_credential_id) {
            (Some(w), Some(c)) => Some(PasskeyWrap {
                wrapped_code: w.0.clone(),
                credential_id: c.0.clone(),
                rp_id: self.rp_id.clone(),
            }),
            (None, None) => None,
            _ => return Err(Error::Malformed("passkey fields must come together")),
        };
        let metadata_sig = self
            .metadata_sig
            .as_ref()
            .map(|b| b.array("virtualDevice metadataSig length"))
            .transpose()?;
        let bound_created_at = if metadata_sig.is_some() {
            Some(self.created_at.clone())
        } else {
            None
        };
        let record = VirtualDeviceRecord {
            vdevice_id: self.vdevice_id.array("vdeviceId length")?,
            public,
            encrypted_device_key_priv: self.encrypted_device_key_priv.0.clone(),
            encrypted_epoch_storage_key_priv: self.encrypted_epoch_storage_key_priv.0.clone(),
            encrypted_epoch_root_key: self.encrypted_epoch_root_key.0.clone(),
            encrypted_epoch_number: self.encrypted_epoch_number.0.clone(),
            mechanism: Mechanism::parse(&self.mechanism)?,
            rp_id: self.rp_id.clone(),
            bound_created_at,
            metadata_sig,
        };
        record.validate_shape(None)?;
        Ok((record, passkey))
    }

    /// Parses and validates the bundle against `did` (including `metadataSig`
    /// when present and AEAD ciphertext shape invariants).
    pub fn to_bundle_for_did(
        &self,
        did: &str,
    ) -> Result<(VirtualDeviceRecord, Option<PasskeyWrap>)> {
        let (record, passkey) = self.to_bundle()?;
        record.validate_shape(Some(did))?;
        Ok((record, passkey))
    }

    pub fn rkey(&self) -> String {
        hex::encode(&self.vdevice_id.0)
    }
}

/// `blue.catbird.partridge.ownerBatch`, rkey = TID. One thread per batch.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OwnerBatch {
    #[serde(rename = "$type")]
    pub type_: String,
    pub thread_id: String,
    pub items: Vec<OwnerMessageDef>,
    pub created_at: String,
}

impl OwnerBatch {
    /// Fails if `items` is empty, longer than [`super::MAX_BATCH_ITEMS`], or
    /// mixes threads.
    pub fn from_messages(items: &[OwnerMessage], created_at: String) -> Result<Self> {
        let thread_id = items
            .first()
            .ok_or(Error::Malformed("empty owner batch"))?
            .thread_id
            .clone();
        let b = Self {
            type_: nsid::OWNER_BATCH.into(),
            thread_id,
            items: items.iter().map(OwnerMessageDef::from_message).collect(),
            created_at,
        };
        b.check()?;
        Ok(b)
    }

    pub fn to_messages(&self) -> Result<Vec<OwnerMessage>> {
        check_type(&self.type_, nsid::OWNER_BATCH)?;
        self.check()?;
        self.items.iter().map(OwnerMessageDef::to_message).collect()
    }

    fn check(&self) -> Result<()> {
        if self.items.is_empty() || self.items.len() > super::MAX_BATCH_ITEMS {
            return Err(Error::Malformed("owner batch size"));
        }
        if self.items.iter().any(|i| i.thread_id != self.thread_id) {
            return Err(Error::Malformed("owner batch mixes threads"));
        }
        for i in &self.items {
            super::check_epoch_number(i.epoch_number)?;
        }
        Ok(())
    }
}

/// `blue.catbird.partridge.otcSession`, ephemeral hybrid PQ OTC pairing session (`I16`, Gate 3).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OtcSession {
    #[serde(rename = "$type")]
    pub type_: String,
    pub session_id: String,
    pub initiator_device_key_pubkey: Bytes,
    pub ya: Bytes,
    pub ek_otc: Bytes,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub yb: Option<Bytes>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kem_ct: Option<Bytes>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sealed_payload: Option<Bytes>,
    pub expires_at: String,
    pub created_at: String,
}

impl OtcSession {
    pub fn check(&self) -> Result<()> {
        check_type(&self.type_, nsid::OTC_SESSION)?;
        if self.session_id.is_empty() || self.session_id.len() > 64 {
            return Err(Error::Malformed("otcSession sessionId length"));
        }
        let _ = self
            .initiator_device_key_pubkey
            .array::<32>("otcSession initiatorDeviceKeyPubkey length")?;
        let _ = self.ya.array::<32>("otcSession ya length")?;
        let _ = self.ek_otc.array::<1184>("otcSession ekOtc length")?;
        match (&self.yb, &self.kem_ct, &self.sealed_payload) {
            (None, None, None) => {}
            (Some(yb), Some(kem_ct), Some(sealed)) => {
                let _ = yb.array::<32>("otcSession yb length")?;
                let _ = kem_ct.array::<1088>("otcSession kemCt length")?;
                if sealed.0.is_empty() || sealed.0.len() > 4096 {
                    return Err(Error::Malformed("otcSession sealedPayload length"));
                }
            }
            _ => {
                return Err(Error::Malformed(
                    "otcSession responder fields must come together",
                ));
            }
        }
        let _ = super::ms_from_datetime(&self.expires_at)?;
        let _ = super::ms_from_datetime(&self.created_at)?;
        Ok(())
    }

    pub fn rkey(&self) -> &str {
        &self.session_id
    }
}

/// `blue.catbird.partridge.mailboxKeys/self` in the PUBLIC repo ([CB-19]).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MailboxKeysRecord {
    #[serde(rename = "$type")]
    pub type_: String,
    pub current: EpochPublicDef,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backend: Option<String>,
    pub updated_at: String,
}

impl MailboxKeysRecord {
    pub fn from_public(p: &EpochPublic, backend: Option<&str>, updated_at: String) -> Self {
        Self {
            type_: nsid::MAILBOX_KEYS.into(),
            current: EpochPublicDef::from_public(p),
            backend: backend.map(str::to_owned),
            updated_at,
        }
    }

    pub fn to_public(&self) -> Result<EpochPublic> {
        check_type(&self.type_, nsid::MAILBOX_KEYS)?;
        self.current.to_public()
    }
}

/// Maximum ciphertext byte length in `blue.catbird.partridge.readState` (`maxLength: 16384`).
pub const MAX_READ_STATE_CIPHERTEXT: usize = 16_384;

/// Maximum ciphertext byte length in `blue.catbird.partridge.circleOwnerState` (`maxLength: 262144`).
pub const MAX_CIRCLE_OWNER_STATE_CIPHERTEXT: usize = 262_144;

/// Maximum ciphertext byte length in `blue.catbird.partridge.channelKeyring` (`maxLength: 131072`).
pub const MAX_CHANNEL_KEYRING_CIPHERTEXT: usize = 131_072;

/// Maximum number of era/epoch entries encrypted inside one `blue.catbird.partridge.channelKeyring` shard.
pub const MAX_CHANNEL_KEYRING_ENTRIES: u16 = 256;

/// Maximum IEEE-754 / ATProto safe integer (`2^53 - 1`) for Partridge v2 `generation`/`eraId`/`openingEpoch`.
pub const MAX_PARTRIDGE_V2_SAFE_INT: u64 = 9_007_199_254_740_991;

/// `blue.catbird.partridge.readState` in the personal OwnerMailbox Space (`rkey = <conversationId>`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReadStateRecord {
    #[serde(rename = "$type")]
    pub type_: String,
    pub ciphertext: Bytes,
    pub epoch: u64,
    pub updated_at: String,
}

impl ReadStateRecord {
    pub fn new(ciphertext: Vec<u8>, epoch: u64, updated_at: String) -> Result<Self> {
        let r = Self {
            type_: nsid::READ_STATE.into(),
            ciphertext: Bytes(ciphertext),
            epoch,
            updated_at,
        };
        r.check()?;
        Ok(r)
    }

    pub fn check(&self) -> Result<()> {
        check_type(&self.type_, nsid::READ_STATE)?;
        if self.ciphertext.0.is_empty() || self.ciphertext.0.len() > MAX_READ_STATE_CIPHERTEXT {
            return Err(Error::Malformed("readState ciphertext length"));
        }
        let _ = super::check_epoch_number(self.epoch)?;
        let _ = super::ms_from_datetime(&self.updated_at)?;
        Ok(())
    }
}

/// `blue.catbird.partridge.circleOwnerState` in the personal OwnerMailbox Space (`rkey = <circleId>`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CircleOwnerStateRecord {
    #[serde(rename = "$type")]
    pub type_: String,
    pub ciphertext: Bytes,
    pub epoch: u64,
    pub updated_at: String,
}

impl CircleOwnerStateRecord {
    pub fn new(ciphertext: Vec<u8>, epoch: u64, updated_at: String) -> Result<Self> {
        let r = Self {
            type_: nsid::CIRCLE_OWNER_STATE.into(),
            ciphertext: Bytes(ciphertext),
            epoch,
            updated_at,
        };
        r.check()?;
        Ok(r)
    }

    pub fn check(&self) -> Result<()> {
        check_type(&self.type_, nsid::CIRCLE_OWNER_STATE)?;
        if self.ciphertext.0.is_empty()
            || self.ciphertext.0.len() > MAX_CIRCLE_OWNER_STATE_CIPHERTEXT
        {
            return Err(Error::Malformed("circleOwnerState ciphertext length"));
        }
        let _ = super::check_epoch_number(self.epoch)?;
        let _ = super::ms_from_datetime(&self.updated_at)?;
        Ok(())
    }
}

/// `blue.catbird.partridge.channelKeyring` in the personal OwnerMailbox Space
/// (`rkey = "<conversationId>-<generation>-<chunk4>"`, max 256 entries/shard, `swapRecord` CAS).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ChannelKeyringRecord {
    #[serde(rename = "$type")]
    pub type_: String,
    pub conversation_id: String,
    pub generation: u64,
    pub chunk_index: u16,
    pub entry_count: u16,
    pub ciphertext: Bytes,
    pub epoch: u64,
    pub updated_at: String,
}

impl ChannelKeyringRecord {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        conversation_id: impl Into<String>,
        generation: u64,
        chunk_index: u16,
        entry_count: u16,
        ciphertext: Vec<u8>,
        epoch: u64,
        updated_at: String,
    ) -> Result<Self> {
        let r = Self {
            type_: nsid::CHANNEL_KEYRING.into(),
            conversation_id: conversation_id.into(),
            generation,
            chunk_index,
            entry_count,
            ciphertext: Bytes(ciphertext),
            epoch,
            updated_at,
        };
        r.check()?;
        Ok(r)
    }

    /// Canonical sharded rkey: `<conversationId>-<generation>-<chunk4>` (4 lowercase hex digits).
    pub fn rkey(&self) -> String {
        format!(
            "{}-{}-{:04x}",
            self.conversation_id, self.generation, self.chunk_index
        )
    }

    pub fn check(&self) -> Result<()> {
        check_type(&self.type_, nsid::CHANNEL_KEYRING)?;
        if !crate::store::is_valid_uuid_v4(&self.conversation_id) {
            return Err(Error::Malformed("channelKeyring conversationId"));
        }
        if self.generation > MAX_PARTRIDGE_V2_SAFE_INT {
            return Err(Error::Malformed("channelKeyring generation out of range"));
        }
        if self.entry_count == 0 || self.entry_count > MAX_CHANNEL_KEYRING_ENTRIES {
            return Err(Error::Malformed("channelKeyring entryCount out of range"));
        }
        if self.ciphertext.0.is_empty() || self.ciphertext.0.len() > MAX_CHANNEL_KEYRING_CIPHERTEXT
        {
            return Err(Error::Malformed("channelKeyring ciphertext length"));
        }
        let _ = super::check_epoch_number(self.epoch)?;
        let _ = super::ms_from_datetime(&self.updated_at)?;
        Ok(())
    }
}
