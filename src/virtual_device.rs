//! Virtual devices: recovery bundles unlocked by a recovery code
//! (SPEC §6.2–6.5, Gate 2, `I16`, `2A` ORF retired).

pub mod otc_payload;
pub mod passkey;

pub use otc_payload::OtcPayload;

/// Serialized `virtualDevice` record format after the clean-slate salt removal.
pub const RECORD_FORMAT_VERSION: u8 = 0x02;

use base64::Engine as _;
use zeroize::Zeroizing;

use crate::aead::{self, Suite};
use crate::device::{DevicePublic, DeviceSecrets};
use crate::encoding::b64_decimal;
use crate::epoch::{
    EpochKeys, EpochMemberRecord, EpochSecret, PendingEpoch, member_record, parse_seq,
};
use crate::hpke::hawk::{HAWK_ENC_SECRET_LEN, HawkEncSecret};
use crate::recovery_code::{CodeVersion, RecoveryCode};
use crate::recovery_share::RecoveryShare;
use crate::sign::XSigningKey;
use crate::{Error, Result};

/// AAD strings from paper p.33 (SPEC §6.2).
pub mod aad {
    pub const DEVICE_KEY: &[u8] = b"virtual_device:virtual_device_private_key";
    pub const STORAGE_KEY: &[u8] = b"virtual_device:epoch_storage_private_key";
    pub const EPOCH_ROOT: &[u8] = b"virtual_device:epoch_root_key";
    pub const EPOCH_SEQ: &[u8] = b"virtual_device:epoch_anon_id";
}

/// Which recovery mechanism a bundle backs (lexicon `mechanism`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mechanism {
    Code,
    Passkey,
    Keychain,
    Otc,
}

impl Mechanism {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Code => "code",
            Self::Passkey => "passkey",
            Self::Keychain => "keychain",
            Self::Otc => "otc",
        }
    }

    pub fn parse(s: &str) -> Result<Self> {
        match s {
            "code" => Ok(Self::Code),
            "passkey" => Ok(Self::Passkey),
            "keychain" => Ok(Self::Keychain),
            "otc" => Ok(Self::Otc),
            _ => Err(Error::Malformed("unknown recovery mechanism")),
        }
    }
}

/// Validate a WebAuthn Relying Party ID (RFC 1035 lowercase ASCII hostname,
/// e.g. `"passkey.catbird.blue"` or `"localhost"`).
pub fn validate_rp_id(rp_id: &str) -> Result<()> {
    if rp_id.is_empty() || rp_id.len() > 253 {
        return Err(Error::Malformed("virtual device rpId length"));
    }
    if rp_id.starts_with('.') || rp_id.ends_with('.') {
        return Err(Error::Malformed("virtual device rpId format"));
    }
    for label in rp_id.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(Error::Malformed("virtual device rpId label length"));
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(Error::Malformed("virtual device rpId label hyphen"));
        }
        if !label
            .bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-'))
        {
            return Err(Error::Malformed("virtual device rpId characters"));
        }
    }
    Ok(())
}

/// The published bundle (`blue.catbird.partridge.virtualDevice`, rkey =
/// `hex(vdevice_id)`). `encrypted_epoch_storage_key_priv` seals the 96-byte
/// [`HawkEncSecret`] (`I16`); `ORF` is retired (`2A`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VirtualDeviceRecord {
    pub vdevice_id: [u8; 16],
    pub public: DevicePublic,
    pub encrypted_device_key_priv: Vec<u8>,
    pub encrypted_epoch_storage_key_priv: Vec<u8>,
    pub encrypted_epoch_root_key: Vec<u8>,
    /// Sealed `base64(decimal(seq))`.
    pub encrypted_epoch_number: Vec<u8>,
    pub mechanism: Mechanism,
    /// Optional WebAuthn Relying Party ID for passkey bundles (e.g. `"passkey.catbird.blue"`).
    pub rp_id: Option<String>,
    /// When `Some`, `(did, vdevice_id, mechanism, created_at[, rp_id])` is bound into
    /// all four field AADs and signed in `metadata_sig` by `public.device_key_pub`.
    pub bound_created_at: Option<String>,
    /// XEdDSA signature by `public.device_key_pub` over the bundle metadata.
    pub metadata_sig: Option<[u8; 64]>,
}

const METADATA_SIG_PREFIX: &str = "catbird.labyrinth.virtual_device_meta_v2:";
const DNDK_OVERHEAD: usize = 1 + 24 + 16 + 32;

fn bundle_aad(
    base: &[u8],
    did: &str,
    vdevice_id: &[u8; 16],
    mechanism: Mechanism,
    created_at: Option<&str>,
    rp_id: Option<&str>,
) -> Vec<u8> {
    let mut out =
        Vec::with_capacity(base.len() + did.len() + 96 + rp_id.map_or(0, |r| 6 + r.len()));
    out.extend_from_slice(base);
    out.extend_from_slice(b"|v2|did=");
    out.extend_from_slice(did.as_bytes());
    out.extend_from_slice(b"|vid=");
    out.extend_from_slice(hex::encode(vdevice_id).as_bytes());
    out.extend_from_slice(b"|mech=");
    out.extend_from_slice(mechanism.as_str().as_bytes());
    if let Some(ts) = created_at {
        out.extend_from_slice(b"|created=");
        out.extend_from_slice(ts.as_bytes());
    }
    if let Some(rp) = rp_id {
        out.extend_from_slice(b"|rpid=");
        out.extend_from_slice(rp.as_bytes());
    }
    out
}

fn bundle_metadata_message(
    did: &str,
    vdevice_id: &[u8; 16],
    mechanism: Mechanism,
    created_at: &str,
    rp_id: Option<&str>,
) -> Vec<u8> {
    match rp_id {
        Some(rp) => format!(
            "{METADATA_SIG_PREFIX}{did}:{}:{}:{created_at}:{rp}",
            hex::encode(vdevice_id),
            mechanism.as_str()
        )
        .into_bytes(),
        None => format!(
            "{METADATA_SIG_PREFIX}{did}:{}:{}:{created_at}",
            hex::encode(vdevice_id),
            mechanism.as_str()
        )
        .into_bytes(),
    }
}

impl VirtualDeviceRecord {
    /// Verifies public keys, AEAD suite tags, ciphertext field lengths, `rp_id`,
    /// and `metadata_sig` (when `did` is provided and `metadata_sig` is present)
    /// without needing the recovery code.
    pub fn validate_shape(&self, did: Option<&str>) -> Result<()> {
        if !self.public.is_virtual {
            return Err(Error::DeviceTampered);
        }
        self.public.verify()?;
        if let Some(ref rp) = self.rp_id {
            if self.mechanism != Mechanism::Passkey {
                return Err(Error::Malformed("rpId is only valid for passkey bundles"));
            }
            validate_rp_id(rp)?;
        }
        let check_ct = |ct: &[u8], min_pt: usize, max_pt: usize| -> Result<()> {
            if ct.first() != Some(&(Suite::DndkGcm as u8)) {
                return Err(Error::Malformed("virtual device ciphertext suite"));
            }
            let min_len = DNDK_OVERHEAD + min_pt;
            let max_len = DNDK_OVERHEAD + max_pt;
            if ct.len() < min_len || ct.len() > max_len {
                return Err(Error::Malformed("virtual device ciphertext length"));
            }
            Ok(())
        };
        check_ct(&self.encrypted_device_key_priv, 32, 32)?;
        check_ct(
            &self.encrypted_epoch_storage_key_priv,
            HAWK_ENC_SECRET_LEN,
            HAWK_ENC_SECRET_LEN,
        )?;
        check_ct(&self.encrypted_epoch_root_key, 32, 32)?;
        // `b64_decimal(0)` is 4 bytes ("MA=="); 11 decimal digits base64-encode to 16 bytes.
        check_ct(&self.encrypted_epoch_number, 4, 24)?;
        match (&self.bound_created_at, &self.metadata_sig) {
            (Some(ts), Some(sig)) => {
                let _ = crate::records::ms_from_datetime(ts)?;
                if let Some(did) = did {
                    self.public.device_key_pub.verify(
                        &bundle_metadata_message(
                            did,
                            &self.vdevice_id,
                            self.mechanism,
                            ts,
                            self.rp_id.as_deref(),
                        ),
                        sig,
                    )?;
                }
            }
            (None, None) => {}
            _ => {
                return Err(Error::Malformed(
                    "virtual device metadata signature presence",
                ));
            }
        }
        Ok(())
    }
}

/// What a recovery code unlocks.
pub struct RestoredState {
    pub device: DeviceSecrets,
    /// The epoch the bundle was made in.
    pub epoch: PendingEpoch,
}

/// Seal a pre-generated virtual device `v` into a [`VirtualDeviceRecord`] for
/// `epoch`, binding `(did, vdevice_id, mechanism, created_at)` into every field
/// AAD and signing metadata when `created_at` is `Some`.
pub fn seal_virtual_device(
    did: &str,
    code: &RecoveryCode,
    v: &DeviceSecrets,
    epoch: &impl EpochKeys,
    mechanism: Mechanism,
    created_at: Option<&str>,
) -> Result<VirtualDeviceRecord> {
    seal_virtual_device_with_share(did, code, None, v, epoch, mechanism, created_at)
}

/// [`seal_virtual_device`] for a code of either version: a version-3 code
/// needs its erasable `share`, a version-2 code takes none. The record
/// format is the same for both.
pub fn seal_virtual_device_with_share(
    did: &str,
    code: &RecoveryCode,
    share: Option<&RecoveryShare>,
    v: &DeviceSecrets,
    epoch: &impl EpochKeys,
    mechanism: Mechanism,
    created_at: Option<&str>,
) -> Result<VirtualDeviceRecord> {
    seal_virtual_device_with_options(did, code, share, v, epoch, mechanism, created_at, None)
}

/// [`seal_virtual_device_with_share`] with optional WebAuthn `rp_id` (passkey bundles only),
/// bound into all four field AADs and `metadata_sig`.
#[allow(clippy::too_many_arguments)]
pub fn seal_virtual_device_with_options(
    did: &str,
    code: &RecoveryCode,
    share: Option<&RecoveryShare>,
    v: &DeviceSecrets,
    epoch: &impl EpochKeys,
    mechanism: Mechanism,
    created_at: Option<&str>,
    rp_id: Option<&str>,
) -> Result<VirtualDeviceRecord> {
    if !v.is_virtual() {
        return Err(Error::DeviceTampered);
    }
    if let Some(ts) = created_at {
        let _ = crate::records::ms_from_datetime(ts)?;
    }
    if let Some(rp) = rp_id {
        if mechanism != Mechanism::Passkey {
            return Err(Error::Malformed("rpId is only valid for passkey bundles"));
        }
        validate_rp_id(rp)?;
    }
    let (vdevice_id, key) = code.bundle_key(did, share)?;
    let seal = |base: &[u8], pt: &[u8]| {
        let aad = bundle_aad(base, did, &vdevice_id, mechanism, created_at, rp_id);
        aead::seal(&key, &aad, pt)
    };
    let metadata_sig = match created_at {
        Some(ts) => Some(v.device_key.sign(&bundle_metadata_message(
            did,
            &vdevice_id,
            mechanism,
            ts,
            rp_id,
        ))?),
        None => None,
    };
    Ok(VirtualDeviceRecord {
        vdevice_id,
        public: v.public().clone(),
        encrypted_device_key_priv: seal(
            aad::DEVICE_KEY,
            Zeroizing::new(v.device_key.to_bytes()).as_slice(),
        )?,
        encrypted_epoch_storage_key_priv: seal(
            aad::STORAGE_KEY,
            Zeroizing::new(v.storage.to_bytes()).as_slice(),
        )?,
        encrypted_epoch_root_key: seal(aad::EPOCH_ROOT, epoch.root())?,
        encrypted_epoch_number: seal(aad::EPOCH_SEQ, b64_decimal(epoch.seq()).as_bytes())?,
        mechanism,
        rp_id: rp_id.map(str::to_owned),
        bound_created_at: created_at.map(str::to_owned),
        metadata_sig,
    })
}

/// Create a virtual device from the enrolled physical device `me` in
/// epoch `current` (`I16` 96-byte `HawkEncSecret`, `0x32` virtual tag).
pub fn create(
    did: &str,
    code: &RecoveryCode,
    me: &DeviceSecrets,
    current: &EpochSecret,
    mechanism: Mechanism,
) -> Result<(VirtualDeviceRecord, EpochMemberRecord)> {
    create_with_share(did, code, None, me, current, mechanism, None, None)
}

/// Create a virtual device from `me` in `current`, binding `created_at` into
/// every field AAD and signing `(did, vdevice_id, mechanism, created_at)`.
pub fn create_at(
    did: &str,
    code: &RecoveryCode,
    me: &DeviceSecrets,
    current: &EpochSecret,
    mechanism: Mechanism,
    created_at: &str,
) -> Result<(VirtualDeviceRecord, EpochMemberRecord)> {
    create_with_share(
        did,
        code,
        None,
        me,
        current,
        mechanism,
        Some(created_at),
        None,
    )
}

/// Create a virtual device from `me` in `current` with optional V3 erasable
/// `share`, `created_at` metadata binding, and WebAuthn `rp_id`.
#[allow(clippy::too_many_arguments)]
pub fn create_with_share(
    did: &str,
    code: &RecoveryCode,
    share: Option<&RecoveryShare>,
    me: &DeviceSecrets,
    current: &EpochSecret,
    mechanism: Mechanism,
    created_at: Option<&str>,
    rp_id: Option<&str>,
) -> Result<(VirtualDeviceRecord, EpochMemberRecord)> {
    if me.is_virtual() {
        return Err(Error::Malformed("virtual devices cannot create bundles"));
    }
    let v = DeviceSecrets::generate_virtual()?;
    let record = seal_virtual_device_with_options(
        did, code, share, &v, current, mechanism, created_at, rp_id,
    )?;
    let member = member_record(current, &v.public().device_key_pub, true, None);
    Ok((record, member))
}

/// Find the typo-corrected code whose `vdeviceId` the backend knows.
///
/// The version and identifier characters sit outside the ECC word, so a
/// mistyped identifier at position 1 falls back to canonical `0` during
/// candidate search, and when the code as typed matches nothing, every
/// supported version is tried as well.
///
/// Structural parse failures ([`Error::RecoveryCodeWrongLength`] and
/// [`Error::RecoveryCodeTooManyInvalidChars`]) are returned immediately. A
/// well-formed code with an unsupported version that matches nothing fails
/// with [`Error::UnsupportedCodeVersion`]. If no valid codeword exists within
/// the ECC correction radius, [`Error::RecoveryCodeUncorrectable`] is
/// returned; if at least one valid codeword was produced but none matched a
/// known virtual device, [`Error::BadRecoveryCode`] is returned.
pub fn find_code(
    input: &str,
    did: &str,
    mut exists: impl FnMut(&[u8; 16]) -> bool,
) -> Result<RecoveryCode> {
    let mut any_candidate = false;
    let first_error = match RecoveryCode::candidates(input) {
        Ok(c) => {
            for code in c {
                any_candidate = true;
                if exists(&code.vdevice_id(did)) {
                    return Ok(code);
                }
            }
            if any_candidate {
                Error::BadRecoveryCode
            } else {
                Error::RecoveryCodeUncorrectable
            }
        }
        Err(e @ (Error::UnsupportedCodeVersion | Error::BadRecoveryCode)) => e,
        Err(e) => return Err(e),
    };
    for version in [CodeVersion::V2, CodeVersion::V3] {
        if let Ok(c) = RecoveryCode::candidates_as(input, version) {
            for code in c {
                any_candidate = true;
                if exists(&code.vdevice_id(did)) {
                    return Ok(code);
                }
            }
        }
    }
    if first_error == Error::UnsupportedCodeVersion {
        Err(Error::UnsupportedCodeVersion)
    } else if any_candidate {
        Err(Error::BadRecoveryCode)
    } else {
        Err(Error::RecoveryCodeUncorrectable)
    }
}

fn open_fixed<const N: usize>(key: &[u8; 32], aad: &[u8], ct: &[u8]) -> Result<Zeroizing<[u8; N]>> {
    let pt = Zeroizing::new(aead::decrypt_suite(Suite::DndkGcm, key, aad, ct)?);
    let mut out = Zeroizing::new([0u8; N]);
    if pt.len() != N {
        return Err(Error::Malformed("virtual device field length"));
    }
    out.copy_from_slice(&pt);
    Ok(out)
}

/// Decrypt a bundle with a version-2 recovery code.
pub fn open(record: &VirtualDeviceRecord, code: &RecoveryCode, did: &str) -> Result<RestoredState> {
    open_with_share(record, code, None, did)
}

/// Decrypt a bundle with a recovery code of either version; a version-3 code
/// needs its erasable `share`.
pub fn open_with_share(
    record: &VirtualDeviceRecord,
    code: &RecoveryCode,
    share: Option<&RecoveryShare>,
    did: &str,
) -> Result<RestoredState> {
    if code.vdevice_id(did) != record.vdevice_id {
        return Err(Error::BadRecoveryCode);
    }
    let (_, key) = code.bundle_key(did, share)?;
    if !record.public.is_virtual {
        return Err(Error::DeviceTampered);
    }
    record.validate_shape(Some(did))?;
    let created_at = record.bound_created_at.as_deref();
    let rp_id = record.rp_id.as_deref();
    let aad_of = |base: &[u8]| {
        bundle_aad(
            base,
            did,
            &record.vdevice_id,
            record.mechanism,
            created_at,
            rp_id,
        )
    };
    let device_key = XSigningKey::from_bytes(*open_fixed::<32>(
        &key,
        &aad_of(aad::DEVICE_KEY),
        &record.encrypted_device_key_priv,
    )?);
    let storage = HawkEncSecret::from_bytes(*open_fixed::<HAWK_ENC_SECRET_LEN>(
        &key,
        &aad_of(aad::STORAGE_KEY),
        &record.encrypted_epoch_storage_key_priv,
    )?);
    let root = open_fixed::<32>(
        &key,
        &aad_of(aad::EPOCH_ROOT),
        &record.encrypted_epoch_root_key,
    )?;
    let seq_b64 = Zeroizing::new(aead::decrypt_suite(
        Suite::DndkGcm,
        &key,
        &aad_of(aad::EPOCH_SEQ),
        &record.encrypted_epoch_number,
    )?);
    let seq_dec = base64::engine::general_purpose::STANDARD
        .decode(seq_b64.as_slice())
        .map_err(|_| Error::Malformed("epoch number is not base64"))?;
    let seq = parse_seq(&seq_dec)?;
    let device = DeviceSecrets::from_parts(device_key, storage, None, record.public.clone())?;
    Ok(RestoredState {
        device,
        epoch: PendingEpoch::new(seq, *root),
    })
}

/// Generate a fresh physical device and membership record for `latest`.
/// Note: in Clean-Slate Gate 3, recovery enrollment uses atomic `E -> E+1`
/// rotation via [`crate::epoch::open::open_next_enrolling`].
pub fn enroll_from_virtual(
    _restored: &RestoredState,
    latest: &impl EpochKeys,
) -> Result<(DeviceSecrets, DevicePublic, EpochMemberRecord)> {
    let me = DeviceSecrets::generate_physical()?;
    let public = me.public().clone();
    let member = member_record(latest, &public.device_key_pub, false, None);
    Ok((me, public, member))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::epoch::verify_member;

    fn setup() -> (DeviceSecrets, EpochSecret, RecoveryCode, RecoveryShare) {
        (
            DeviceSecrets::generate().unwrap(),
            EpochSecret::from_parts(2, "e2", [4u8; 32]),
            RecoveryCode::generate().unwrap(),
            RecoveryShare::generate().unwrap(),
        )
    }

    #[test]
    fn create_open_round_trip() {
        let did = "did:plc:vdev";
        let (me, epoch, code, share) = setup();
        assert_eq!(code.version(), CodeVersion::V3);
        let (rec, member) = create_with_share(
            did,
            &code,
            Some(&share),
            &me,
            &epoch,
            Mechanism::Passkey,
            Some("2026-11-01T00:00:00.000Z"),
            Some("passkey.catbird.blue"),
        )
        .unwrap();
        assert_eq!(rec.rp_id.as_deref(), Some("passkey.catbird.blue"));
        verify_member(&epoch, &member, true).unwrap();
        let r = open_with_share(&rec, &code, Some(&share), did).unwrap();
        assert_eq!(r.epoch.seq(), 2);
        assert_eq!(r.epoch.root(), &[4u8; 32]);
        assert_eq!(r.device.public(), &rec.public);
        assert!(open_with_share(&rec, &code, None, did).is_err());
        assert!(open_with_share(&rec, &code, Some(&share), "did:plc:other").is_err());
        assert!(
            open_with_share(&rec, &RecoveryCode::generate().unwrap(), Some(&share), did).is_err()
        );
        // Tampering or stripping rp_id fails metadata_sig and AAD verification.
        let mut mutated_rp = rec.clone();
        mutated_rp.rp_id = Some("evil.example".into());
        assert!(open_with_share(&mutated_rp, &code, Some(&share), did).is_err());
        let mut stripped_rp = rec;
        stripped_rp.rp_id = None;
        assert!(open_with_share(&stripped_rp, &code, Some(&share), did).is_err());
    }

    #[test]
    fn every_encrypted_field_is_bound_to_its_aad() {
        let did = "did:plc:vdev";
        let (me, epoch, code, share) = setup();
        let (rec, _) = create_with_share(
            did,
            &code,
            Some(&share),
            &me,
            &epoch,
            Mechanism::Code,
            Some("2026-11-01T00:00:00.000Z"),
            None,
        )
        .unwrap();
        fn field(r: &mut VirtualDeviceRecord, i: usize) -> &mut Vec<u8> {
            match i {
                0 => &mut r.encrypted_device_key_priv,
                1 => &mut r.encrypted_epoch_storage_key_priv,
                2 => &mut r.encrypted_epoch_root_key,
                _ => &mut r.encrypted_epoch_number,
            }
        }
        for i in 0..4 {
            let mut bad = rec.clone();
            field(&mut bad, i)[10] ^= 1;
            assert!(
                open_with_share(&bad, &code, Some(&share), did).is_err(),
                "flip {i}"
            );
            for j in (0..4).filter(|&j| j != i) {
                let mut bad = rec.clone();
                let a = field(&mut bad, i).clone();
                let b = core::mem::replace(field(&mut bad, j), a);
                *field(&mut bad, i) = b;
                assert!(
                    open_with_share(&bad, &code, Some(&share), did).is_err(),
                    "swap {i} {j}"
                );
            }
        }
        let mut bad = rec;
        bad.public.sig_storage[0] ^= 1;
        assert!(open_with_share(&bad, &code, Some(&share), did).is_err());
    }

    #[test]
    fn find_code_recovers_position_one_typo_and_returns_typed_errors() {
        let did = "did:plc:findcode";
        let code = RecoveryCode::generate().unwrap();
        let target_id = code.vdevice_id(did);
        let s = code.to_string();

        // Position-1 identifier typo alone.
        let mut pos1_typo = s.clone();
        pos1_typo.replace_range(1..2, "8");
        assert_eq!(RecoveryCode::parse(&pos1_typo), Err(Error::BadRecoveryCode));
        let found = find_code(&pos1_typo, did, |id| *id == target_id).unwrap();
        assert_eq!(found, code);

        // Position-1 typo combined with Unicode separators and a body typo.
        let mut pos1_and_body = pos1_typo.clone();
        let flipped = if &pos1_and_body[10..11] == "A" {
            "C"
        } else {
            "A"
        };
        pos1_and_body.replace_range(10..11, flipped);
        let formatted = pos1_and_body
            .as_bytes()
            .chunks(4)
            .map(|c| core::str::from_utf8(c).unwrap())
            .collect::<Vec<_>>()
            .join("\u{2013}\u{00A0}");
        let found = find_code(&formatted, did, |id| *id == target_id).unwrap();
        assert_eq!(found, code);

        // Wrong length returns RecoveryCodeWrongLength.
        assert_eq!(
            find_code(&s[..38], did, |_| true),
            Err(Error::RecoveryCodeWrongLength {
                found: 38,
                expected: crate::recovery_code::CODE_LEN,
            })
        );

        // Too many unreadable characters returns RecoveryCodeTooManyInvalidChars.
        let mut unreadable = s.clone();
        for pos in [4, 9, 14, 19] {
            unreadable.replace_range(pos..pos + 1, "?");
        }
        assert_eq!(
            find_code(&unreadable, did, |_| true),
            Err(Error::RecoveryCodeTooManyInvalidChars {
                count: 4,
                max: crate::recovery_code::MAX_CORRECTIONS,
            })
        );

        // Uncorrectable code: 3 unreadable characters (within MAX_CORRECTIONS)
        // plus an additional body substitution leaves 0 consistent codewords.
        let mut uncorrectable = s.clone();
        for pos in [4, 9, 14] {
            uncorrectable.replace_range(pos..pos + 1, "?");
        }
        let flipped_extra = if &uncorrectable[20..21] == "A" {
            "C"
        } else {
            "A"
        };
        uncorrectable.replace_range(20..21, flipped_extra);
        assert_eq!(
            find_code(&uncorrectable, did, |_| false),
            Err(Error::RecoveryCodeUncorrectable)
        );
    }
}
