//! Managing recovery methods (paper p.43–46, gap audit 8.1/8.7, decision
//! J2 defaults; [CB-39]).
//!
//! Each recovery method is one virtual device. Bundles stored by the
//! platform on the user's behalf (iCloud Keychain / Android Auto Backup,
//! and passkey-wrapped codes) become stale after [`AUTO_RECOVERY_TTL_MS`]
//! without use (paper p.46). Staleness is advisory; only a rotation that
//! excludes the virtual device makes the method unusable. Codes the user
//! holds (`code`, `otc`) never become stale.
//! Removing a method revokes its virtual device (a rotation that excludes
//! it, [CB-11]) and then deletes the bundle.

use std::collections::{BTreeMap, BTreeSet};

use super::members::{
    DeviceIndex, check_signed_revocation, valid_revoker_keys, verified_physical_member_keys,
};
use super::{Labyrinth, RotationReport};
use crate::async_util::{join2, join3};
use crate::epoch::{verify_member, verify_public};
use crate::records::ms_from_datetime;
use crate::sign::XVerifyingKey;
use crate::virtual_device::Mechanism;
use crate::{Error, Result};

/// Inactivity after which an automatically stored bundle becomes stale:
/// 180 days.
pub const AUTO_RECOVERY_TTL_MS: u64 = 180 * 24 * 60 * 60 * 1000;

/// Maximum forward clock skew tolerated on virtual-device `createdAt` timestamps (`5m`).
pub const MAX_CLOCK_SKEW_MS: u64 = 5 * 60 * 1000;

/// When a bundle of `mechanism`, created at `created_ms` and last used at
/// `last_used_ms`, becomes stale; `None` if it never does.
pub fn recovery_stale_at(
    mechanism: Mechanism,
    created_ms: u64,
    last_used_ms: Option<u64>,
) -> Option<u64> {
    match mechanism {
        Mechanism::Keychain | Mechanism::Passkey => Some(
            created_ms
                .max(last_used_ms.unwrap_or(0))
                .saturating_add(AUTO_RECOVERY_TTL_MS),
        ),
        Mechanism::Code | Mechanism::Otc => None,
    }
}

/// One recovery method of the account.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveryMethod {
    pub vdevice_id: [u8; 16],
    pub mechanism: Mechanism,
    /// The virtual device's key, as it appears in epoch membership.
    pub device_key: XVerifyingKey,
    /// Optional WebAuthn Relying Party ID for passkey methods (`U3`).
    pub rp_id: Option<String>,
    /// Optional WebAuthn credential ID for passkey methods.
    pub passkey_credential_id: Option<Vec<u8>>,
    pub created_at_ms: u64,
    pub last_used_at_ms: Option<u64>,
    /// [`recovery_stale_at`]; `None` for codes the user holds.
    pub stale_at_ms: Option<u64>,
    /// The virtual device is marked revoked (a removal did not finish).
    pub revoked: bool,
}

impl RecoveryMethod {
    pub fn stale_at(&self, now_ms: u64) -> bool {
        self.stale_at_ms.is_some_and(|t| now_ms >= t)
    }

    /// True iff this is a passkey recovery method matching `rp_id`.
    pub fn matches_rp_id(&self, rp_id: &str) -> bool {
        self.mechanism == Mechanism::Passkey && self.rp_id.as_deref() == Some(rp_id)
    }
}

impl Labyrinth {
    /// Every active recovery method (virtual device) in the current epoch,
    /// cross-checked against its `epochMember`, `device`, and `virtualDevice`
    /// records so forged or orphaned bundles are never listed as active.
    pub async fn list_recovery_methods(&self) -> Result<Vec<RecoveryMethod>> {
        let mb = self.b.mailbox.as_ref();
        let epoch = self
            .epochs
            .get(&self.latest)
            .ok_or(Error::NotFound("epoch"))?;
        let (_, latest_rec) = super::epochs::epoch_record(mb, self.latest).await?;
        verify_public(epoch, &latest_rec.public)?;
        latest_rec.verify_revocations(&self.did)?;
        let now_ms = self.b.clock.now_ms();
        // Only start the independent reads after authenticating the epoch.
        // Directory failure remains advisory here, unlike an epoch audit.
        let (devices, transport, (members, virtual_devices)) = join3(
            mb.list_devices(),
            self.b.directory.device_transport_keys(&self.did),
            join2(
                mb.list_epoch_members(self.latest),
                mb.list_virtual_device_records(),
            ),
        )
        .await;
        let all_devices = devices?;
        let devices = DeviceIndex::from_devices(&all_devices);
        let current_transport: BTreeSet<[u8; 32]> = transport
            .map(|keys| {
                keys.into_iter()
                    .filter(|k| k.is_current())
                    .map(|k| k.key)
                    .collect()
            })
            .unwrap_or_default();
        let raw_members = members?;
        let epoch_physical = verified_physical_member_keys(epoch, &raw_members);
        let mut all_revoked = self.all_revoked_keys();
        all_revoked.extend(latest_rec.revocations.iter().map(|k| k.0));
        let valid_revokers = valid_revoker_keys(
            &self.did,
            &all_devices,
            &current_transport,
            &epoch_physical,
            &all_revoked,
        );

        let mut bundles = BTreeMap::new();
        for entry in virtual_devices? {
            let Ok(v) = entry else { continue };
            let Ok((rec, _)) = v.to_bundle_for_did(&self.did) else {
                continue;
            };
            let Ok(created_at_ms) = ms_from_datetime(&v.created_at) else {
                continue;
            };
            if created_at_ms > now_ms.saturating_add(MAX_CLOCK_SKEW_MS) {
                continue;
            }
            let key = rec.public.device_key_pub.0;
            match bundles.entry(key) {
                std::collections::btree_map::Entry::Occupied(mut e) => {
                    e.insert(None);
                }
                std::collections::btree_map::Entry::Vacant(e) => {
                    e.insert(Some((rec, v, created_at_ms)));
                }
            }
        }

        let mut out = Vec::new();
        let mut seen = BTreeSet::new();
        for raw_member in raw_members {
            let Ok(member) = raw_member.to_record() else {
                continue;
            };
            if !seen.insert(member.device_key_pub.0) {
                continue;
            }
            let Some(Some((rec, v, created_at_ms))) = bundles.get(&member.device_key_pub.0) else {
                continue;
            };
            if verify_member(epoch, &member, true).is_err() {
                continue;
            }
            let Some(dev) = devices.resolve(mb, &rec.public.device_key_pub).await? else {
                continue;
            };
            let Ok(dev_pub) = dev.to_public() else {
                continue;
            };
            if !dev_pub.is_virtual
                || dev.chat_binding.is_some()
                || dev_pub != rec.public
                || dev_pub.verify().is_err()
            {
                continue;
            }
            let clamped_created_ms = (*created_at_ms).min(now_ms);
            // `lastUsedAt` is an unsigned hint: malformed, pre-creation, or
            // future-dated values are ignored so a store cannot stretch TTL
            // past `created_at_ms + AUTO_RECOVERY_TTL_MS`.
            let last_used_at_ms = v
                .last_used_at
                .as_deref()
                .and_then(|ts| ms_from_datetime(ts).ok())
                .filter(|&ts| ts >= clamped_created_ms && ts <= now_ms);
            let Ok(stale_at_ms) = super::enroll::vdevice_stale_at_ms(rec.mechanism, v, now_ms)
            else {
                continue;
            };
            let signed_revoked = matches!(
                check_signed_revocation(
                    &self.did,
                    &dev,
                    &rec.public.device_key_pub,
                    &valid_revokers,
                ),
                Ok(true)
            );
            let revoked = signed_revoked || all_revoked.contains(&rec.public.device_key_pub.0);
            out.push(RecoveryMethod {
                vdevice_id: rec.vdevice_id,
                mechanism: rec.mechanism,
                device_key: rec.public.device_key_pub,
                rp_id: rec.rp_id.clone(),
                passkey_credential_id: v.passkey_credential_id.as_ref().map(|b| b.0.clone()),
                created_at_ms: clamped_created_ms,
                last_used_at_ms,
                stale_at_ms,
                revoked,
            });
        }
        out.sort_by_key(|m| m.vdevice_id);
        Ok(out)
    }

    /// Keep a platform-stored method alive, e.g. after the app confirmed
    /// its keychain copy is still present ([CB-39]).
    pub async fn touch_recovery_method(&self, vdevice_id: &[u8; 16]) -> Result<()> {
        self.b.mailbox.touch_virtual_device(vdevice_id).await
    }

    /// Remove a recovery method: revoke its virtual device (a new epoch
    /// without it) and delete its bundle, so the code no longer opens
    /// anything new and the bundle is gone. History up to the rotation
    /// stays readable to anyone who already copied the bundle and code,
    /// as with any revoked device.
    pub async fn remove_recovery_method(
        &mut self,
        vdevice_id: &[u8; 16],
    ) -> Result<RotationReport> {
        let v = self
            .b
            .mailbox
            .get_virtual_device(vdevice_id)
            .await?
            .ok_or(Error::NotFound("virtual device"))?;
        let (rec, _) = v.to_bundle()?;
        if rec.public.device_key_pub == self.device.public().device_key_pub {
            return Err(Error::DeviceTampered);
        }
        let dev = self
            .b
            .mailbox
            .get_device(&rec.public.device_key_pub)
            .await?
            .ok_or(Error::DeviceTampered)?;
        let dev_pub = dev.to_public()?;
        dev_pub.verify()?;
        if !dev_pub.is_virtual || dev.chat_binding.is_some() || dev_pub != rec.public {
            return Err(Error::DeviceTampered);
        }
        let _ = v.to_bundle_for_did(&self.did)?;
        // Delete the erasable share first: once it is gone a version-3 code
        // opens nothing, even if the steps below fail and are retried.
        if let Some(shares) = &self.shares {
            shares.store.delete_share(vdevice_id).await?;
        }
        let report = self.revoke_device(&rec.public.device_key_pub).await?;
        self.b.mailbox.delete_virtual_device(vdevice_id).await?;
        Ok(report)
    }
}
