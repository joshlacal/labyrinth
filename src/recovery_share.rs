//! Erasable recovery shares for version-3 recovery codes (SPEC §6.1).
//!
//! A version-3 code derives three independent values from its 34 entropy
//! characters:
//!
//! ```text
//! (vdeviceId16, codeKey32, fetchToken32) =
//!     HKDF-SHA256(ikm = entropyChars, salt = null,
//!                 info = "BackupRecoveryCode_v3_0_" || did, L = 80)
//! ```
//!
//! The bundle key additionally needs a 32-byte random share that the
//! account's home delivery service holds:
//!
//! ```text
//! vdeviceKey = HKDF-SHA256(ikm  = codeKey || share,
//!                          salt = "catbird.labyrinth.recovery_share.v1",
//!                          info = "vdevice_key|did=" || did || "|vid=" || hex(vdeviceId),
//!                          L = 32)
//! ```
//!
//! The service releases the share only to a caller that presents
//! `fetchToken`; it stores
//!
//! ```text
//! fetchVerifier = SHA-256("catbird.labyrinth.recovery_share.fetch.v1|" || did
//!                         || "|" || hex(vdeviceId) || "|" || fetchToken)
//! ```
//!
//! Deleting the share makes the code useless for every bundle sealed under
//! it. The record format is unchanged: a version-3 bundle is a
//! `formatVersion 2` `virtualDevice` whose fields are sealed under
//! `vdeviceKey` instead of the version-2 code key.

use subtle::ConstantTimeEq as _;
use zeroize::Zeroizing;

use crate::Result;
use crate::encoding::{kdf, random, sha256};
use crate::store::{MaybeSend, MaybeSync};
use crate::virtual_device::Mechanism;

/// HKDF salt for the bundle key of a version-3 code.
pub const VDEVICE_KEY_SALT: &[u8] = b"catbird.labyrinth.recovery_share.v1";
/// Prefix of the bundle-key HKDF `info`.
pub const VDEVICE_KEY_INFO_PREFIX: &[u8] = b"vdevice_key|did=";
/// Domain prefix of the fetch verifier.
pub const FETCH_VERIFIER_PREFIX: &[u8] = b"catbird.labyrinth.recovery_share.fetch.v1|";
/// Length of a share, a fetch token and a fetch verifier.
pub const SHARE_LEN: usize = 32;

/// The 32-byte random share held by the delivery service. Secret: zeroized
/// on drop, redacted in `Debug`, compared in constant time.
#[derive(Clone)]
pub struct RecoveryShare(Zeroizing<[u8; SHARE_LEN]>);

impl RecoveryShare {
    /// A fresh share from the CSPRNG.
    pub fn generate() -> Result<Self> {
        let mut s = Zeroizing::new([0u8; SHARE_LEN]);
        random(s.as_mut())?;
        Ok(Self(s))
    }

    pub fn from_bytes(bytes: [u8; SHARE_LEN]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    pub fn as_bytes(&self) -> &[u8; SHARE_LEN] {
        &self.0
    }
}

impl PartialEq for RecoveryShare {
    fn eq(&self, other: &Self) -> bool {
        self.0.as_slice().ct_eq(other.0.as_slice()).into()
    }
}
impl Eq for RecoveryShare {}

impl core::fmt::Debug for RecoveryShare {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("RecoveryShare(<redacted>)")
    }
}

/// Everything a version-3 code derives before the share is known.
pub struct V3Derivation {
    pub vdevice_id: [u8; 16],
    pub code_key: Zeroizing<[u8; 32]>,
    pub fetch_token: Zeroizing<[u8; 32]>,
}

impl V3Derivation {
    /// The verifier the delivery service stores for this code's share.
    pub fn fetch_verifier(&self, did: &str) -> [u8; 32] {
        fetch_verifier(did, &self.vdevice_id, &self.fetch_token)
    }

    /// The bundle key for this code combined with `share`.
    pub fn vdevice_key(&self, did: &str, share: &RecoveryShare) -> Zeroizing<[u8; 32]> {
        vdevice_key(did, &self.vdevice_id, &self.code_key, share)
    }
}

/// `SHA-256("catbird.labyrinth.recovery_share.fetch.v1|" || did || "|" ||
/// hex(vdeviceId) || "|" || fetchToken)`.
pub fn fetch_verifier(did: &str, vdevice_id: &[u8; 16], fetch_token: &[u8; 32]) -> [u8; 32] {
    let mut m = Zeroizing::new(Vec::with_capacity(
        FETCH_VERIFIER_PREFIX.len() + did.len() + 2 + 32 + 32,
    ));
    m.extend_from_slice(FETCH_VERIFIER_PREFIX);
    m.extend_from_slice(did.as_bytes());
    m.push(b'|');
    m.extend_from_slice(hex::encode(vdevice_id).as_bytes());
    m.push(b'|');
    m.extend_from_slice(fetch_token);
    sha256(&m)
}

/// `HKDF-SHA256(codeKey || share, "catbird.labyrinth.recovery_share.v1",
/// "vdevice_key|did=" || did || "|vid=" || hex(vdeviceId), 32)`.
pub fn vdevice_key(
    did: &str,
    vdevice_id: &[u8; 16],
    code_key: &[u8; 32],
    share: &RecoveryShare,
) -> Zeroizing<[u8; 32]> {
    let mut ikm = Zeroizing::new([0u8; 64]);
    ikm[..32].copy_from_slice(code_key);
    ikm[32..].copy_from_slice(share.as_bytes());
    let mut info = Vec::with_capacity(VDEVICE_KEY_INFO_PREFIX.len() + did.len() + 5 + 32);
    info.extend_from_slice(VDEVICE_KEY_INFO_PREFIX);
    info.extend_from_slice(did.as_bytes());
    info.extend_from_slice(b"|vid=");
    info.extend_from_slice(hex::encode(vdevice_id).as_bytes());
    let mut out = Zeroizing::new([0u8; 32]);
    kdf(ikm.as_slice(), Some(VDEVICE_KEY_SALT), &info, out.as_mut());
    out
}

/// Remaining admission headroom reported by the recovery-share custodian
/// (for example, from `blue.catbird.partridge.listRecoveryShares`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShareQuota {
    /// Additional live shares this account may store before hitting
    /// [`crate::Error::RecoveryShareLimitReached`].
    pub remaining_live_shares: usize,
    /// Additional share admissions permitted before hitting
    /// [`crate::Error::RecoveryTombstoneLimitReached`].
    pub remaining_tombstones: usize,
}

/// Where version-3 recovery shares live: the account's home delivery
/// service. Partridge never sends a share to the PDS.
///
/// Implementations talk to the private `blue.catbird.partridge.*`
/// recovery-share procedures. `get_share` must be a signed procedure with
/// the fetch token in the request body, never a query parameter, and open
/// the hybrid-PQ response via [`labyrinth_protocol::recovery_transit`].
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
pub trait ShareStore: MaybeSend + MaybeSync {
    /// Store `share` for `vdevice_id` with its fetch verifier.
    async fn put_share(
        &self,
        vdevice_id: &[u8; 16],
        share: &RecoveryShare,
        fetch_verifier: &[u8; 32],
        mechanism: Mechanism,
    ) -> Result<()>;

    /// The share for `vdevice_id`, released against `fetch_token`; `None`
    /// when the service holds no share for it (deleted, or never stored).
    ///
    /// # Rate-limiting contract
    ///
    /// When the recovery-share custodian (`labyrinth-recovery`) responds with
    /// HTTP `429 Too Many Requests` (`RateLimited`) and a `Retry-After` header,
    /// implementations MUST map that response into
    /// [`crate::Error::RecoveryShareRateLimited`] carrying the exact
    /// `retry_after_secs` from `Retry-After` (see
    /// [`map_custodian_http_status`]).
    async fn get_share(
        &self,
        vdevice_id: &[u8; 16],
        fetch_token: &[u8; 32],
    ) -> Result<Option<RecoveryShare>>;

    /// Delete the share for `vdevice_id`. Deleting an absent share succeeds.
    async fn delete_share(&self, vdevice_id: &[u8; 16]) -> Result<()>;

    /// Optionally list all `vdevice_id`s currently held by the share store for
    /// this account for diagnostics. An unrecognized share alone is never
    /// sufficient evidence that a pending setup can be discarded.
    ///
    /// Returns `Ok(None)` when the backend does not expose share listing.
    async fn list_shares(&self) -> Result<Option<Vec<[u8; 16]>>> {
        Ok(None)
    }

    /// Optionally report remaining live-share and tombstone admission capacity
    /// for this account (for example, from `listRecoveryShares`).
    ///
    /// Returns `Ok(None)` when the backend does not expose quota headroom.
    async fn share_quota(&self) -> Result<Option<ShareQuota>> {
        Ok(None)
    }
}

/// Default fallback retry delay (seconds) if a recovery custodian returns
/// HTTP `429 Too Many Requests` without a valid numeric `Retry-After` header.
pub const DEFAULT_RETRY_AFTER_SECS: u64 = 300;

/// Non-retryable HTTP status code returned by `labyrinth-recovery` when a
/// live-share or tombstone quota limit is reached (`422 Unprocessable Entity`).
pub const CUSTODIAN_QUOTA_STATUS: u16 = 422;

/// Parse a numeric `Retry-After` header value (in seconds) as emitted by
/// `labyrinth-recovery` on `429 RateLimited` responses.
pub fn parse_retry_after_secs(header_value: Option<&str>) -> Option<u64> {
    header_value
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(|s| s.parse::<u64>().ok())
}

fn parse_custodian_error_code(body: &str) -> Option<String> {
    #[derive(serde::Deserialize)]
    struct CustodianErrorBody {
        error: Option<String>,
    }
    serde_json::from_str::<CustodianErrorBody>(body)
        .ok()
        .and_then(|parsed| parsed.error)
}

/// Map a non-2xx HTTP response from `labyrinth-recovery` endpoints into a typed
/// [`crate::Error`].
///
/// - On [`CUSTODIAN_QUOTA_STATUS`] (`422`) or legacy HTTP `429`, parses the
///   custodian JSON `error` code:
///   - `"RecoveryShareLimitReached"` maps to [`crate::Error::RecoveryShareLimitReached`].
///   - `"RecoveryTombstoneLimitReached"` maps to [`crate::Error::RecoveryTombstoneLimitReached`].
/// - Other HTTP `429` responses (such as `"RateLimited"`) map to
///   [`crate::Error::RecoveryShareRateLimited`] with `retry_after_secs` parsed
///   from `retry_after_header` (clamped to `>= 1`, defaulting to
///   [`DEFAULT_RETRY_AFTER_SECS`] when absent or unparseable).
/// - HTTP `404` maps to [`crate::Error::RecoveryShareUnavailable`].
/// - HTTP `403` maps to [`crate::Error::Forbidden`].
/// - Any other status maps to [`crate::Error::Backend`].
pub fn map_custodian_http_status(
    status: u16,
    retry_after_header: Option<&str>,
    body: &str,
) -> crate::Error {
    if matches!(status, CUSTODIAN_QUOTA_STATUS | 429) {
        match parse_custodian_error_code(body).as_deref() {
            Some("RecoveryShareLimitReached") => return crate::Error::RecoveryShareLimitReached,
            Some("RecoveryTombstoneLimitReached") => {
                return crate::Error::RecoveryTombstoneLimitReached;
            }
            _ => {}
        }
    }
    match status {
        429 => {
            let retry_after_secs = parse_retry_after_secs(retry_after_header)
                .map(|s| s.max(1))
                .unwrap_or(DEFAULT_RETRY_AFTER_SECS);
            crate::Error::RecoveryShareRateLimited { retry_after_secs }
        }
        404 => crate::Error::RecoveryShareUnavailable,
        403 => crate::Error::Forbidden,
        _ => crate::Error::Backend(format!("recovery custodian returned HTTP {status}: {body}")),
    }
}

/// The recovery-share configuration a [`crate::client::Labyrinth`] runs with.
///
/// Supplying a store enables full version-3 erasable recovery share minting
/// (`put_share` + verify read-back), restoration (`get_share`), and deletion
/// (`delete_share`) on method removal or physical-device revocation (`D-8`).
pub struct RecoveryShares {
    pub(crate) store: Box<dyn ShareStore>,
}

impl RecoveryShares {
    /// Full version-3 recovery-share support (write, read, and delete).
    pub fn new(store: Box<dyn ShareStore>) -> Self {
        Self { store }
    }

    /// Full version-3 recovery-share support (write, read, and delete).
    pub fn read_write(store: Box<dyn ShareStore>) -> Self {
        Self { store }
    }

    /// Compatibility constructor alias for [`Self::read_write`].
    pub fn reader(store: Box<dyn ShareStore>) -> Self {
        Self { store }
    }

    pub fn store(&self) -> &dyn ShareStore {
        self.store.as_ref()
    }
}

impl core::fmt::Debug for RecoveryShares {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RecoveryShares").finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Error;

    #[test]
    fn parses_retry_after_header_and_maps_custodian_status() {
        assert_eq!(parse_retry_after_secs(Some("42")), Some(42));
        assert_eq!(parse_retry_after_secs(Some("  300 \r\n")), Some(300));
        assert_eq!(parse_retry_after_secs(Some("")), None);
        assert_eq!(parse_retry_after_secs(Some("invalid")), None);
        assert_eq!(parse_retry_after_secs(None), None);

        assert_eq!(
            map_custodian_http_status(429, Some("127"), "rate limited"),
            Error::RecoveryShareRateLimited {
                retry_after_secs: 127,
            }
        );
        assert_eq!(
            map_custodian_http_status(429, Some("0"), "rate limited"),
            Error::RecoveryShareRateLimited {
                retry_after_secs: 1,
            }
        );
        assert_eq!(
            map_custodian_http_status(429, None, "rate limited"),
            Error::RecoveryShareRateLimited {
                retry_after_secs: DEFAULT_RETRY_AFTER_SECS,
            }
        );
        assert_eq!(
            map_custodian_http_status(404, None, "not found"),
            Error::RecoveryShareUnavailable
        );
        assert_eq!(
            map_custodian_http_status(403, None, "forbidden"),
            Error::Forbidden
        );
        assert!(matches!(
            map_custodian_http_status(500, None, "boom"),
            Error::Backend(_)
        ));
    }

    #[test]
    fn maps_quota_codes_on_422_and_legacy_429_without_rate_limit_fallback() {
        let share_limit_body = r#"{"error":"RecoveryShareLimitReached","message":"maximum live recovery shares per account reached"}"#;
        let tombstone_limit_body = r#"{"error":"RecoveryTombstoneLimitReached","message":"maximum deleted recovery shares per account reached"}"#;
        let rate_limit_body =
            r#"{"error":"RateLimited","message":"too many failed recovery share attempts"}"#;

        assert_eq!(
            map_custodian_http_status(CUSTODIAN_QUOTA_STATUS, None, share_limit_body),
            Error::RecoveryShareLimitReached
        );
        assert_eq!(
            map_custodian_http_status(CUSTODIAN_QUOTA_STATUS, None, tombstone_limit_body),
            Error::RecoveryTombstoneLimitReached
        );
        // Legacy custodians still returning HTTP 429 for quota codes must map
        // cleanly to the typed quota errors rather than RecoveryShareRateLimited.
        assert_eq!(
            map_custodian_http_status(429, None, share_limit_body),
            Error::RecoveryShareLimitReached
        );
        assert_eq!(
            map_custodian_http_status(429, None, tombstone_limit_body),
            Error::RecoveryTombstoneLimitReached
        );
        assert_eq!(
            map_custodian_http_status(429, Some("42"), rate_limit_body),
            Error::RecoveryShareRateLimited {
                retry_after_secs: 42,
            }
        );
        assert!(matches!(
            map_custodian_http_status(CUSTODIAN_QUOTA_STATUS, None, r#"{"error":"Other"}"#),
            Error::Backend(_)
        ));
    }
}
