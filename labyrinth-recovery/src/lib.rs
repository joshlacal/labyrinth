//! Standalone rate-limited, HPKE-sealed v3 Labyrinth recovery-share custodian
//! (`#labyrinth_recovery`, `CB-48`).

#![forbid(unsafe_code)]

mod db;

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::fs::{File, OpenOptions};
use std::io::{BufRead as _, BufReader, ErrorKind, Write as _};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead as _, KeyInit as _, Payload},
};
use axum::{
    Extension, Json, Router,
    body::Bytes,
    extract::{ConnectInfo, RawQuery, State},
    http::{HeaderMap, HeaderValue, StatusCode, header::RETRY_AFTER},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use chrono::{SecondsFormat, Utc};
use ed25519_dalek::SigningKey;
use hmac::{Hmac, Mac};
use labyrinth_protocol::{
    RECOVERY_SHARE_ENC_LEN, RECOVERY_SHARE_PQ_SUITE, RECOVERY_SHARE_SEALED_LEN,
    RECOVERY_SHARE_TRANSIT_PROTOCOL_VERSION, seal_recovery_share,
    validate_recovery_recipient_public_key,
};
use labyrinth_service_auth::{CallerAuth, CallerAuthError, ServiceAuthKeyResolver};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use subtle::ConstantTimeEq as _;
use tokio::sync::oneshot;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::Zeroizing;

pub const HPKE_SUITE: &str = RECOVERY_SHARE_PQ_SUITE;
pub const TRANSIT_PROTOCOL_VERSION: u8 = RECOVERY_SHARE_TRANSIT_PROTOCOL_VERSION;
pub const FETCH_PREFIX: &[u8] = b"catbird.labyrinth.recovery_share.fetch.v1|";
const STORAGE_AAD: &[u8] = b"catbird.labyrinth.recovery_share.storage.v1\0";
const TOMBSTONE_HEADER_PREFIX: &str = "catbird-labyrinth-recovery-tombstones-v1";
const TOMBSTONE_MAC_DOMAIN: &[u8] = b"catbird-labyrinth-recovery-tombstone-mac-v1\0";
const CANARY: &[u8] = b"catbird.labyrinth.recovery_share.kek.canary.v1";

/// Maximum wrong `fetchVerifier` attempts permitted per DID or per IP inside one
/// window before engaging `429 RateLimited` lockout.
pub const MAX_BAD_ATTEMPTS: u32 = 5;
pub const DEFAULT_LOCKOUT_SECS: u64 = 300;
/// Default maximum number of tracked entries in each `RateLimiter` map (`by_did`, `by_ip`).
pub const DEFAULT_RATE_LIMITER_MAX_ENTRIES: usize = 65_536;
/// Default maximum number of tombstones permitted for a single DID.
pub const DEFAULT_MAX_TOMBSTONES_PER_DID: usize = 256;
/// Default global ceiling on total tombstones stored across all DIDs.
pub const DEFAULT_MAX_TOMBSTONES_TOTAL: usize = 1_000_000;
/// Maximum live recovery shares permitted per DID.
pub const MAX_SHARES_PER_DID: usize = 32;
/// Non-retryable HTTP status code returned when a live-share or tombstone quota is reached.
pub const QUOTA_EXCEEDED_STATUS: StatusCode = StatusCode::UNPROCESSABLE_ENTITY;
/// Default deployment SQLite backup retention window (30 days).
pub const DEFAULT_BACKUP_RETENTION_SECS: u64 = 30 * 24 * 60 * 60;
/// Default tombstone retention window (90 days), strictly longer than [`DEFAULT_BACKUP_RETENTION_SECS`].
pub const DEFAULT_TOMBSTONE_RETENTION_SECS: u64 = 90 * 24 * 60 * 60;

/// An IP address or CIDR range identifying a trusted reverse proxy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IpCidr {
    V4 { network: u32, prefix_len: u8 },
    V6 { network: u128, prefix_len: u8 },
}

impl IpCidr {
    /// Returns `true` if `ip` falls inside this CIDR range.
    ///
    /// IPv4-mapped IPv6 addresses (e.g. `::ffff:127.0.0.1`) are normalized to
    /// canonical IPv4 when matching against IPv4 CIDRs so dual-stack listeners
    /// match IPv4 trusted-proxy entries cleanly.
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (*self, ip) {
            (
                Self::V4 {
                    network,
                    prefix_len,
                },
                ip,
            ) => match ip.to_canonical() {
                IpAddr::V4(v4) => {
                    let mask = if prefix_len == 0 {
                        0
                    } else {
                        u32::MAX << (32 - prefix_len)
                    };
                    (u32::from(v4) & mask) == network
                }
                IpAddr::V6(_) => false,
            },
            (
                Self::V6 {
                    network,
                    prefix_len,
                },
                IpAddr::V6(v6),
            ) => {
                let mask = if prefix_len == 0 {
                    0
                } else {
                    u128::MAX << (128 - prefix_len)
                };
                (u128::from(v6) & mask) == network
            }
            (Self::V6 { .. }, IpAddr::V4(_)) => false,
        }
    }
}

impl FromStr for IpCidr {
    type Err = RecoveryError;

    fn from_str(raw: &str) -> Result<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(RecoveryError::Config("empty trusted proxy entry".into()));
        }
        if let Some((addr_part, prefix_part)) = trimmed.split_once('/') {
            let ip: IpAddr = addr_part
                .trim()
                .parse()
                .map_err(|_| RecoveryError::Config(format!("invalid CIDR IP '{trimmed}'")))?;
            let prefix_len: u8 = prefix_part
                .trim()
                .parse()
                .map_err(|_| RecoveryError::Config(format!("invalid CIDR prefix '{trimmed}'")))?;
            match ip {
                IpAddr::V4(v4) => {
                    if prefix_len > 32 {
                        return Err(RecoveryError::Config(format!(
                            "IPv4 CIDR prefix out of range in '{trimmed}'"
                        )));
                    }
                    let mask = if prefix_len == 0 {
                        0
                    } else {
                        u32::MAX << (32 - prefix_len)
                    };
                    Ok(Self::V4 {
                        network: u32::from(v4) & mask,
                        prefix_len,
                    })
                }
                IpAddr::V6(v6) => {
                    if prefix_len > 128 {
                        return Err(RecoveryError::Config(format!(
                            "IPv6 CIDR prefix out of range in '{trimmed}'"
                        )));
                    }
                    let mask = if prefix_len == 0 {
                        0
                    } else {
                        u128::MAX << (128 - prefix_len)
                    };
                    Ok(Self::V6 {
                        network: u128::from(v6) & mask,
                        prefix_len,
                    })
                }
            }
        } else {
            let ip: IpAddr = trimmed
                .parse()
                .map_err(|_| RecoveryError::Config(format!("invalid proxy IP '{trimmed}'")))?;
            match ip.to_canonical() {
                IpAddr::V4(v4) => Ok(Self::V4 {
                    network: u32::from(v4),
                    prefix_len: 32,
                }),
                IpAddr::V6(v6) => Ok(Self::V6 {
                    network: u128::from(v6),
                    prefix_len: 128,
                }),
            }
        }
    }
}

/// Parses a comma-separated list of trusted proxy IPs or CIDR ranges (e.g.
/// `127.0.0.1,::1,10.0.0.0/8`). Empty segments are ignored.
pub fn parse_trusted_proxies(raw: &str) -> Result<Vec<IpCidr>> {
    let mut out = Vec::new();
    for part in raw.split(',') {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            continue;
        }
        out.push(trimmed.parse()?);
    }
    Ok(out)
}

type HmacSha256 = Hmac<Sha256>;

/// This service's id in its DID document. A token names the bare DID or `did#id`.
const SERVICE_ID: &str = "labyrinth_recovery";

// Route NSIDs. The router path and the token's required `lxm` both come from these.
const PUT_RECOVERY_SHARE: &str = "blue.catbird.partridge.putRecoveryShare";
const GET_RECOVERY_SHARE: &str = "blue.catbird.partridge.getRecoveryShare";
const DELETE_RECOVERY_SHARE: &str = "blue.catbird.partridge.deleteRecoveryShare";
const LIST_RECOVERY_SHARES: &str = "blue.catbird.partridge.listRecoveryShares";

#[derive(Debug, thiserror::Error)]
pub enum RecoveryError {
    #[error("{code}: {message}")]
    Api {
        status: StatusCode,
        code: &'static str,
        message: String,
        retry_after: Option<u64>,
    },
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("configuration error: {0}")]
    Config(String),
}

impl RecoveryError {
    fn api(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        Self::Api {
            status,
            code,
            message: message.into(),
            retry_after: None,
        }
    }
    fn forbidden(message: impl Into<String>) -> Self {
        Self::api(StatusCode::FORBIDDEN, "Forbidden", message)
    }
    fn invalid(message: impl Into<String>) -> Self {
        Self::api(StatusCode::BAD_REQUEST, "InvalidRequest", message)
    }
    fn unavailable() -> Self {
        Self::api(
            StatusCode::NOT_FOUND,
            "RecoveryShareUnavailable",
            "recovery share unavailable",
        )
    }
    fn not_found(code: &'static str, message: impl Into<String>) -> Self {
        Self::api(StatusCode::NOT_FOUND, code, message)
    }
    fn conflict(code: &'static str, message: impl Into<String>) -> Self {
        Self::api(StatusCode::CONFLICT, code, message)
    }
    fn quota_exceeded(code: &'static str, message: impl Into<String>) -> Self {
        Self::api(QUOTA_EXCEEDED_STATUS, code, message)
    }
    fn rate_limited(retry_after: u64) -> Self {
        Self::Api {
            status: StatusCode::TOO_MANY_REQUESTS,
            code: "RateLimited",
            message: "too many failed recovery share attempts".to_owned(),
            retry_after: Some(retry_after.max(1)),
        }
    }
    fn internal() -> Self {
        Self::api(
            StatusCode::INTERNAL_SERVER_ERROR,
            "InternalServerError",
            "internal recovery custodian error",
        )
    }
}

impl IntoResponse for RecoveryError {
    fn into_response(self) -> Response {
        match self {
            Self::Api {
                status,
                code,
                message,
                retry_after,
            } => {
                let mut res =
                    (status, Json(json!({ "error": code, "message": message }))).into_response();
                if let Some(secs) = retry_after
                    && let Ok(val) = HeaderValue::from_str(&secs.to_string())
                {
                    res.headers_mut().insert(RETRY_AFTER, val);
                }
                res
            }
            Self::Sqlite(_) | Self::Io(_) | Self::Config(_) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({
                    "error": "InternalServerError",
                    "message": "internal recovery custodian error",
                })),
            )
                .into_response(),
        }
    }
}

impl From<CallerAuthError> for RecoveryError {
    fn from(error: CallerAuthError) -> Self {
        Self::api(
            StatusCode::UNAUTHORIZED,
            error.code(),
            "a valid account service token is required",
        )
    }
}

pub type Result<T, E = RecoveryError> = core::result::Result<T, E>;

/// ATProto `$bytes` wrapper accepting padded/unpadded standard or URL-safe base64.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AtBytes(pub Vec<u8>);

impl Serialize for AtBytes {
    fn serialize<S: Serializer>(&self, s: S) -> core::result::Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        struct Repr<'a> {
            #[serde(rename = "$bytes")]
            bytes: &'a str,
        }
        let encoded = STANDARD_NO_PAD.encode(&self.0);
        Repr { bytes: &encoded }.serialize(s)
    }
}

impl<'de> Deserialize<'de> for AtBytes {
    fn deserialize<D: Deserializer<'de>>(d: D) -> core::result::Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Repr {
            Obj {
                #[serde(rename = "$bytes")]
                bytes: String,
            },
            Raw(String),
        }
        let encoded = match Repr::deserialize(d)? {
            Repr::Obj { bytes } => bytes,
            Repr::Raw(s) => s,
        };
        let decoded = STANDARD_NO_PAD
            .decode(encoded.trim())
            .or_else(|_| STANDARD.decode(encoded.trim()))
            .or_else(|_| URL_SAFE_NO_PAD.decode(encoded.trim()))
            .or_else(|_| URL_SAFE.decode(encoded.trim()))
            .map_err(|_| serde::de::Error::custom("invalid base64 in $bytes"))?;
        Ok(Self(decoded))
    }
}

fn fixed<const N: usize>(bytes: &[u8], field: &str) -> Result<[u8; N]> {
    bytes
        .try_into()
        .map_err(|_| RecoveryError::invalid(format!("{field} must be {N} bytes")))
}

fn is_bare_did(did: &str) -> bool {
    (did.starts_with("did:plc:") || did.starts_with("did:web:"))
        && !did.contains('#')
        && did.len() <= 256
}

fn validate_did(did: &str, label: &str) -> Result<()> {
    if !is_bare_did(did) {
        return Err(RecoveryError::invalid(format!(
            "{label} must be a bare DID"
        )));
    }
    Ok(())
}

/// Compute `fetchVerifier = SHA-256(FETCH_PREFIX || did || "|" || hex(vid) || "|" || token)`.
pub fn fetch_verifier(did: &str, vid: &[u8; 16], token: &[u8; 32]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(FETCH_PREFIX);
    hash.update(did.as_bytes());
    hash.update(b"|");
    hash.update(hex::encode(vid).as_bytes());
    hash.update(b"|");
    hash.update(token);
    hash.finalize().into()
}

pub fn verifier_matches(stored: &[u8], supplied: &[u8; 32]) -> bool {
    let expected: [u8; 32] = match stored.try_into() {
        Ok(value) => value,
        Err(_) => return false,
    };
    bool::from(expected.ct_eq(supplied))
}

/// Seal `share` to caller's single-use 1,216-byte hybrid PQ (`X25519 || ML-KEM-768`)
/// `recipient_public_key` (`Rule I16` HNDL purity), bound to `aad = did || 0x00 || vid`.
pub fn seal_to_ephemeral_key(
    did: &str,
    vid: &[u8; 16],
    recipient_public_key: &[u8],
    share: &[u8; 32],
) -> Result<(
    [u8; RECOVERY_SHARE_ENC_LEN],
    [u8; RECOVERY_SHARE_SEALED_LEN],
)> {
    seal_recovery_share(did, vid, recipient_public_key, share).map_err(|e| match e {
        labyrinth_protocol::ProtocolError::RngFailure => RecoveryError::internal(),
        other => RecoveryError::invalid(format!("recipientPublicKey is unusable: {other}")),
    })
}

/// KEK protecting recovery shares at rest via AES-256-GCM.
pub struct RecoveryCrypto {
    key_id: String,
    key: Zeroizing<[u8; 32]>,
}

impl core::fmt::Debug for RecoveryCrypto {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RecoveryCrypto")
            .field("key_id", &self.key_id)
            .field("key", &"<redacted>")
            .finish()
    }
}

fn validate_private_file_permissions(path: &Path, label: &str) -> Result<()> {
    let metadata = std::fs::metadata(path)
        .map_err(|e| RecoveryError::Config(format!("read {label} metadata: {e}")))?;
    if !metadata.is_file() {
        return Err(RecoveryError::Config(format!(
            "{label} path is not a regular file"
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err(RecoveryError::Config(format!(
                "{label} permits group/other access"
            )));
        }
    }
    Ok(())
}

fn prepare_sqlite_file(path: &Path) -> Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    let mut opts = OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    match opts.open(path) {
        Ok(_) => Ok(()),
        Err(err) if err.kind() == ErrorKind::AlreadyExists => {
            validate_private_file_permissions(path, "SQLite database file")
        }
        Err(err) => Err(RecoveryError::Io(err)),
    }
}

/// Refuse to start on a database that holds shares when the tombstone journal is missing or empty.
///
/// The service writes the journal before its first share, so this state means that a restore left
/// the journal behind. A new, empty journal would bring back shares that people deleted.
fn refuse_shares_without_journal(db_path: &Path, tombstone_path: &Path) -> Result<()> {
    match std::fs::metadata(tombstone_path) {
        Ok(metadata) if metadata.len() > 0 => return Ok(()),
        Ok(_) => {}
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(err) => return Err(RecoveryError::Io(err)),
    }
    let conn = Connection::open(db_path)?;
    let has_table: bool = conn.query_row(
        "SELECT EXISTS (SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'recovery_shares')",
        [],
        |row| row.get(0),
    )?;
    let has_shares = has_table
        && conn.query_row("SELECT EXISTS (SELECT 1 FROM recovery_shares)", [], |row| {
            row.get(0)
        })?;
    if has_shares {
        return Err(RecoveryError::Config(format!(
            "the database holds recovery shares but the tombstone journal {} is missing or empty; \
             restore the newest journal first, because without it deleted shares would return",
            tombstone_path.display()
        )));
    }
    Ok(())
}

/// Load a 32-byte private key from an operator-managed `0600` file (raw 32 bytes or 64-char hex).
pub fn load_key_file(path: &Path, label: &str) -> Result<Zeroizing<[u8; 32]>> {
    validate_private_file_permissions(path, label)?;
    let raw = Zeroizing::new(
        std::fs::read(path).map_err(|e| RecoveryError::Config(format!("read {label}: {e}")))?,
    );
    if raw.len() == 32 {
        let mut out = Zeroizing::new([0u8; 32]);
        out.copy_from_slice(&raw);
        return Ok(out);
    }
    let as_str = std::str::from_utf8(&raw).map_err(|_| {
        RecoveryError::Config(format!("{label} must contain 32 raw bytes or 64 hex chars"))
    })?;
    let decoded = Zeroizing::new(hex::decode(as_str.trim()).map_err(|_| {
        RecoveryError::Config(format!("{label} must be 32 raw bytes or valid hex"))
    })?);
    if decoded.len() != 32 {
        return Err(RecoveryError::Config(format!("{label} must be 32 bytes")));
    }
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&decoded);
    Ok(out)
}

fn validate_https_endpoint(url: &str) -> Result<String> {
    let trimmed = url.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(RecoveryError::Config(
            "public service endpoint must be a valid https:// URL without whitespace".into(),
        ));
    }
    let Some(rest) = trimmed.strip_prefix("https://") else {
        return Err(RecoveryError::Config(
            "public service endpoint must use the https:// scheme".into(),
        ));
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return Err(RecoveryError::Config(
            "public service endpoint must include a valid host".into(),
        ));
    }
    if let Some((host, port)) = authority.rsplit_once(':')
        && !authority.ends_with(']')
        && (host.is_empty() || port.parse::<u16>().is_err())
    {
        return Err(RecoveryError::Config(
            "public service endpoint has an invalid host or port".into(),
        ));
    }
    Ok(trimmed.to_owned())
}

fn resolve_service_endpoint(service_did: &str, explicit: Option<&str>) -> Result<String> {
    if let Some(override_url) = explicit {
        return validate_https_endpoint(override_url);
    }
    let derived = service_did
        .strip_prefix("did:web:")
        .map(|h| {
            format!(
                "https://{}",
                h.replace(':', "/").replace("%3A", ":").replace("%3a", ":")
            )
        })
        .ok_or_else(|| {
            RecoveryError::Config(
                "non-did:web service_did requires an explicit https:// service_endpoint".into(),
            )
        })?;
    validate_https_endpoint(&derived)
}

impl RecoveryCrypto {
    pub fn from_env() -> Result<Self> {
        let (key_id, key) = Self::load_env_kek()?;
        Self::new(key_id, key.to_vec())
    }

    /// Validate and load `(kek_id, kek_bytes)` from `LABYRINTH_RECOVERY_SHARE_KEK_FILE`
    /// and `LABYRINTH_RECOVERY_SHARE_KEK_ID`, enforcing regular-file and `0600` Unix permissions.
    pub fn load_env_kek() -> Result<(String, Zeroizing<Vec<u8>>)> {
        let path = std::env::var("LABYRINTH_RECOVERY_SHARE_KEK_FILE").map_err(|_| {
            RecoveryError::Config("missing LABYRINTH_RECOVERY_SHARE_KEK_FILE".into())
        })?;
        let key_id = std::env::var("LABYRINTH_RECOVERY_SHARE_KEK_ID")
            .map_err(|_| RecoveryError::Config("missing LABYRINTH_RECOVERY_SHARE_KEK_ID".into()))?;
        let path = Path::new(&path);
        validate_private_file_permissions(path, "KEK file")?;
        let key = Zeroizing::new(
            std::fs::read(path)
                .map_err(|e| RecoveryError::Config(format!("read KEK file: {e}")))?,
        );
        Ok((key_id, key))
    }

    pub fn new(key_id: String, key: Vec<u8>) -> Result<Self> {
        if key_id.is_empty()
            || key_id.len() > 128
            || !key_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        {
            return Err(RecoveryError::Config(
                "KEK key_id must be 1..=128 ASCII token chars".into(),
            ));
        }
        let key = Zeroizing::new(key);
        if key.len() != 32 {
            return Err(RecoveryError::Config("KEK must be 32 bytes".into()));
        }
        let mut arr = Zeroizing::new([0u8; 32]);
        arr.copy_from_slice(&key);
        let this = Self { key_id, key: arr };
        let mut nonce = [0u8; 12];
        getrandom::fill(&mut nonce).expect("OS CSPRNG");
        let nonce_val = Nonce::from(nonce);
        let ct = this
            .cipher()
            .encrypt(
                &nonce_val,
                Payload {
                    msg: CANARY,
                    aad: STORAGE_AAD,
                },
            )
            .map_err(|_| RecoveryError::Config("KEK canary seal failed".into()))?;
        let pt = this
            .cipher()
            .decrypt(
                &nonce_val,
                Payload {
                    msg: &ct,
                    aad: STORAGE_AAD,
                },
            )
            .map_err(|_| RecoveryError::Config("KEK canary open failed".into()))?;
        if pt != CANARY {
            return Err(RecoveryError::Config("KEK canary mismatch".into()));
        }
        Ok(this)
    }

    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    pub fn journal_key(&self) -> Zeroizing<[u8; 32]> {
        let mut hash = Sha256::new();
        hash.update(b"catbird.labyrinth.recovery_share.journal_key.v1\0");
        hash.update(&self.key[..]);
        Zeroizing::new(hash.finalize().into())
    }

    fn cipher(&self) -> Aes256Gcm {
        Aes256Gcm::new_from_slice(&self.key[..]).expect("32-byte KEK")
    }

    fn storage_aad(&self, did: &str, vid: &[u8; 16]) -> Vec<u8> {
        let mut aad =
            Vec::with_capacity(STORAGE_AAD.len() + did.len() + 1 + vid.len() + self.key_id.len());
        aad.extend_from_slice(STORAGE_AAD);
        aad.extend_from_slice(did.as_bytes());
        aad.push(0);
        aad.extend_from_slice(vid);
        aad.extend_from_slice(self.key_id.as_bytes());
        aad
    }

    pub fn encrypt_share(
        &self,
        did: &str,
        vid: &[u8; 16],
        share: &[u8; 32],
    ) -> Result<(String, [u8; 12], [u8; 48])> {
        let mut nonce = [0u8; 12];
        getrandom::fill(&mut nonce).expect("OS CSPRNG");
        let sealed = self
            .cipher()
            .encrypt(
                &Nonce::from(nonce),
                Payload {
                    msg: share,
                    aad: &self.storage_aad(did, vid),
                },
            )
            .map_err(|_| RecoveryError::internal())?;
        let sealed: [u8; 48] = sealed
            .as_slice()
            .try_into()
            .map_err(|_| RecoveryError::internal())?;
        Ok((self.key_id.clone(), nonce, sealed))
    }

    pub fn decrypt_share(
        &self,
        did: &str,
        vid: &[u8; 16],
        key_id: &str,
        nonce: &[u8],
        ciphertext: &[u8],
    ) -> Result<Zeroizing<[u8; 32]>> {
        if key_id != self.key_id || nonce.len() != 12 || ciphertext.len() != 48 {
            return Err(RecoveryError::internal());
        }
        let nonce_val = Nonce::try_from(nonce).map_err(|_| RecoveryError::internal())?;
        let opened = Zeroizing::new(
            self.cipher()
                .decrypt(
                    &nonce_val,
                    Payload {
                        msg: ciphertext,
                        aad: &self.storage_aad(did, vid),
                    },
                )
                .map_err(|_| RecoveryError::internal())?,
        );
        let arr: [u8; 32] = opened
            .as_slice()
            .try_into()
            .map_err(|_| RecoveryError::internal())?;
        Ok(Zeroizing::new(arr))
    }
}

/// Append-only HMAC-authenticated external tombstone journal replayed on startup
/// so deleted shares never resurrect even if SQLite is restored from backup.
/// Supports atomic, HMAC-verified compaction of entries older than the configured
/// tombstone retention window.
struct TombstoneJournal {
    path: PathBuf,
    file: File,
    mac_key: Zeroizing<[u8; 32]>,
    entries: HashMap<(String, [u8; 16]), String>,
    counts_by_did: HashMap<String, usize>,
}

type TombstoneEntries = HashMap<(String, [u8; 16]), String>;
type TombstoneCounts = HashMap<String, usize>;

impl TombstoneJournal {
    fn compute_mac(key: &[u8; 32], body: &str) -> String {
        let mut mac = HmacSha256::new_from_slice(key).expect("32-byte key");
        mac.update(TOMBSTONE_MAC_DOMAIN);
        mac.update(body.as_bytes());
        hex::encode(mac.finalize().into_bytes())
    }

    fn verify_mac(key: &[u8; 32], body: &str, got_hex: &str) -> bool {
        let Ok(got) = hex::decode(got_hex.trim()) else {
            return false;
        };
        let mut mac = HmacSha256::new_from_slice(key).expect("32-byte key");
        mac.update(TOMBSTONE_MAC_DOMAIN);
        mac.update(body.as_bytes());
        mac.verify_slice(&got).is_ok()
    }

    fn parse_and_verify_file(
        path: &Path,
        mac_key: &[u8; 32],
    ) -> Result<(TombstoneEntries, TombstoneCounts)> {
        let reader = BufReader::new(File::open(path)?);
        let mut lines = reader.lines();
        let header = lines
            .next()
            .ok_or_else(|| RecoveryError::Config("empty tombstone journal".into()))??;
        let (hdr_body, hdr_mac) = header
            .rsplit_once('|')
            .ok_or_else(|| RecoveryError::Config("malformed tombstone header".into()))?;
        if hdr_body != TOMBSTONE_HEADER_PREFIX || !Self::verify_mac(mac_key, hdr_body, hdr_mac) {
            return Err(RecoveryError::Config(
                "tombstone journal header MAC mismatch".into(),
            ));
        }
        let mut entries = HashMap::new();
        let mut counts_by_did = HashMap::new();
        for line_res in lines {
            let line = line_res?;
            if line.is_empty() {
                continue;
            }
            let (body, mac_hex) = line
                .rsplit_once('|')
                .ok_or_else(|| RecoveryError::Config("malformed tombstone line".into()))?;
            if !Self::verify_mac(mac_key, body, mac_hex) {
                return Err(RecoveryError::Config(
                    "tombstone journal line MAC mismatch".into(),
                ));
            }
            let parts: Vec<&str> = body.split('|').collect();
            if parts.len() != 4 || parts[0] != "del" {
                return Err(RecoveryError::Config("invalid tombstone entry".into()));
            }
            let did_bytes = URL_SAFE_NO_PAD
                .decode(parts[1])
                .map_err(|_| RecoveryError::Config("invalid tombstone DID encoding".into()))?;
            let did = String::from_utf8(did_bytes)
                .map_err(|_| RecoveryError::Config("invalid tombstone DID UTF-8".into()))?;
            let vid_vec = hex::decode(parts[2])
                .map_err(|_| RecoveryError::Config("invalid tombstone vid hex".into()))?;
            let vid: [u8; 16] = vid_vec
                .try_into()
                .map_err(|_| RecoveryError::Config("invalid tombstone vid length".into()))?;
            let deleted_at = parts[3].to_owned();
            if let Entry::Vacant(slot) = entries.entry((did.clone(), vid)) {
                slot.insert(deleted_at);
                *counts_by_did.entry(did).or_insert(0) += 1;
            }
        }
        Ok((entries, counts_by_did))
    }

    fn open(path: &Path, mac_key: Zeroizing<[u8; 32]>) -> Result<Self> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        let mut create_opts = OpenOptions::new();
        create_opts.create_new(true).read(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            create_opts.mode(0o600);
        }
        let mut file = match create_opts.open(path) {
            Ok(file) => file,
            Err(err) if err.kind() == ErrorKind::AlreadyExists => {
                validate_private_file_permissions(path, "tombstone journal file")?;
                OpenOptions::new().read(true).append(true).open(path)?
            }
            Err(err) => return Err(RecoveryError::Io(err)),
        };
        let len = file.metadata()?.len();
        let (entries, counts_by_did) = if len == 0 {
            let mac = Self::compute_mac(&mac_key, TOMBSTONE_HEADER_PREFIX);
            writeln!(file, "{TOMBSTONE_HEADER_PREFIX}|{mac}")?;
            file.flush()?;
            file.sync_all()?;
            (HashMap::new(), HashMap::new())
        } else {
            Self::parse_and_verify_file(path, &mac_key)?
        };
        Ok(Self {
            path: path.to_path_buf(),
            file,
            mac_key,
            entries,
            counts_by_did,
        })
    }

    fn get(&self, did: &str, vid: &[u8; 16]) -> Option<&str> {
        self.entries
            .get(&(did.to_owned(), *vid))
            .map(String::as_str)
    }

    fn contains(&self, did: &str, vid: &[u8; 16]) -> bool {
        self.entries.contains_key(&(did.to_owned(), *vid))
    }

    fn count_for_did(&self, did: &str) -> usize {
        self.counts_by_did.get(did).copied().unwrap_or(0)
    }

    fn total_count(&self) -> usize {
        self.entries.len()
    }

    /// Append and `fsync` the tombstone BEFORE wiping SQLite ciphertext.
    /// Returns the recorded `deleted_at` timestamp (existing if already tombstoned).
    fn record_and_fsync(&mut self, did: &str, vid: &[u8; 16], deleted_at: &str) -> Result<String> {
        let key = (did.to_owned(), *vid);
        if let Some(existing) = self.entries.get(&key) {
            return Ok(existing.clone());
        }
        let body = format!(
            "del|{}|{}|{}",
            URL_SAFE_NO_PAD.encode(did.as_bytes()),
            hex::encode(vid),
            deleted_at
        );
        let mac = Self::compute_mac(&self.mac_key, &body);
        // One write per line, so a copy taken while the service runs does not
        // catch half of an entry.
        self.file.write_all(format!("{body}|{mac}\n").as_bytes())?;
        self.file.sync_all()?;
        self.entries.insert(key, deleted_at.to_owned());
        *self.counts_by_did.entry(did.to_owned()).or_insert(0) += 1;
        Ok(deleted_at.to_owned())
    }

    /// Atomically rewrite the tombstone journal, pruning entries strictly older than `cutoff`.
    ///
    /// Entries whose timestamp cannot be parsed as RFC 3339 are retained fail-safe.
    /// The replacement file is written with `0600` permissions on Unix, `fsync`ed,
    /// re-parsed with full HMAC verification, atomically renamed over the live journal,
    /// and the parent directory is `fsync`ed so a crash never drops active tombstones.
    fn compact_older_than(&mut self, cutoff: chrono::DateTime<Utc>) -> Result<usize> {
        let mut retained: Vec<((String, [u8; 16]), String)> =
            Vec::with_capacity(self.entries.len());
        for ((did, vid), deleted_at) in &self.entries {
            let expired = chrono::DateTime::parse_from_rfc3339(deleted_at)
                .map(|dt| dt.with_timezone(&Utc) < cutoff)
                .unwrap_or(false);
            if !expired {
                retained.push(((did.clone(), *vid), deleted_at.clone()));
            }
        }
        let pruned = self.entries.len().saturating_sub(retained.len());
        if pruned == 0 {
            return Ok(0);
        }

        retained.sort_by(|a, b| a.0.cmp(&b.0));

        let file_name = self
            .path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("tombstones.log");
        let tmp_path = self
            .path
            .with_file_name(format!(".{file_name}.compact.{}.tmp", std::process::id()));

        let write_and_verify = || -> Result<(TombstoneEntries, TombstoneCounts)> {
            let mut opts = OpenOptions::new();
            opts.create(true).truncate(true).write(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut tmp_file = opts.open(&tmp_path)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                tmp_file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
            }
            let hdr_mac = Self::compute_mac(&self.mac_key, TOMBSTONE_HEADER_PREFIX);
            writeln!(tmp_file, "{TOMBSTONE_HEADER_PREFIX}|{hdr_mac}")?;
            for ((did, vid), deleted_at) in &retained {
                let body = format!(
                    "del|{}|{}|{}",
                    URL_SAFE_NO_PAD.encode(did.as_bytes()),
                    hex::encode(vid),
                    deleted_at
                );
                let mac = Self::compute_mac(&self.mac_key, &body);
                writeln!(tmp_file, "{body}|{mac}")?;
            }
            tmp_file.flush()?;
            tmp_file.sync_all()?;
            drop(tmp_file);

            // Verify HMAC integrity and exact entry preservation before replacing the live journal.
            let (verified_entries, verified_counts) =
                Self::parse_and_verify_file(&tmp_path, &self.mac_key)?;
            if verified_entries.len() != retained.len()
                || retained
                    .iter()
                    .any(|(k, v)| verified_entries.get(k) != Some(v))
            {
                return Err(RecoveryError::Config(
                    "compacted tombstone journal verification failed".into(),
                ));
            }
            Ok((verified_entries, verified_counts))
        };

        let (new_entries, new_counts) = match write_and_verify() {
            Ok(parsed) => parsed,
            Err(err) => {
                let _ = std::fs::remove_file(&tmp_path);
                return Err(err);
            }
        };

        if let Err(err) = std::fs::rename(&tmp_path, &self.path) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(RecoveryError::Io(err));
        }

        #[cfg(unix)]
        {
            let parent_dir = match self.path.parent() {
                Some(p) if !p.as_os_str().is_empty() => p,
                _ => Path::new("."),
            };
            if let Ok(dir) = File::open(parent_dir) {
                let _ = dir.sync_all();
            }
        }

        let reopened = OpenOptions::new()
            .read(true)
            .append(true)
            .open(&self.path)?;
        self.file = reopened;
        self.entries = new_entries;
        self.counts_by_did = new_counts;
        Ok(pruned)
    }
}

#[derive(Clone, Debug)]
struct AttemptWindow {
    failures: u32,
    in_flight: u32,
    window_started: Instant,
    locked_until: Option<Instant>,
}

impl AttemptWindow {
    fn is_expired(&self, now: Instant, lockout: Duration) -> bool {
        if self.in_flight > 0 {
            return false;
        }
        match self.locked_until {
            Some(until) => now >= until,
            None => now.duration_since(self.window_started) >= lockout,
        }
    }
}

struct RateLimiter {
    max_bad_attempts: u32,
    lockout: Duration,
    max_entries: usize,
    by_did: HashMap<String, AttemptWindow>,
    by_ip: HashMap<String, AttemptWindow>,
}

impl RateLimiter {
    fn new(max_bad_attempts: u32, lockout: Duration, max_entries: usize) -> Self {
        Self {
            max_bad_attempts: max_bad_attempts.max(1),
            lockout,
            max_entries: max_entries.max(1),
            by_did: HashMap::new(),
            by_ip: HashMap::new(),
        }
    }

    fn check_key_for_reserve(
        map: &mut HashMap<String, AttemptWindow>,
        key: &str,
        max_bad_attempts: u32,
        now: Instant,
        lockout: Duration,
    ) -> Option<u64> {
        let mut remove = false;
        let mut rejected = None;
        if let Some(entry) = map.get_mut(key) {
            if let Some(until) = entry.locked_until {
                if now < until {
                    return Some((until - now).as_secs().max(1));
                }
                if entry.in_flight == 0 {
                    remove = true;
                } else {
                    entry.failures = 0;
                    entry.window_started = now;
                    entry.locked_until = None;
                }
            } else if now.duration_since(entry.window_started) >= lockout {
                if entry.in_flight == 0 {
                    remove = true;
                } else {
                    entry.failures = 0;
                    entry.window_started = now;
                }
            }
            if !remove && entry.failures.saturating_add(entry.in_flight) >= max_bad_attempts {
                let remaining = lockout.saturating_sub(now.duration_since(entry.window_started));
                rejected = Some(remaining.as_secs().max(1));
            }
        }
        if remove {
            map.remove(key);
        }
        rejected
    }

    fn ensure_capacity(
        map: &mut HashMap<String, AttemptWindow>,
        key: &str,
        max_entries: usize,
        now: Instant,
        lockout: Duration,
    ) {
        if map.contains_key(key) || map.len() < max_entries {
            return;
        }
        map.retain(|_, entry| !entry.is_expired(now, lockout));
        while map.len() >= max_entries {
            // Prefer evicting the oldest inactive (unlocked, no in-flight) window first.
            let victim = map
                .iter()
                .filter(|(_, entry)| entry.in_flight == 0 && entry.locked_until.is_none())
                .min_by_key(|(_, entry)| entry.window_started)
                .map(|(k, _)| k.clone())
                // If every idle slot holds an active lockout, evict the soonest to expire.
                .or_else(|| {
                    map.iter()
                        .filter(|(_, entry)| entry.in_flight == 0)
                        .min_by_key(|(_, entry)| entry.locked_until.unwrap_or(entry.window_started))
                        .map(|(k, _)| k.clone())
                });
            match victim {
                Some(k) => {
                    map.remove(&k);
                }
                None => break,
            }
        }
    }

    fn reserve(&mut self, did: &str, ip: Option<&str>) -> core::result::Result<(), u64> {
        self.reserve_at(did, ip, Instant::now())
    }

    fn reserve_at(
        &mut self,
        did: &str,
        ip: Option<&str>,
        now: Instant,
    ) -> core::result::Result<(), u64> {
        if let Some(secs) = Self::check_key_for_reserve(
            &mut self.by_did,
            did,
            self.max_bad_attempts,
            now,
            self.lockout,
        ) {
            return Err(secs);
        }
        if let Some(ip) = ip
            && let Some(secs) = Self::check_key_for_reserve(
                &mut self.by_ip,
                ip,
                self.max_bad_attempts,
                now,
                self.lockout,
            )
        {
            return Err(secs);
        }
        Self::reserve_in_map(&mut self.by_did, did, self.lockout, self.max_entries, now);
        if let Some(ip) = ip {
            Self::reserve_in_map(&mut self.by_ip, ip, self.lockout, self.max_entries, now);
        }
        Ok(())
    }

    fn reserve_in_map(
        map: &mut HashMap<String, AttemptWindow>,
        key: &str,
        lockout: Duration,
        max_entries: usize,
        now: Instant,
    ) {
        Self::ensure_capacity(map, key, max_entries, now, lockout);
        let entry = map.entry(key.to_owned()).or_insert_with(|| AttemptWindow {
            failures: 0,
            in_flight: 0,
            window_started: now,
            locked_until: None,
        });
        entry.in_flight = entry.in_flight.saturating_add(1);
    }

    fn commit_bad_attempt(&mut self, did: &str, ip: Option<&str>) {
        self.commit_bad_attempt_at(did, ip, Instant::now());
    }

    fn commit_bad_attempt_at(&mut self, did: &str, ip: Option<&str>, now: Instant) {
        Self::commit_in_map(
            &mut self.by_did,
            did,
            self.max_bad_attempts,
            self.lockout,
            self.max_entries,
            now,
        );
        if let Some(ip) = ip {
            Self::commit_in_map(
                &mut self.by_ip,
                ip,
                self.max_bad_attempts,
                self.lockout,
                self.max_entries,
                now,
            );
        }
    }

    fn commit_in_map(
        map: &mut HashMap<String, AttemptWindow>,
        key: &str,
        max_bad_attempts: u32,
        lockout: Duration,
        max_entries: usize,
        now: Instant,
    ) {
        Self::ensure_capacity(map, key, max_entries, now, lockout);
        let entry = map.entry(key.to_owned()).or_insert_with(|| AttemptWindow {
            failures: 0,
            in_flight: 0,
            window_started: now,
            locked_until: None,
        });
        entry.in_flight = entry.in_flight.saturating_sub(1);
        if now.duration_since(entry.window_started) >= lockout {
            entry.failures = 0;
            entry.window_started = now;
            entry.locked_until = None;
        }
        entry.failures = entry.failures.saturating_add(1);
        if entry.failures >= max_bad_attempts {
            entry.locked_until = Some(now + lockout);
        }
    }

    fn release_reservation(&mut self, did: &str, ip: Option<&str>) {
        Self::release_in_map(&mut self.by_did, did);
        if let Some(ip) = ip {
            Self::release_in_map(&mut self.by_ip, ip);
        }
    }

    fn release_in_map(map: &mut HashMap<String, AttemptWindow>, key: &str) {
        let should_remove = if let Some(entry) = map.get_mut(key) {
            entry.in_flight = entry.in_flight.saturating_sub(1);
            entry.in_flight == 0 && entry.failures == 0 && entry.locked_until.is_none()
        } else {
            false
        };
        if should_remove {
            map.remove(key);
        }
    }

    fn release_and_clear_did(&mut self, did: &str, ip: Option<&str>) {
        if let Some(ip) = ip {
            Self::release_in_map(&mut self.by_ip, ip);
        }
        let should_remove = if let Some(entry) = self.by_did.get_mut(did) {
            entry.in_flight = entry.in_flight.saturating_sub(1);
            entry.failures = 0;
            entry.locked_until = None;
            entry.window_started = Instant::now();
            entry.in_flight == 0
        } else {
            false
        };
        if should_remove {
            self.by_did.remove(did);
        }
    }

    #[cfg(test)]
    fn check_allowed_at(
        &mut self,
        did: &str,
        ip: Option<&str>,
        now: Instant,
    ) -> core::result::Result<(), u64> {
        if let Some(secs) = Self::check_key_for_reserve(
            &mut self.by_did,
            did,
            self.max_bad_attempts,
            now,
            self.lockout,
        ) {
            return Err(secs);
        }
        if let Some(ip) = ip
            && let Some(secs) = Self::check_key_for_reserve(
                &mut self.by_ip,
                ip,
                self.max_bad_attempts,
                now,
                self.lockout,
            )
        {
            return Err(secs);
        }
        Ok(())
    }

    #[cfg(test)]
    fn record_bad_attempt_at(&mut self, did: &str, ip: Option<&str>, now: Instant) {
        self.commit_bad_attempt_at(did, ip, now);
    }
}

/// Drop guard holding an in-flight `RateLimiter` reservation for one `get_recovery_share` call.
///
/// Guarantees that panicked, cancelled, or erroring futures release their tentative slot so
/// legitimate callers are not locked out, while never holding `state.limiter` across `.await`.
struct AttemptReservation {
    state: Arc<RecoveryState>,
    did: String,
    ip: Option<String>,
    active: bool,
}

impl AttemptReservation {
    fn reserve(state: Arc<RecoveryState>, did: String, ip: Option<String>) -> Result<Self> {
        {
            let mut limiter = state
                .limiter
                .lock()
                .map_err(|_| RecoveryError::internal())?;
            if let Err(retry_after) = limiter.reserve(&did, ip.as_deref()) {
                return Err(RecoveryError::rate_limited(retry_after));
            }
        }
        Ok(Self {
            state,
            did,
            ip,
            active: true,
        })
    }

    fn commit_failure(mut self) -> Result<()> {
        if self.active {
            self.active = false;
            let mut limiter = self
                .state
                .limiter
                .lock()
                .map_err(|_| RecoveryError::internal())?;
            limiter.commit_bad_attempt(&self.did, self.ip.as_deref());
        }
        Ok(())
    }

    fn complete_success(mut self) -> Result<()> {
        if self.active {
            self.active = false;
            let mut limiter = self
                .state
                .limiter
                .lock()
                .map_err(|_| RecoveryError::internal())?;
            limiter.release_and_clear_did(&self.did, self.ip.as_deref());
        }
        Ok(())
    }
}

impl Drop for AttemptReservation {
    fn drop(&mut self) {
        if self.active {
            self.active = false;
            if let Ok(mut limiter) = self.state.limiter.lock() {
                limiter.release_reservation(&self.did, self.ip.as_deref());
            }
        }
    }
}

pub struct RecoveryConfig {
    pub service_did: String,
    /// Optional explicit `https://` public endpoint override when different from the `did:web` origin.
    pub service_endpoint: Option<String>,
    pub db_path: Option<PathBuf>,
    pub tombstone_path: PathBuf,
    /// 32-byte Ed25519 signing seed, zeroized in memory after constructing the signing key.
    pub ed_signing_seed: Zeroizing<[u8; 32]>,
    /// 32-byte X25519 KEM static secret, zeroized in memory after constructing the KEM secret.
    pub kem_secret: Zeroizing<[u8; 32]>,
    /// When `true`, scrubs and drops any legacy `recovery_config` plaintext key rows and vacuums the DB.
    pub scrub_legacy_keys: bool,
    pub kek_id: String,
    pub kek_bytes: Zeroizing<Vec<u8>>,
    pub max_bad_attempts: u32,
    pub lockout_secs: u64,
    /// Maximum number of entries retained in each `RateLimiter` map (`by_did`, `by_ip`).
    pub rate_limiter_max_entries: usize,
    /// Trusted reverse-proxy IPs or CIDR ranges permitted to supply `X-Forwarded-For`.
    pub trusted_proxies: Vec<IpCidr>,
    /// Maximum number of tombstones permitted for a single DID.
    pub max_tombstones_per_did: usize,
    /// Global ceiling on total tombstones stored across all DIDs.
    pub max_tombstones_total: usize,
    /// Deployment SQLite backup retention window in seconds.
    pub backup_retention_secs: u64,
    /// Tombstone retention window in seconds; must be strictly greater than `backup_retention_secs`.
    pub tombstone_retention_secs: u64,
    /// Finds the signing keys that prove which account is calling.
    pub key_resolver: Arc<dyn ServiceAuthKeyResolver>,
}

pub struct RecoveryState {
    service_did: String,
    ed_key_id: String,
    kem_key_id: String,
    ed_signing_key: SigningKey,
    kem_secret: X25519StaticSecret,
    service_endpoint: Mutex<String>,
    crypto: RecoveryCrypto,
    tombstones: Mutex<TombstoneJournal>,
    max_tombstones_per_did: usize,
    max_tombstones_total: usize,
    tombstone_retention: chrono::TimeDelta,
    db: db::DbPool,
    limiter: Mutex<RateLimiter>,
    trusted_proxies: Vec<IpCidr>,
    caller_auth: CallerAuth,
}

impl RecoveryState {
    pub fn open(config: RecoveryConfig) -> Result<Arc<Self>> {
        let RecoveryConfig {
            service_did,
            service_endpoint,
            db_path,
            tombstone_path,
            ed_signing_seed,
            kem_secret: kem_secret_bytes,
            scrub_legacy_keys,
            kek_id,
            kek_bytes,
            max_bad_attempts,
            lockout_secs,
            rate_limiter_max_entries,
            trusted_proxies,
            max_tombstones_per_did,
            max_tombstones_total,
            backup_retention_secs,
            tombstone_retention_secs,
            key_resolver,
        } = config;
        validate_did(&service_did, "service_did")?;
        if backup_retention_secs == 0 {
            return Err(RecoveryError::Config(
                "backup_retention_secs must be greater than 0".into(),
            ));
        }
        if tombstone_retention_secs <= backup_retention_secs {
            return Err(RecoveryError::Config(format!(
                "tombstone_retention_secs ({tombstone_retention_secs}) must be strictly greater than backup_retention_secs ({backup_retention_secs})"
            )));
        }
        let tombstone_retention = i64::try_from(tombstone_retention_secs)
            .ok()
            .and_then(chrono::TimeDelta::try_seconds)
            .ok_or_else(|| {
                RecoveryError::Config("tombstone_retention_secs out of supported range".into())
            })?;
        let resolved_endpoint =
            resolve_service_endpoint(&service_did, service_endpoint.as_deref())?;
        let crypto = RecoveryCrypto::new(kek_id, kek_bytes.to_vec())?;
        drop(kek_bytes);

        if let Some(path) = db_path.as_deref()
            && path != Path::new(":memory:")
        {
            prepare_sqlite_file(path)?;
            refuse_shares_without_journal(path, &tombstone_path)?;
        }
        let mut journal = TombstoneJournal::open(&tombstone_path, crypto.journal_key())?;

        let db = db::DbPool::open(db_path.as_deref(), |conn| {
            let legacy_table_exists: bool = conn.query_row(
                "SELECT EXISTS (SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'recovery_config')",
                [],
                |row| row.get(0),
            )?;
            if legacy_table_exists {
                let legacy_rows: i64 =
                    conn.query_row("SELECT COUNT(*) FROM recovery_config", [], |row| row.get(0))?;
                if legacy_rows > 0 {
                    if !scrub_legacy_keys {
                        return Err(RecoveryError::Config(
                            "legacy plaintext private keys found in recovery_config table; migrate keys to 0600 key files and restart with LABYRINTH_RECOVERY_SCRUB_LEGACY_KEYS=1 (or scrub_legacy_keys = true) to scrub legacy rows".into(),
                        ));
                    }
                    conn.execute_batch(
                        "PRAGMA secure_delete = ON;
                         DELETE FROM recovery_config;
                         DROP TABLE recovery_config;
                         VACUUM;
                         PRAGMA wal_checkpoint(TRUNCATE);",
                    )?;
                } else {
                    conn.execute_batch("DROP TABLE recovery_config;")?;
                }
            }

            conn.execute_batch(
                "CREATE TABLE IF NOT EXISTS recovery_shares (
                    did TEXT NOT NULL,
                    vdevice_id BLOB NOT NULL,
                    mechanism TEXT NOT NULL,
                    fetch_verifier BLOB NOT NULL,
                    kek_key_id TEXT NOT NULL,
                    nonce BLOB NOT NULL,
                    encrypted_share BLOB NOT NULL,
                    created_at TEXT NOT NULL,
                    last_fetched_at TEXT,
                    fetch_count INTEGER NOT NULL DEFAULT 0,
                    verify_count INTEGER NOT NULL DEFAULT 0,
                    last_verified_at TEXT,
                    PRIMARY KEY (did, vdevice_id)
                );",
            )?;

            // `CREATE TABLE IF NOT EXISTS` leaves an older table as it was, so add what it lacks.
            for (column, definition) in [
                ("verify_count", "INTEGER NOT NULL DEFAULT 0"),
                ("last_verified_at", "TEXT"),
            ] {
                let exists: bool = conn.query_row(
                    "SELECT EXISTS (SELECT 1 FROM pragma_table_info('recovery_shares') WHERE name = ?1)",
                    params![column],
                    |row| row.get(0),
                )?;
                if !exists {
                    conn.execute_batch(&format!(
                        "ALTER TABLE recovery_shares ADD COLUMN {column} {definition}"
                    ))?;
                }
            }

            // Replay every external tombstone onto SQLite in a single transaction BEFORE serving
            // any route.
            if !journal.entries.is_empty() {
                let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
                {
                    let mut stmt = tx.prepare_cached(
                        "DELETE FROM recovery_shares WHERE did = ?1 AND vdevice_id = ?2",
                    )?;
                    for (did, vid) in journal.entries.keys() {
                        stmt.execute(params![did, vid.as_slice()])?;
                    }
                }
                tx.commit()?;
            }

            // Fail startup if SQLite contains shares encrypted under a different KEK key_id.
            let bad_kek: Option<String> = conn
                .query_row(
                    "SELECT kek_key_id FROM recovery_shares WHERE kek_key_id <> ?1 LIMIT 1",
                    params![crypto.key_id()],
                    |row| row.get(0),
                )
                .optional()?;
            if let Some(other_id) = bad_kek {
                return Err(RecoveryError::Config(format!(
                    "database contains shares encrypted with mismatched kek_key_id '{other_id}'"
                )));
            }

            Ok(())
        })?;

        // After replaying all journal tombstones onto SQLite, safely compact any
        // tombstones that have aged past the configured retention window.
        let _ = journal.compact_older_than(Utc::now() - tombstone_retention)?;

        let ed_signing_key = SigningKey::from_bytes(&ed_signing_seed);
        let kem_secret = X25519StaticSecret::from(*kem_secret_bytes);
        drop(ed_signing_seed);
        drop(kem_secret_bytes);

        let ed_key_id = format!("{service_did}#labyrinth-recovery-1");
        let kem_key_id = format!("{service_did}#labyrinth_recovery_kem");

        Ok(Arc::new(Self {
            caller_auth: CallerAuth::new(&service_did, SERVICE_ID, key_resolver),
            service_did,
            ed_key_id,
            kem_key_id,
            ed_signing_key,
            kem_secret,
            service_endpoint: Mutex::new(resolved_endpoint),
            crypto,
            tombstones: Mutex::new(journal),
            max_tombstones_per_did,
            max_tombstones_total,
            tombstone_retention,
            db,
            limiter: Mutex::new(RateLimiter::new(
                max_bad_attempts,
                Duration::from_secs(lockout_secs.max(1)),
                rate_limiter_max_entries,
            )),
            trusted_proxies,
        }))
    }

    /// Compact expired tombstones older than the configured retention window relative to `Utc::now()`.
    /// Returns the number of pruned tombstone entries.
    pub fn compact_tombstones(&self) -> Result<usize> {
        self.compact_tombstones_at(Utc::now())
    }

    /// Compact expired tombstones older than the configured retention window relative to `now`.
    /// Returns the number of pruned tombstone entries.
    pub fn compact_tombstones_at(&self, now: chrono::DateTime<Utc>) -> Result<usize> {
        let mut tombstones = self
            .tombstones
            .lock()
            .map_err(|_| RecoveryError::internal())?;
        tombstones.compact_older_than(now - self.tombstone_retention)
    }

    pub fn service_did(&self) -> &str {
        &self.service_did
    }

    pub fn kem_public_key(&self) -> [u8; 32] {
        X25519PublicKey::from(&self.kem_secret).to_bytes()
    }

    pub fn ed_verifying_key(&self) -> ed25519_dalek::VerifyingKey {
        self.ed_signing_key.verifying_key()
    }

    pub fn set_service_endpoint(&self, url: impl Into<String>) -> Result<()> {
        let validated = validate_https_endpoint(&url.into())?;
        *self.service_endpoint.lock().expect("endpoint lock") = validated;
        Ok(())
    }

    fn set_ephemeral_service_endpoint(&self, url: String) {
        *self.service_endpoint.lock().expect("endpoint lock") = url;
    }
}

/// Running ephemeral or configured `labyrinth-recovery` HTTP server.
pub struct RecoveryServer {
    addr: SocketAddr,
    base_url: String,
    state: Arc<RecoveryState>,
    shutdown_tx: Option<oneshot::Sender<()>>,
    task: Option<tokio::task::JoinHandle<()>>,
}

fn ephemeral_kek_for_did(service_did: &str) -> Zeroizing<Vec<u8>> {
    let mut h = Sha256::new();
    h.update(b"catbird.labyrinth-recovery.ephemeral-kek.v1\0");
    h.update(service_did.as_bytes());
    Zeroizing::new(h.finalize().to_vec())
}

impl RecoveryServer {
    /// Start an ephemeral loopback `labyrinth-recovery` HTTP server on `127.0.0.1:0`.
    pub async fn start_ephemeral(
        service_did: impl Into<String>,
        db_path_or_mem: Option<&Path>,
        tombstone_path: impl AsRef<Path>,
        key_resolver: Arc<dyn ServiceAuthKeyResolver>,
    ) -> Result<Self> {
        let service_did = service_did.into();
        let kek = ephemeral_kek_for_did(&service_did);
        Self::start_ephemeral_with_kek(
            service_did,
            db_path_or_mem,
            tombstone_path,
            "ephemeral-kek-1",
            kek.to_vec(),
            key_resolver,
        )
        .await
    }

    /// Start an ephemeral loopback `labyrinth-recovery` server with an explicit KEK.
    pub async fn start_ephemeral_with_kek(
        service_did: impl Into<String>,
        db_path_or_mem: Option<&Path>,
        tombstone_path: impl AsRef<Path>,
        kek_id: impl Into<String>,
        kek_bytes: Vec<u8>,
        key_resolver: Arc<dyn ServiceAuthKeyResolver>,
    ) -> Result<Self> {
        let mut ed_signing_seed = Zeroizing::new([0u8; 32]);
        let mut kem_secret = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut *ed_signing_seed).expect("OS CSPRNG");
        getrandom::fill(&mut *kem_secret).expect("OS CSPRNG");
        let config = RecoveryConfig {
            service_did: service_did.into(),
            service_endpoint: None,
            db_path: db_path_or_mem.map(Path::to_path_buf),
            tombstone_path: tombstone_path.as_ref().to_path_buf(),
            ed_signing_seed,
            kem_secret,
            scrub_legacy_keys: false,
            kek_id: kek_id.into(),
            kek_bytes: Zeroizing::new(kek_bytes),
            max_bad_attempts: MAX_BAD_ATTEMPTS,
            lockout_secs: DEFAULT_LOCKOUT_SECS,
            rate_limiter_max_entries: DEFAULT_RATE_LIMITER_MAX_ENTRIES,
            trusted_proxies: Vec::new(),
            max_tombstones_per_did: DEFAULT_MAX_TOMBSTONES_PER_DID,
            max_tombstones_total: DEFAULT_MAX_TOMBSTONES_TOTAL,
            backup_retention_secs: DEFAULT_BACKUP_RETENTION_SECS,
            tombstone_retention_secs: DEFAULT_TOMBSTONE_RETENTION_SECS,
            key_resolver,
        };
        let state = RecoveryState::open(config)?;
        Self::serve_on_inner("127.0.0.1:0", state, true).await
    }

    /// Start a server bound to `bind_addr` with an already-initialized [`RecoveryState`].
    /// Preserves the configured HTTPS `service_endpoint` on `state`.
    pub async fn serve_on(bind_addr: &str, state: Arc<RecoveryState>) -> Result<Self> {
        let current_endpoint = state
            .service_endpoint
            .lock()
            .expect("endpoint lock")
            .clone();
        validate_https_endpoint(&current_endpoint)?;
        Self::serve_on_inner(bind_addr, state, false).await
    }

    async fn serve_on_inner(
        bind_addr: &str,
        state: Arc<RecoveryState>,
        advertise_loopback_endpoint: bool,
    ) -> Result<Self> {
        let listener = tokio::net::TcpListener::bind(bind_addr).await?;
        let addr = listener.local_addr()?;
        let base_url = format!("http://{addr}");
        if advertise_loopback_endpoint {
            state.set_ephemeral_service_endpoint(base_url.clone());
        }
        let app = router(Arc::clone(&state));
        let (tx, rx) = oneshot::channel::<()>();
        let task = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .with_graceful_shutdown(async {
                let _ = rx.await;
            })
            .await;
        });
        Ok(Self {
            addr,
            base_url,
            state,
            shutdown_tx: Some(tx),
            task: Some(task),
        })
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    pub fn service_did(&self) -> &str {
        self.state.service_did()
    }

    pub fn kem_public_key(&self) -> [u8; 32] {
        self.state.kem_public_key()
    }

    pub fn state(&self) -> &Arc<RecoveryState> {
        &self.state
    }

    pub async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
    }
}

impl Drop for RecoveryServer {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

pub fn router(state: Arc<RecoveryState>) -> Router {
    Router::new()
        .route("/health", get(health))
        .route("/.well-known/did.json", get(well_known_did))
        .route(
            "/xrpc/blue.catbird.partridge.getRecoveryShareCapabilities",
            get(get_capabilities),
        )
        .route(
            &format!("/xrpc/{PUT_RECOVERY_SHARE}"),
            post(put_recovery_share),
        )
        .route(
            &format!("/xrpc/{GET_RECOVERY_SHARE}"),
            post(get_recovery_share),
        )
        .route(
            &format!("/xrpc/{DELETE_RECOVERY_SHARE}"),
            post(delete_recovery_share),
        )
        .route(
            &format!("/xrpc/{LIST_RECOVERY_SHARES}"),
            get(list_recovery_shares),
        )
        .with_state(state)
}

fn now_rfc3339() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true)
}

/// A request may repeat its account DID, but only the verified caller's own.
fn require_own_account(caller: &str, stated: Option<&str>) -> Result<()> {
    match stated {
        Some(stated) if stated != caller => Err(RecoveryError::forbidden(
            "the stated account is not the authenticated caller",
        )),
        _ => Ok(()),
    }
}

fn is_trusted_proxy(ip: IpAddr, trusted_proxies: &[IpCidr]) -> bool {
    trusted_proxies.iter().any(|cidr| cidr.contains(ip))
}

/// Resolves the rate-limiting client IP for a request.
///
/// - Inspects `X-Forwarded-For` ONLY when the peer `SocketAddr` belongs to `trusted_proxies`,
///   walking headers and comma-separated hops from right to left and returning the rightmost
///   valid untrusted IP.
/// - Returns `400 InvalidRequest` when `peer` is a trusted proxy and either a rightmost hop is
///   malformed/non-UTF-8 or no valid untrusted IP is present (never falling back to the trusted
///   proxy peer IP or silently disabling per-IP limiting).
/// - Returns `Ok(None)` (skipping per-IP lockout while retaining per-DID lockout) when:
///   - `peer` is absent (in-process router tests), or
///   - `peer` is a loopback address outside `trusted_proxies`.
/// - For non-loopback peers outside `trusted_proxies`, ignores `X-Forwarded-For` and
///   returns the peer's canonical IP.
fn client_ip(
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: &HeaderMap,
    trusted_proxies: &[IpCidr],
) -> Result<Option<String>> {
    let Some(Extension(ConnectInfo(addr))) = peer else {
        return Ok(None);
    };
    let peer_ip = addr.ip().to_canonical();
    if is_trusted_proxy(peer_ip, trusted_proxies) {
        let header_values: Vec<&HeaderValue> = headers.get_all("x-forwarded-for").iter().collect();
        for header_val in header_values.into_iter().rev() {
            for raw_hop in header_val.as_bytes().rsplit(|&b| b == b',') {
                let trimmed = raw_hop.trim_ascii();
                if trimmed.is_empty() {
                    continue;
                }
                let Ok(hop_str) = std::str::from_utf8(trimmed) else {
                    return Err(RecoveryError::invalid("malformed X-Forwarded-For header"));
                };
                let Ok(hop_ip) = hop_str.parse::<IpAddr>() else {
                    return Err(RecoveryError::invalid("malformed X-Forwarded-For header"));
                };
                let canonical = hop_ip.to_canonical();
                if !is_trusted_proxy(canonical, trusted_proxies) {
                    return Ok(Some(canonical.to_string()));
                }
            }
        }
        return Err(RecoveryError::invalid(
            "missing untrusted client IP in X-Forwarded-For header",
        ));
    }
    if peer_ip.is_loopback() {
        return Ok(None);
    }
    Ok(Some(peer_ip.to_string()))
}

/// `GET /health`: 200 while stored data can be read, 503 otherwise.
///
/// The probe reads a table, because SQLite answers a bare `SELECT 1` without touching the file.
async fn health(State(state): State<Arc<RecoveryState>>) -> Response {
    let probe = state
        .db
        .read(|conn| {
            Ok(
                conn.query_row("SELECT EXISTS (SELECT 1 FROM recovery_shares)", [], |row| {
                    row.get::<_, bool>(0)
                })?,
            )
        })
        .await;
    match probe {
        Ok(_) => Json(json!({ "status": "ok" })).into_response(),
        Err(error) => {
            tracing::error!(%error, "health check failed");
            (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(json!({ "status": "unavailable" })),
            )
                .into_response()
        }
    }
}

async fn well_known_did(State(state): State<Arc<RecoveryState>>) -> Json<Value> {
    let mut ed_mk = Vec::with_capacity(34);
    ed_mk.extend_from_slice(&[0xed, 0x01]);
    ed_mk.extend_from_slice(state.ed_verifying_key().as_bytes());
    let ed_multibase = multibase::encode(multibase::Base::Base58Btc, ed_mk);

    let mut x_mk = Vec::with_capacity(34);
    x_mk.extend_from_slice(&[0xec, 0x01]);
    x_mk.extend_from_slice(&state.kem_public_key());
    let x_multibase = multibase::encode(multibase::Base::Base58Btc, x_mk);

    let endpoint = state
        .service_endpoint
        .lock()
        .expect("endpoint lock")
        .clone();
    Json(json!({
        "@context": ["https://www.w3.org/ns/did/v1"],
        "id": state.service_did,
        "verificationMethod": [
            {
                "id": state.ed_key_id,
                "type": "Multikey",
                "controller": state.service_did,
                "publicKeyMultibase": ed_multibase,
            },
            {
                "id": state.kem_key_id,
                "type": "Multikey",
                "controller": state.service_did,
                "publicKeyMultibase": x_multibase,
            }
        ],
        "assertionMethod": [state.ed_key_id],
        "keyAgreement": [state.kem_key_id],
        "service": [{
            "id": format!("#{SERVICE_ID}"),
            "type": "LabyrinthRecovery",
            "serviceEndpoint": endpoint,
        }]
    }))
}

async fn get_capabilities(State(state): State<Arc<RecoveryState>>) -> Json<Value> {
    Json(json!({
        "supported": true,
        "version": TRANSIT_PROTOCOL_VERSION,
        "hpkeSuite": HPKE_SUITE,
        "keyId": state.crypto.key_id(),
    }))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PutShareIn {
    #[serde(default)]
    did: Option<String>,
    vdevice_id: AtBytes,
    share: AtBytes,
    fetch_verifier: AtBytes,
    mechanism: String,
}

async fn put_recovery_share(
    State(state): State<Arc<RecoveryState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<Value>> {
    let did = state
        .caller_auth
        .verify(&headers, PUT_RECOVERY_SHARE)
        .await?;
    let input: PutShareIn =
        serde_json::from_slice(&body).map_err(|e| RecoveryError::invalid(e.to_string()))?;
    require_own_account(&did, input.did.as_deref())?;
    let vid = fixed::<16>(&input.vdevice_id.0, "vdeviceId")?;
    let share = Zeroizing::new(fixed::<32>(&input.share.0, "share")?);
    let verifier = fixed::<32>(&input.fetch_verifier.0, "fetchVerifier")?;
    if !matches!(input.mechanism.as_str(), "code" | "passkey") {
        return Err(RecoveryError::invalid("mechanism must be code or passkey"));
    }

    refuse_tombstoned(&state, &did, &vid)?;

    let state_for_write = Arc::clone(&state);
    let mechanism = input.mechanism;
    let created_at = state
        .db
        .write(move |conn| {
            store_share_with_conn(
                &state_for_write,
                conn,
                &did,
                &vid,
                &share,
                &verifier,
                &mechanism,
            )
        })
        .await?;
    Ok(Json(json!({
        "vdeviceId": AtBytes(vid.to_vec()),
        "createdAt": created_at,
    })))
}

fn check_tombstone_quota(
    tombstones: &TombstoneJournal,
    did: &str,
    live_for_did: usize,
    live_total: usize,
    max_per_did: usize,
    max_total: usize,
) -> Result<()> {
    if tombstones.count_for_did(did).saturating_add(live_for_did) >= max_per_did {
        return Err(RecoveryError::quota_exceeded(
            "RecoveryTombstoneLimitReached",
            "maximum deleted recovery shares per account reached",
        ));
    }
    if tombstones.total_count().saturating_add(live_total) >= max_total {
        return Err(RecoveryError::quota_exceeded(
            "RecoveryTombstoneLimitReached",
            "custodian tombstone capacity reached",
        ));
    }
    Ok(())
}

fn refuse_tombstoned(state: &RecoveryState, did: &str, vid: &[u8; 16]) -> Result<()> {
    let tombstones = state
        .tombstones
        .lock()
        .map_err(|_| RecoveryError::internal())?;
    if tombstones.contains(did, vid) {
        return Err(RecoveryError::conflict(
            "RecoveryShareConflict",
            "recovery share was deleted",
        ));
    }
    Ok(())
}

/// Encrypts and inserts one share on the supplied writer connection, returning its creation time.
/// Storing the same share again returns the original time.
fn store_share_with_conn(
    state: &RecoveryState,
    conn: &mut Connection,
    did: &str,
    vid: &[u8; 16],
    share: &[u8; 32],
    verifier: &[u8; 32],
    mechanism: &str,
) -> Result<String> {
    let (kek_id, nonce, ciphertext) = state.crypto.encrypt_share(did, vid, share)?;
    let now = now_rfc3339();

    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    // A delete may have finished since the caller's early check. Because deletes write and fsync
    // their tombstone before executing SQLite DELETE, checking tombstones inside the immediate
    // transaction prevents resurrecting a deleted share.
    refuse_tombstoned(state, did, vid)?;
    struct ExistingShareRow {
        verifier: Vec<u8>,
        ciphertext: Vec<u8>,
        kek_key_id: String,
        nonce: Vec<u8>,
        mechanism: String,
        created_at: String,
    }
    let existing: Option<ExistingShareRow> = tx
        .query_row(
            "SELECT fetch_verifier, encrypted_share, kek_key_id, nonce, mechanism, created_at
             FROM recovery_shares WHERE did = ?1 AND vdevice_id = ?2",
            params![did, vid.as_slice()],
            |row| {
                Ok(ExistingShareRow {
                    verifier: row.get(0)?,
                    ciphertext: row.get(1)?,
                    kek_key_id: row.get(2)?,
                    nonce: row.get(3)?,
                    mechanism: row.get(4)?,
                    created_at: row.get(5)?,
                })
            },
        )
        .optional()?;
    if let Some(ex) = existing {
        let ex_share =
            state
                .crypto
                .decrypt_share(did, vid, &ex.kek_key_id, &ex.nonce, &ex.ciphertext)?;
        let same_verifier = bool::from(ex.verifier.as_slice().ct_eq(verifier));
        let same_share = bool::from(ex_share.as_slice().ct_eq(&share[..]));
        if same_verifier && same_share && ex.mechanism == mechanism {
            tx.commit()?;
            return Ok(ex.created_at);
        }
        return Err(RecoveryError::conflict(
            "RecoveryShareConflict",
            "a different recovery share is already stored for this vdeviceId",
        ));
    }

    let count: i64 = tx.query_row(
        "SELECT COUNT(*) FROM recovery_shares WHERE did = ?1",
        params![did],
        |row| row.get(0),
    )?;
    if count as usize >= MAX_SHARES_PER_DID {
        return Err(RecoveryError::quota_exceeded(
            "RecoveryShareLimitReached",
            "maximum live recovery shares per account reached",
        ));
    }
    let total_live: i64 =
        tx.query_row("SELECT COUNT(*) FROM recovery_shares", [], |row| row.get(0))?;
    {
        let mut tombstones = state
            .tombstones
            .lock()
            .map_err(|_| RecoveryError::internal())?;
        if let Err(quota_err) = check_tombstone_quota(
            &tombstones,
            did,
            count as usize,
            total_live as usize,
            state.max_tombstones_per_did,
            state.max_tombstones_total,
        ) {
            // Reclaim expired tombstones older than the retention window before rejecting.
            let pruned = tombstones.compact_older_than(Utc::now() - state.tombstone_retention)?;
            if pruned > 0 {
                check_tombstone_quota(
                    &tombstones,
                    did,
                    count as usize,
                    total_live as usize,
                    state.max_tombstones_per_did,
                    state.max_tombstones_total,
                )?;
            } else {
                return Err(quota_err);
            }
        }
    }

    tx.execute(
        "INSERT INTO recovery_shares
            (did, vdevice_id, mechanism, fetch_verifier, kek_key_id, nonce, encrypted_share, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            did,
            vid.as_slice(),
            mechanism,
            verifier.as_slice(),
            &kek_id,
            nonce.as_slice(),
            ciphertext.as_slice(),
            &now,
        ],
    )?;
    tx.commit()?;

    Ok(now)
}

#[cfg(test)]
fn store_share(
    state: &RecoveryState,
    did: &str,
    vid: &[u8; 16],
    share: &[u8; 32],
    verifier: &[u8; 32],
    mechanism: &str,
) -> Result<String> {
    let mut conn = state.db.writer_lock();
    store_share_with_conn(state, &mut conn, did, vid, share, verifier, mechanism)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct GetShareIn {
    #[serde(default)]
    did: Option<String>,
    vdevice_id: AtBytes,
    fetch_token: AtBytes,
    recipient_public_key: AtBytes,
    #[serde(default)]
    purpose: Option<String>,
}

async fn get_recovery_share(
    State(state): State<Arc<RecoveryState>>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<Value>> {
    let did = state
        .caller_auth
        .verify(&headers, GET_RECOVERY_SHARE)
        .await?;
    let input: GetShareIn =
        serde_json::from_slice(&body).map_err(|e| RecoveryError::invalid(e.to_string()))?;
    require_own_account(&did, input.did.as_deref())?;
    let vid = fixed::<16>(&input.vdevice_id.0, "vdeviceId")?;
    let token = Zeroizing::new(fixed::<32>(&input.fetch_token.0, "fetchToken")?);
    validate_recovery_recipient_public_key(&input.recipient_public_key.0)
        .map_err(|e| RecoveryError::invalid(format!("invalid recipientPublicKey: {e}")))?;
    let recipient_key = input.recipient_public_key.0;
    if input
        .purpose
        .as_deref()
        .is_some_and(|p| !matches!(p, "restore" | "verify"))
    {
        return Err(RecoveryError::invalid("purpose must be restore or verify"));
    }

    let ip = client_ip(peer, &headers, &state.trusted_proxies)?;
    let reservation = AttemptReservation::reserve(Arc::clone(&state), did.clone(), ip)?;

    {
        let tombstones = state
            .tombstones
            .lock()
            .map_err(|_| RecoveryError::internal())?;
        if tombstones.contains(&did, &vid) {
            return Err(RecoveryError::unavailable());
        }
    }

    struct StoredShareRow {
        verifier: Vec<u8>,
        kek_key_id: String,
        nonce: Vec<u8>,
        ciphertext: Vec<u8>,
    }
    let did_for_read = did.clone();
    let row: Option<StoredShareRow> = state
        .db
        .read(move |conn| {
            conn.query_row(
                "SELECT fetch_verifier, kek_key_id, nonce, encrypted_share
                 FROM recovery_shares WHERE did = ?1 AND vdevice_id = ?2",
                params![&did_for_read, vid.as_slice()],
                |row| {
                    Ok(StoredShareRow {
                        verifier: row.get(0)?,
                        kek_key_id: row.get(1)?,
                        nonce: row.get(2)?,
                        ciphertext: row.get(3)?,
                    })
                },
            )
            .optional()
            .map_err(Into::into)
        })
        .await?;
    let supplied = fetch_verifier(&did, &vid, &token);
    let matched = row
        .as_ref()
        .is_some_and(|r| verifier_matches(&r.verifier, &supplied));
    if !matched {
        reservation.commit_failure()?;
        return Err(RecoveryError::unavailable());
    }

    // Run AES-GCM decryption and hybrid PQ HPKE sealing off the SQLite lock in spawn_blocking.
    let matched_row = row.expect("matched row");
    let state_for_crypto = Arc::clone(&state);
    let did_for_crypto = did.clone();
    let (enc, sealed) = tokio::task::spawn_blocking(move || {
        let share = state_for_crypto.crypto.decrypt_share(
            &did_for_crypto,
            &vid,
            &matched_row.kek_key_id,
            &matched_row.nonce,
            &matched_row.ciphertext,
        )?;
        seal_to_ephemeral_key(&did_for_crypto, &vid, &recipient_key, &share)
    })
    .await
    .map_err(|_| RecoveryError::internal())??;

    // Update fetch/verify counters under a short immediate write transaction, re-checking
    // tombstones and row presence so a concurrent delete cannot be bypassed.
    let now = now_rfc3339();
    let is_verify = input.purpose.as_deref() == Some("verify");
    let state_for_write = Arc::clone(&state);
    let did_for_write = did.clone();
    state
        .db
        .write(move |conn| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            {
                let tombstones = state_for_write
                    .tombstones
                    .lock()
                    .map_err(|_| RecoveryError::internal())?;
                if tombstones.contains(&did_for_write, &vid) {
                    return Err(RecoveryError::unavailable());
                }
            }
            // Both purposes release the share, so both must show in the owner's list.
            let count_fetch = if is_verify {
                "UPDATE recovery_shares SET verify_count = verify_count + 1, last_verified_at = ?3
                 WHERE did = ?1 AND vdevice_id = ?2"
            } else {
                "UPDATE recovery_shares SET fetch_count = fetch_count + 1, last_fetched_at = ?3
                 WHERE did = ?1 AND vdevice_id = ?2"
            };
            let updated = tx.execute(count_fetch, params![&did_for_write, vid.as_slice(), &now])?;
            if updated == 0 {
                return Err(RecoveryError::unavailable());
            }
            tx.commit()?;
            Ok(())
        })
        .await?;

    // Re-check tombstone under lock before returning decrypted/sealed share.
    {
        let tombstones = state
            .tombstones
            .lock()
            .map_err(|_| RecoveryError::internal())?;
        if tombstones.contains(&did, &vid) {
            return Err(RecoveryError::unavailable());
        }
    }
    reservation.complete_success()?;

    Ok(Json(json!({
        "vdeviceId": AtBytes(vid.to_vec()),
        "enc": AtBytes(enc.to_vec()),
        "sealedShare": AtBytes(sealed.to_vec()),
    })))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct DeleteShareIn {
    #[serde(default)]
    did: Option<String>,
    vdevice_id: AtBytes,
}

async fn delete_recovery_share(
    State(state): State<Arc<RecoveryState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<Value>> {
    let did = state
        .caller_auth
        .verify(&headers, DELETE_RECOVERY_SHARE)
        .await?;
    let input: DeleteShareIn =
        serde_json::from_slice(&body).map_err(|e| RecoveryError::invalid(e.to_string()))?;
    require_own_account(&did, input.did.as_deref())?;
    let vid = fixed::<16>(&input.vdevice_id.0, "vdeviceId")?;

    // Check tombstone first (idempotent delete).
    {
        let tombstones = state
            .tombstones
            .lock()
            .map_err(|_| RecoveryError::internal())?;
        if let Some(deleted_at) = tombstones.get(&did, &vid) {
            return Ok(Json(json!({
                "vdeviceId": AtBytes(vid.to_vec()),
                "deletedAt": deleted_at,
            })));
        }
    }

    let did_for_read = did.clone();
    let exists: Option<i64> = state
        .db
        .read(move |conn| {
            conn.query_row(
                "SELECT 1 FROM recovery_shares WHERE did = ?1 AND vdevice_id = ?2",
                params![&did_for_read, vid.as_slice()],
                |row| row.get(0),
            )
            .optional()
            .map_err(Into::into)
        })
        .await?;
    if exists.is_none() {
        // Re-check tombstone in case a concurrent delete just completed.
        let tombstones = state
            .tombstones
            .lock()
            .map_err(|_| RecoveryError::internal())?;
        if let Some(deleted_at) = tombstones.get(&did, &vid) {
            return Ok(Json(json!({
                "vdeviceId": AtBytes(vid.to_vec()),
                "deletedAt": deleted_at,
            })));
        }
        return Err(RecoveryError::not_found(
            "RecoveryShareNotFound",
            "recovery share not found",
        ));
    }

    // Critical ordering: fsync external tombstone file inside spawn_blocking outside any SQLite
    // lock strictly BEFORE wiping SQLite ciphertext!
    let deleted_at = now_rfc3339();
    let state_for_fsync = Arc::clone(&state);
    let did_for_fsync = did.clone();
    let deleted_at = tokio::task::spawn_blocking(move || {
        let mut tombstones = state_for_fsync
            .tombstones
            .lock()
            .map_err(|_| RecoveryError::internal())?;
        if let Some(existing_deleted_at) = tombstones.get(&did_for_fsync, &vid) {
            return Ok(existing_deleted_at.to_owned());
        }
        tombstones.record_and_fsync(&did_for_fsync, &vid, &deleted_at)
    })
    .await
    .map_err(|_| RecoveryError::internal())??;

    let did_for_delete = did.clone();
    state
        .db
        .write(move |conn| {
            conn.execute(
                "DELETE FROM recovery_shares WHERE did = ?1 AND vdevice_id = ?2",
                params![&did_for_delete, vid.as_slice()],
            )?;
            Ok(())
        })
        .await?;

    Ok(Json(json!({
        "vdeviceId": AtBytes(vid.to_vec()),
        "deletedAt": deleted_at,
    })))
}

fn parse_query_params(raw: Option<&str>) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let Some(q) = raw else { return map };
    for pair in q.split('&').filter(|s| !s.is_empty()) {
        if let Some((k, v)) = pair.split_once('=') {
            map.insert(percent_decode(k), percent_decode(v));
        } else {
            map.insert(percent_decode(pair), String::new());
        }
    }
    map
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        if bytes[i] == b'+' {
            out.push(b' ');
        } else {
            out.push(bytes[i]);
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

async fn list_recovery_shares(
    State(state): State<Arc<RecoveryState>>,
    headers: HeaderMap,
    RawQuery(q): RawQuery,
) -> Result<Json<Value>> {
    let did = state
        .caller_auth
        .verify(&headers, LIST_RECOVERY_SHARES)
        .await?;
    let params_map = parse_query_params(q.as_deref());
    require_own_account(&did, params_map.get("did").map(String::as_str))?;
    let limit = params_map
        .get("limit")
        .map(|s| {
            s.parse::<usize>()
                .map_err(|_| RecoveryError::invalid("invalid limit"))
        })
        .transpose()?
        .unwrap_or(50)
        .clamp(1, 100);
    let cursor_vid: Option<Vec<u8>> = params_map
        .get("cursor")
        .map(|c| hex::decode(c.trim()).map_err(|_| RecoveryError::invalid("invalid cursor")))
        .transpose()?;

    struct ListShareRow {
        vid: Vec<u8>,
        mechanism: String,
        created_at: String,
        fetch_count: i64,
        last_fetched_at: Option<String>,
        verify_count: i64,
        last_verified_at: Option<String>,
    }
    let did_for_read = did.clone();
    let (rows, live_for_did, live_total): (Vec<ListShareRow>, i64, i64) = state
        .db
        .read(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT vdevice_id, mechanism, created_at, fetch_count, last_fetched_at,
                        verify_count, last_verified_at
                 FROM recovery_shares
                 WHERE did = ?1 AND (?2 IS NULL OR vdevice_id > ?2)
                 ORDER BY vdevice_id ASC
                 LIMIT ?3",
            )?;
            let rows = stmt
                .query_map(
                    params![&did_for_read, cursor_vid.as_deref(), (limit + 1) as i64],
                    |row| {
                        Ok(ListShareRow {
                            vid: row.get(0)?,
                            mechanism: row.get(1)?,
                            created_at: row.get(2)?,
                            fetch_count: row.get(3)?,
                            last_fetched_at: row.get(4)?,
                            verify_count: row.get(5)?,
                            last_verified_at: row.get(6)?,
                        })
                    },
                )?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            let live_for_did: i64 = conn.query_row(
                "SELECT COUNT(*) FROM recovery_shares WHERE did = ?1",
                params![&did_for_read],
                |row| row.get(0),
            )?;
            let live_total: i64 =
                conn.query_row("SELECT COUNT(*) FROM recovery_shares", [], |row| row.get(0))?;
            Ok((rows, live_for_did, live_total))
        })
        .await?;

    // Acquire tombstones only AFTER releasing the database connection so list never holds
    // tombstones while waiting for SQLite.
    let tombstones = state
        .tombstones
        .lock()
        .map_err(|_| RecoveryError::internal())?;

    let mut shares = Vec::new();
    let mut next_cursor: Option<String> = None;
    for row in rows {
        if let Ok(vid) = <[u8; 16]>::try_from(row.vid.as_slice())
            && tombstones.contains(&did, &vid)
        {
            continue;
        }
        if shares.len() == limit {
            next_cursor = shares
                .last()
                .and_then(|v: &Value| v.get("vdeviceId"))
                .and_then(|b| b.get("$bytes"))
                .and_then(|s| s.as_str())
                .and_then(|s| STANDARD_NO_PAD.decode(s).ok())
                .map(hex::encode);
            break;
        }
        let mut item = json!({
            "vdeviceId": AtBytes(row.vid),
            "mechanism": row.mechanism,
            "createdAt": row.created_at,
            "fetchCount": row.fetch_count,
            "verifyCount": row.verify_count,
        });
        if let Some(last) = row.last_fetched_at {
            item["lastFetchedAt"] = json!(last);
        }
        if let Some(last) = row.last_verified_at {
            item["lastVerifiedAt"] = json!(last);
        }
        shares.push(item);
    }

    let live_shares = live_for_did as usize;
    let remaining_live_shares = MAX_SHARES_PER_DID.saturating_sub(live_shares);
    let tombstones_for_did = tombstones.count_for_did(&did);
    let did_tombstone_headroom = state
        .max_tombstones_per_did
        .saturating_sub(tombstones_for_did.saturating_add(live_shares));
    let global_tombstone_headroom = state
        .max_tombstones_total
        .saturating_sub(tombstones.total_count().saturating_add(live_total as usize));
    let remaining_tombstones = did_tombstone_headroom.min(global_tombstone_headroom);

    let mut out = json!({
        "shares": shares,
        "quota": {
            "liveShares": live_shares,
            "maxLiveShares": MAX_SHARES_PER_DID,
            "remainingLiveShares": remaining_live_shares,
            "tombstones": tombstones_for_did,
            "maxTombstones": state.max_tombstones_per_did,
            "remainingTombstones": remaining_tombstones,
        },
    });
    if let Some(c) = next_cursor {
        out["cursor"] = json!(c);
    }
    Ok(Json(out))
}

#[cfg(test)]
mod caller_auth_tests;

#[cfg(test)]
mod tests {
    use super::caller_auth_tests::{Fixture, STORED_VID, VICTIM_DID};
    use super::*;
    use labyrinth_protocol::RecoveryTransitKeypair;
    use labyrinth_service_auth::test_support::TestCaller;

    const SERVICE_DID: &str = "did:web:recovery.catbird.blue";
    const ALICE_DID: &str = "did:plc:alicealicealicealicealic";

    #[tokio::test]
    async fn recovery_round_trip_hpke_tombstone_permanence_and_rate_limit() {
        let alice = TestCaller::new(ALICE_DID);
        let bearer = |nsid| alice.bearer(SERVICE_DID, nsid);
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("recovery.db");
        let backup_db_path = dir.path().join("recovery.backup.db");
        let tombstone_path = dir.path().join("tombstones.log");

        let server = RecoveryServer::start_ephemeral(
            SERVICE_DID,
            Some(&db_path),
            &tombstone_path,
            TestCaller::key_resolver(&[&alice]),
        )
        .await
        .unwrap();
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let base = server.base_url().to_owned();

        // 1. /.well-known/did.json + capabilities
        let did_doc: Value = client
            .get(format!("{base}/.well-known/did.json"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(did_doc["id"], SERVICE_DID);
        let caps: Value = client
            .get(format!(
                "{base}/xrpc/blue.catbird.partridge.getRecoveryShareCapabilities"
            ))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(caps["supported"], true);
        assert_eq!(caps["version"], 2);
        assert_eq!(caps["hpkeSuite"], HPKE_SUITE);

        // 2. putRecoveryShare + getRecoveryShare + hybrid-PQ unseal (Rule I16)
        let vid = [0x12u8; 16];
        let share = [0x99u8; 32];
        let token = [0x44u8; 32];
        let verifier = fetch_verifier(ALICE_DID, &vid, &token);

        let put_res = client
            .post(format!(
                "{base}/xrpc/blue.catbird.partridge.putRecoveryShare"
            ))
            .header("authorization", bearer(PUT_RECOVERY_SHARE))
            .json(&json!({
                "did": ALICE_DID,
                "vdeviceId": AtBytes(vid.to_vec()),
                "share": AtBytes(share.to_vec()),
                "fetchVerifier": AtBytes(verifier.to_vec()),
                "mechanism": "code",
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(put_res.status(), StatusCode::OK);

        // listRecoveryShares shows the stored share
        let list_res: Value = client
            .get(format!(
                "{base}/xrpc/blue.catbird.partridge.listRecoveryShares?did={ALICE_DID}"
            ))
            .header("authorization", bearer(LIST_RECOVERY_SHARES))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(list_res["shares"].as_array().unwrap().len(), 1);

        // Snapshot DB BEFORE deletion to simulate restoring an old SQL backup!
        drop(server.state().db.writer_lock());
        std::fs::copy(&db_path, &backup_db_path).unwrap();

        // getRecoveryShare & hybrid-PQ unseal
        let transit_kp = RecoveryTransitKeypair::generate().unwrap();
        let eph_pk = transit_kp.public_key_bytes();
        let get_res = client
            .post(format!(
                "{base}/xrpc/blue.catbird.partridge.getRecoveryShare"
            ))
            .header("authorization", bearer(GET_RECOVERY_SHARE))
            .json(&json!({
                "did": ALICE_DID,
                "vdeviceId": AtBytes(vid.to_vec()),
                "fetchToken": AtBytes(token.to_vec()),
                "recipientPublicKey": AtBytes(eph_pk.to_vec()),
                "purpose": "restore",
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(get_res.status(), StatusCode::OK);
        let get_body: Value = get_res.json().await.unwrap();
        let enc: AtBytes = serde_json::from_value(get_body["enc"].clone()).unwrap();
        let sealed: AtBytes = serde_json::from_value(get_body["sealedShare"].clone()).unwrap();
        let unsealed = transit_kp.open(ALICE_DID, &vid, &enc.0, &sealed.0).unwrap();
        assert_eq!(unsealed.as_slice(), &share);

        // 3. Delete share -> fsyncs external tombstone file BEFORE wiping SQLite
        let del_res = client
            .post(format!(
                "{base}/xrpc/blue.catbird.partridge.deleteRecoveryShare"
            ))
            .header("authorization", bearer(DELETE_RECOVERY_SHARE))
            .json(&json!({
                "did": ALICE_DID,
                "vdeviceId": AtBytes(vid.to_vec()),
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(del_res.status(), StatusCode::OK);

        // Re-putting a deleted share fails with 409 Conflict.
        let reput = client
            .post(format!(
                "{base}/xrpc/blue.catbird.partridge.putRecoveryShare"
            ))
            .header("authorization", bearer(PUT_RECOVERY_SHARE))
            .json(&json!({
                "did": ALICE_DID,
                "vdeviceId": AtBytes(vid.to_vec()),
                "share": AtBytes(share.to_vec()),
                "fetchVerifier": AtBytes(verifier.to_vec()),
                "mechanism": "code",
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(reput.status(), StatusCode::CONFLICT);

        server.shutdown().await;

        // 4. Restore old SQLite backup over db_path and restart!
        // Tombstone replay on startup MUST prevent the deleted share from resurrecting!
        std::fs::copy(&backup_db_path, &db_path).unwrap();
        let restarted = RecoveryServer::start_ephemeral(
            SERVICE_DID,
            Some(&db_path),
            &tombstone_path,
            TestCaller::key_resolver(&[&alice]),
        )
        .await
        .unwrap();
        let rbase = restarted.base_url().to_owned();

        let get_after_restore = client
            .post(format!(
                "{rbase}/xrpc/blue.catbird.partridge.getRecoveryShare"
            ))
            .header("authorization", bearer(GET_RECOVERY_SHARE))
            .json(&json!({
                "did": ALICE_DID,
                "vdeviceId": AtBytes(vid.to_vec()),
                "fetchToken": AtBytes(token.to_vec()),
                "recipientPublicKey": AtBytes(eph_pk.to_vec()),
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(get_after_restore.status(), StatusCode::NOT_FOUND);

        let list_after_restore: Value = client
            .get(format!(
                "{rbase}/xrpc/blue.catbird.partridge.listRecoveryShares?did={ALICE_DID}"
            ))
            .header("authorization", bearer(LIST_RECOVERY_SHARES))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(list_after_restore["shares"].as_array().unwrap().is_empty());

        // 5. Rate-limit lockout after MAX_BAD_ATTEMPTS wrong fetchVerifier probes
        let vid2 = [0x34u8; 16];
        let share2 = [0x77u8; 32];
        let good_token = [0x55u8; 32];
        let bad_token = [0x01u8; 32];
        let verifier2 = fetch_verifier(ALICE_DID, &vid2, &good_token);
        let put2 = client
            .post(format!(
                "{rbase}/xrpc/blue.catbird.partridge.putRecoveryShare"
            ))
            .header("authorization", bearer(PUT_RECOVERY_SHARE))
            .json(&json!({
                "did": ALICE_DID,
                "vdeviceId": AtBytes(vid2.to_vec()),
                "share": AtBytes(share2.to_vec()),
                "fetchVerifier": AtBytes(verifier2.to_vec()),
                "mechanism": "code",
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(put2.status(), StatusCode::OK);

        for _ in 0..MAX_BAD_ATTEMPTS {
            let bad = client
                .post(format!(
                    "{rbase}/xrpc/blue.catbird.partridge.getRecoveryShare"
                ))
                .header("authorization", bearer(GET_RECOVERY_SHARE))
                .json(&json!({
                    "did": ALICE_DID,
                    "vdeviceId": AtBytes(vid2.to_vec()),
                    "fetchToken": AtBytes(bad_token.to_vec()),
                    "recipientPublicKey": AtBytes(eph_pk.to_vec()),
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(bad.status(), StatusCode::NOT_FOUND);
        }

        // Next attempt (even with valid token!) is locked out with 429 RateLimited.
        let locked = client
            .post(format!(
                "{rbase}/xrpc/blue.catbird.partridge.getRecoveryShare"
            ))
            .header("authorization", bearer(GET_RECOVERY_SHARE))
            .json(&json!({
                "did": ALICE_DID,
                "vdeviceId": AtBytes(vid2.to_vec()),
                "fetchToken": AtBytes(good_token.to_vec()),
                "recipientPublicKey": AtBytes(eph_pk.to_vec()),
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(locked.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(locked.headers().contains_key(RETRY_AFTER));

        restarted.shutdown().await;
    }

    #[tokio::test]
    async fn put_after_tombstone_inside_lock_is_refused() {
        let fixture = Fixture::new().await;
        let vid = [0x34; 16];
        fixture
            .state
            .tombstones
            .lock()
            .unwrap()
            .record_and_fsync(VICTIM_DID, &vid, "2026-12-22T00:00:00.000Z")
            .unwrap();
        let before = fixture.snapshot();

        // Calling the insert step directly stands for a store that passed the early tombstone
        // check just before a delete of the same share wrote its tombstone.
        let stored = store_share(
            &fixture.state,
            VICTIM_DID,
            &vid,
            &[0x99; 32],
            &[0x11; 32],
            "code",
        );

        assert!(
            matches!(
                stored,
                Err(RecoveryError::Api {
                    status: StatusCode::CONFLICT,
                    code: "RecoveryShareConflict",
                    ..
                })
            ),
            "{stored:?}"
        );
        assert_eq!(fixture.snapshot(), before);
    }

    /// Every other route locks the database before the tombstones. A route that holds the
    /// tombstones while it waits for the database can deadlock with them.
    #[tokio::test(flavor = "multi_thread")]
    async fn list_does_not_hold_tombstones_while_waiting_for_the_database() {
        let fixture = Arc::new(Fixture::new().await);
        let headers = fixture.token(&fixture.victim, LIST_RECOVERY_SHARES);
        let database = fixture.state.db.writer_lock();
        let listing = std::thread::spawn({
            let fixture = Arc::clone(&fixture);
            move || {
                tokio::runtime::Runtime::new().unwrap().block_on(async {
                    fixture
                        .send(LIST_RECOVERY_SHARES, None, STORED_VID, &headers)
                        .await
                })
            }
        });
        std::thread::sleep(Duration::from_millis(300));
        let tombstones_free = fixture.state.tombstones.try_lock().is_ok();
        drop(database);
        assert_eq!(listing.join().unwrap().0, 200);
        assert!(tombstones_free);
    }

    #[tokio::test]
    async fn verify_fetch_is_counted_separately() {
        let fixture = Fixture::new().await;
        let share = fixture.listed_share().await;
        assert_eq!(share["verifyCount"], 0, "{share}");
        assert!(share.get("lastVerifiedAt").is_none(), "{share}");

        fixture.fetch_for("verify").await;
        fixture.fetch_for("verify").await;
        let share = fixture.listed_share().await;
        assert_eq!(share["verifyCount"], 2, "{share}");
        assert!(share["lastVerifiedAt"].is_string(), "{share}");
        assert_eq!(share["fetchCount"], 0, "{share}");
        assert!(share.get("lastFetchedAt").is_none(), "{share}");

        fixture.fetch_for("restore").await;
        let share = fixture.listed_share().await;
        assert_eq!(share["verifyCount"], 2, "{share}");
        assert_eq!(share["fetchCount"], 1, "{share}");
    }

    #[tokio::test]
    async fn a_database_from_before_verify_counting_is_upgraded_in_place() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("recovery.db");
        let old = Fixture::with_database(Some(&db_path), dir).await;
        old.state
            .db
            .writer_lock()
            .execute_batch(
                "ALTER TABLE recovery_shares DROP COLUMN verify_count;
                 ALTER TABLE recovery_shares DROP COLUMN last_verified_at;",
            )
            .unwrap();

        // Open twice: the upgrade must keep the share, and must not run again.
        let reopened = old.reopen(&db_path).reopen(&db_path);
        reopened.fetch_for("verify").await;
        assert_eq!(reopened.listed_share().await["verifyCount"], 1);
    }

    #[tokio::test]
    async fn recovery_pool_configures_wal_full_sync_busy_timeout_and_query_only() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("recovery-pragmas.db");
        let fixture = Fixture::with_database(Some(&db_path), dir).await;

        assert!(fixture.state.db.reader_count() >= 4);

        let (writer_mode, writer_sync, writer_timeout): (String, i64, i64) = {
            let conn = fixture.state.db.writer_lock();
            (
                conn.query_row("PRAGMA journal_mode", [], |r| r.get(0))
                    .unwrap(),
                conn.query_row("PRAGMA synchronous", [], |r| r.get(0))
                    .unwrap(),
                conn.query_row("PRAGMA busy_timeout", [], |r| r.get(0))
                    .unwrap(),
            )
        };
        assert_eq!(writer_mode.to_ascii_lowercase(), "wal");
        assert_eq!(writer_sync, 2); // FULL
        assert_eq!(writer_timeout, 5000);

        let (reader_mode, reader_timeout, query_only, write_rejected) = fixture
            .state
            .db
            .read(|conn| {
                let mode: String = conn.query_row("PRAGMA journal_mode", [], |r| r.get(0))?;
                let timeout: i64 = conn.query_row("PRAGMA busy_timeout", [], |r| r.get(0))?;
                let qo: i64 = conn.query_row("PRAGMA query_only", [], |r| r.get(0))?;
                let write_err = conn
                    .execute(
                        "DELETE FROM recovery_shares WHERE did = 'did:plc:nobody'",
                        [],
                    )
                    .is_err();
                Ok((mode, timeout, qo, write_err))
            })
            .await
            .unwrap();
        assert_eq!(reader_mode.to_ascii_lowercase(), "wal");
        assert_eq!(reader_timeout, 5000);
        assert_eq!(query_only, 1);
        assert!(write_rejected, "reader connection must enforce query_only");

        let mem_fixture = Fixture::new().await;
        assert_eq!(mem_fixture.state.db.reader_count(), 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn recovery_parallel_reads_complete_while_write_transaction_is_held_open() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("recovery-concurrent.db");
        let fixture = Arc::new(Fixture::with_database(Some(&db_path), dir).await);

        let (locked_tx, locked_rx) = std::sync::mpsc::channel::<()>();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let state_for_writer = Arc::clone(&fixture.state);
        let writer_thread = std::thread::spawn(move || {
            let conn = state_for_writer.db.writer_lock();
            conn.execute_batch("BEGIN IMMEDIATE").unwrap();
            locked_tx.send(()).unwrap();
            release_rx.recv().unwrap();
            conn.execute_batch("ROLLBACK").unwrap();
        });
        locked_rx.recv().unwrap();

        let mut handles = Vec::new();
        for _ in 0..8 {
            let fixture = Arc::clone(&fixture);
            handles.push(tokio::spawn(async move {
                let headers = fixture.token(&fixture.victim, LIST_RECOVERY_SHARES);
                let (status, body) = fixture
                    .send(LIST_RECOVERY_SHARES, None, STORED_VID, &headers)
                    .await;
                assert_eq!(status, 200, "{body}");
                assert_eq!(body["shares"].as_array().unwrap().len(), 1);
            }));
        }

        tokio::time::timeout(Duration::from_secs(3), async {
            for handle in handles {
                handle.await.unwrap();
            }
        })
        .await
        .expect("parallel reads should not block behind an open write transaction");

        release_tx.send(()).unwrap();
        writer_thread.join().unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn delete_fsyncs_tombstone_before_acquiring_sqlite_write_lock() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("recovery-tombstone-order.db");
        let tombstone_path = dir.path().join("tombstones.log");
        let fixture = Arc::new(Fixture::with_database(Some(&db_path), dir).await);
        let initial_tombstone_len = std::fs::read_to_string(&tombstone_path).unwrap().len();

        // Hold the SQLite writer connection inside an open BEGIN IMMEDIATE transaction on a
        // dedicated thread.
        let (locked_tx, locked_rx) = std::sync::mpsc::channel::<()>();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let state_for_writer = Arc::clone(&fixture.state);
        let writer_thread = std::thread::spawn(move || {
            let conn = state_for_writer.db.writer_lock();
            conn.execute_batch("BEGIN IMMEDIATE").unwrap();
            locked_tx.send(()).unwrap();
            release_rx.recv().unwrap();
            conn.execute_batch("ROLLBACK").unwrap();
        });
        locked_rx.recv().unwrap();

        // Trigger delete_recovery_share while the SQLite writer lock is held.
        let delete_headers = fixture.token(&fixture.victim, DELETE_RECOVERY_SHARE);
        let delete_task = tokio::spawn({
            let fixture = Arc::clone(&fixture);
            async move {
                fixture
                    .send(DELETE_RECOVERY_SHARE, None, STORED_VID, &delete_headers)
                    .await
            }
        });

        // The tombstone MUST be appended and fsynced to disk BEFORE delete_recovery_share can
        // acquire the SQLite write lock to execute DELETE.
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            let contents = std::fs::read_to_string(&tombstone_path).unwrap();
            if contents.len() > initial_tombstone_len && contents.contains(&hex::encode(STORED_VID))
            {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "tombstone was not fsynced before SQLite write lock release"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        // While the write lock is still held:
        // 1. The SQLite row has NOT been deleted yet (proving DELETE waited for the write lock).
        let row_still_in_sqlite: i64 = fixture
            .state
            .db
            .read(|conn| {
                conn.query_row(
                    "SELECT COUNT(*) FROM recovery_shares WHERE did = ?1 AND vdevice_id = ?2",
                    params![VICTIM_DID, STORED_VID.as_slice()],
                    |r| r.get(0),
                )
                .map_err(Into::into)
            })
            .await
            .unwrap();
        assert_eq!(row_still_in_sqlite, 1);

        // 2. Concurrent getRecoveryShare already sees the tombstone and returns 404.
        let get_headers = fixture.token(&fixture.victim, GET_RECOVERY_SHARE);
        let (get_status, _) = fixture
            .send(GET_RECOVERY_SHARE, None, STORED_VID, &get_headers)
            .await;
        assert_eq!(get_status, 404);

        // Release the SQLite writer lock; delete_recovery_share now finishes the SQLite DELETE.
        release_tx.send(()).unwrap();
        writer_thread.join().unwrap();

        let (del_status, del_body) = delete_task.await.unwrap();
        assert_eq!(del_status, 200, "{del_body}");

        let rows_after_delete: i64 = fixture
            .state
            .db
            .read(|conn| {
                conn.query_row(
                    "SELECT COUNT(*) FROM recovery_shares WHERE did = ?1 AND vdevice_id = ?2",
                    params![VICTIM_DID, STORED_VID.as_slice()],
                    |r| r.get(0),
                )
                .map_err(Into::into)
            })
            .await
            .unwrap();
        assert_eq!(rows_after_delete, 0);
    }

    #[tokio::test]
    async fn startup_tombstone_replay_deletes_multiple_rows_atomically() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("recovery-replay.db");
        let fixture = Fixture::with_database(Some(&db_path), dir).await;

        let vids = [[0xA1u8; 16], [0xA2u8; 16], [0xA3u8; 16]];
        for vid in vids {
            store_share(
                &fixture.state,
                VICTIM_DID,
                &vid,
                &[0x55; 32],
                &[0x66; 32],
                "code",
            )
            .unwrap();
            fixture
                .state
                .tombstones
                .lock()
                .unwrap()
                .record_and_fsync(VICTIM_DID, &vid, "2026-12-22T00:00:00.000Z")
                .unwrap();
        }

        // Reopen: startup tombstone replay runs in a single transaction and removes all 3 rows,
        // leaving STORED_VID intact.
        let reopened = fixture.reopen(&db_path);
        let remaining: i64 = reopened
            .state
            .db
            .read(|conn| {
                conn.query_row("SELECT COUNT(*) FROM recovery_shares", [], |r| r.get(0))
                    .map_err(Into::into)
            })
            .await
            .unwrap();
        assert_eq!(remaining, 1);
    }

    #[tokio::test]
    async fn serve_on_preserves_did_web_https_endpoint_and_supports_https_override() {
        let alice = TestCaller::new(ALICE_DID);
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let dir = tempfile::tempdir().unwrap();

        // Default derived did:web HTTPS endpoint preserved when bound to 127.0.0.1.
        let state = RecoveryState::open(RecoveryConfig {
            service_did: SERVICE_DID.to_owned(),
            service_endpoint: None,
            db_path: None,
            tombstone_path: dir.path().join("tombstones-1.log"),
            ed_signing_seed: Zeroizing::new([0x11; 32]),
            kem_secret: Zeroizing::new([0x22; 32]),
            scrub_legacy_keys: false,
            kek_id: "test-kek".to_owned(),
            kek_bytes: Zeroizing::new(vec![0x5a; 32]),
            max_bad_attempts: MAX_BAD_ATTEMPTS,
            lockout_secs: DEFAULT_LOCKOUT_SECS,
            rate_limiter_max_entries: DEFAULT_RATE_LIMITER_MAX_ENTRIES,
            trusted_proxies: Vec::new(),
            max_tombstones_per_did: DEFAULT_MAX_TOMBSTONES_PER_DID,
            max_tombstones_total: DEFAULT_MAX_TOMBSTONES_TOTAL,
            backup_retention_secs: DEFAULT_BACKUP_RETENTION_SECS,
            tombstone_retention_secs: DEFAULT_TOMBSTONE_RETENTION_SECS,
            key_resolver: TestCaller::key_resolver(&[&alice]),
        })
        .unwrap();
        let server = RecoveryServer::serve_on("127.0.0.1:0", state)
            .await
            .unwrap();
        let did_doc: Value = client
            .get(format!("{}/.well-known/did.json", server.base_url()))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(
            did_doc["service"][0]["serviceEndpoint"],
            "https://recovery.catbird.blue"
        );
        server.shutdown().await;

        // Explicit HTTPS override updates /.well-known/did.json.
        let override_url = "https://edge.catbird.blue/recovery";
        let state_override = RecoveryState::open(RecoveryConfig {
            service_did: SERVICE_DID.to_owned(),
            service_endpoint: Some(override_url.to_owned()),
            db_path: None,
            tombstone_path: dir.path().join("tombstones-2.log"),
            ed_signing_seed: Zeroizing::new([0x33; 32]),
            kem_secret: Zeroizing::new([0x44; 32]),
            scrub_legacy_keys: false,
            kek_id: "test-kek".to_owned(),
            kek_bytes: Zeroizing::new(vec![0x5a; 32]),
            max_bad_attempts: MAX_BAD_ATTEMPTS,
            lockout_secs: DEFAULT_LOCKOUT_SECS,
            rate_limiter_max_entries: DEFAULT_RATE_LIMITER_MAX_ENTRIES,
            trusted_proxies: Vec::new(),
            max_tombstones_per_did: DEFAULT_MAX_TOMBSTONES_PER_DID,
            max_tombstones_total: DEFAULT_MAX_TOMBSTONES_TOTAL,
            backup_retention_secs: DEFAULT_BACKUP_RETENTION_SECS,
            tombstone_retention_secs: DEFAULT_TOMBSTONE_RETENTION_SECS,
            key_resolver: TestCaller::key_resolver(&[&alice]),
        })
        .unwrap();
        let server_override = RecoveryServer::serve_on("127.0.0.1:0", state_override)
            .await
            .unwrap();
        let did_doc_override: Value = client
            .get(format!(
                "{}/.well-known/did.json",
                server_override.base_url()
            ))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(
            did_doc_override["service"][0]["serviceEndpoint"],
            override_url
        );
        server_override.shutdown().await;

        // HTTP override fails startup.
        let err = RecoveryState::open(RecoveryConfig {
            service_did: SERVICE_DID.to_owned(),
            service_endpoint: Some("http://127.0.0.1:8082".to_owned()),
            db_path: None,
            tombstone_path: dir.path().join("tombstones-3.log"),
            ed_signing_seed: Zeroizing::new([0x55; 32]),
            kem_secret: Zeroizing::new([0x66; 32]),
            scrub_legacy_keys: false,
            kek_id: "test-kek".to_owned(),
            kek_bytes: Zeroizing::new(vec![0x5a; 32]),
            max_bad_attempts: MAX_BAD_ATTEMPTS,
            lockout_secs: DEFAULT_LOCKOUT_SECS,
            rate_limiter_max_entries: DEFAULT_RATE_LIMITER_MAX_ENTRIES,
            trusted_proxies: Vec::new(),
            max_tombstones_per_did: DEFAULT_MAX_TOMBSTONES_PER_DID,
            max_tombstones_total: DEFAULT_MAX_TOMBSTONES_TOTAL,
            backup_retention_secs: DEFAULT_BACKUP_RETENTION_SECS,
            tombstone_retention_secs: DEFAULT_TOMBSTONE_RETENTION_SECS,
            key_resolver: TestCaller::key_resolver(&[&alice]),
        });
        assert!(matches!(err, Err(RecoveryError::Config(_))));

        // Ephemeral helper still advertises its loopback http:// URL.
        let eph = RecoveryServer::start_ephemeral(
            SERVICE_DID,
            None,
            dir.path().join("tombstones-4.log"),
            TestCaller::key_resolver(&[&alice]),
        )
        .await
        .unwrap();
        let eph_doc: Value = client
            .get(format!("{}/.well-known/did.json", eph.base_url()))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(eph_doc["service"][0]["serviceEndpoint"], eph.base_url());
        eph.shutdown().await;
    }

    #[test]
    fn fresh_sqlite_db_contains_no_private_key_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("recovery.db");
        let ed_seed: [u8; 32] = *b"RECOVERY-ED-SEED-DO-NOT-PERSIST!";
        let kem_secret: [u8; 32] = *b"RECOVERY-KEM-KEY-DO-NOT-PERSIST!";
        let alice = TestCaller::new(ALICE_DID);

        let state = RecoveryState::open(RecoveryConfig {
            service_did: SERVICE_DID.to_owned(),
            service_endpoint: None,
            db_path: Some(db_path.clone()),
            tombstone_path: dir.path().join("tombstones.log"),
            ed_signing_seed: Zeroizing::new(ed_seed),
            kem_secret: Zeroizing::new(kem_secret),
            scrub_legacy_keys: false,
            kek_id: "test-kek".to_owned(),
            kek_bytes: Zeroizing::new(vec![0x5a; 32]),
            max_bad_attempts: MAX_BAD_ATTEMPTS,
            lockout_secs: DEFAULT_LOCKOUT_SECS,
            rate_limiter_max_entries: DEFAULT_RATE_LIMITER_MAX_ENTRIES,
            trusted_proxies: Vec::new(),
            max_tombstones_per_did: DEFAULT_MAX_TOMBSTONES_PER_DID,
            max_tombstones_total: DEFAULT_MAX_TOMBSTONES_TOTAL,
            backup_retention_secs: DEFAULT_BACKUP_RETENTION_SECS,
            tombstone_retention_secs: DEFAULT_TOMBSTONE_RETENTION_SECS,
            key_resolver: TestCaller::key_resolver(&[&alice]),
        })
        .unwrap();
        {
            let conn = state.db.writer_lock();
            let has_config_table: bool = conn
                .query_row(
                    "SELECT EXISTS (SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'recovery_config')",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert!(!has_config_table);
        }
        drop(state);

        let raw = std::fs::read(&db_path).unwrap();
        assert!(
            !raw.windows(ed_seed.len()).any(|w| w == ed_seed),
            "Ed25519 seed bytes must never appear in SQLite database file"
        );
        assert!(
            !raw.windows(kem_secret.len()).any(|w| w == kem_secret),
            "X25519 KEM secret bytes must never appear in SQLite database file"
        );
    }

    #[cfg(unix)]
    #[test]
    fn unix_0600_enforced_for_key_files_and_sqlite_db() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let ed_key_path = dir.path().join("recovery-ed.key");
        let kem_key_path = dir.path().join("recovery-kem.key");
        let ed_seed = [0xaa_u8; 32];
        let kem_secret = [0xbb_u8; 32];
        std::fs::write(&ed_key_path, ed_seed).unwrap();
        std::fs::write(&kem_key_path, format!("{}\n", hex::encode(kem_secret))).unwrap();

        // 0644 key file must be rejected.
        std::fs::set_permissions(&ed_key_path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(
            load_key_file(&ed_key_path, "signing key file"),
            Err(RecoveryError::Config(_))
        ));

        // 0600 key files (raw 32 bytes and 64-char hex) succeed.
        std::fs::set_permissions(&ed_key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::set_permissions(&kem_key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(
            *load_key_file(&ed_key_path, "signing key file").unwrap(),
            ed_seed
        );
        assert_eq!(
            *load_key_file(&kem_key_path, "KEM key file").unwrap(),
            kem_secret
        );

        // 0644 SQLite database file must be rejected.
        let db_path = dir.path().join("recovery.db");
        let conn = Connection::open(&db_path).unwrap();
        drop(conn);
        std::fs::set_permissions(&db_path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let alice = TestCaller::new(ALICE_DID);
        let err = RecoveryState::open(RecoveryConfig {
            service_did: SERVICE_DID.to_owned(),
            service_endpoint: None,
            db_path: Some(db_path.clone()),
            tombstone_path: dir.path().join("tombstones.log"),
            ed_signing_seed: Zeroizing::new(ed_seed),
            kem_secret: Zeroizing::new(kem_secret),
            scrub_legacy_keys: false,
            kek_id: "test-kek".to_owned(),
            kek_bytes: Zeroizing::new(vec![0x5a; 32]),
            max_bad_attempts: MAX_BAD_ATTEMPTS,
            lockout_secs: DEFAULT_LOCKOUT_SECS,
            rate_limiter_max_entries: DEFAULT_RATE_LIMITER_MAX_ENTRIES,
            trusted_proxies: Vec::new(),
            max_tombstones_per_did: DEFAULT_MAX_TOMBSTONES_PER_DID,
            max_tombstones_total: DEFAULT_MAX_TOMBSTONES_TOTAL,
            backup_retention_secs: DEFAULT_BACKUP_RETENTION_SECS,
            tombstone_retention_secs: DEFAULT_TOMBSTONE_RETENTION_SECS,
            key_resolver: TestCaller::key_resolver(&[&alice]),
        });
        assert!(matches!(err, Err(RecoveryError::Config(_))));

        // Tightening DB file to 0600 allows startup.
        std::fs::set_permissions(&db_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        RecoveryState::open(RecoveryConfig {
            service_did: SERVICE_DID.to_owned(),
            service_endpoint: None,
            db_path: Some(db_path),
            tombstone_path: dir.path().join("tombstones.log"),
            ed_signing_seed: Zeroizing::new(ed_seed),
            kem_secret: Zeroizing::new(kem_secret),
            scrub_legacy_keys: false,
            kek_id: "test-kek".to_owned(),
            kek_bytes: Zeroizing::new(vec![0x5a; 32]),
            max_bad_attempts: MAX_BAD_ATTEMPTS,
            lockout_secs: DEFAULT_LOCKOUT_SECS,
            rate_limiter_max_entries: DEFAULT_RATE_LIMITER_MAX_ENTRIES,
            trusted_proxies: Vec::new(),
            max_tombstones_per_did: DEFAULT_MAX_TOMBSTONES_PER_DID,
            max_tombstones_total: DEFAULT_MAX_TOMBSTONES_TOTAL,
            backup_retention_secs: DEFAULT_BACKUP_RETENTION_SECS,
            tombstone_retention_secs: DEFAULT_TOMBSTONE_RETENTION_SECS,
            key_resolver: TestCaller::key_resolver(&[&alice]),
        })
        .unwrap();
    }

    #[test]
    fn legacy_recovery_config_fails_closed_until_scrubbed() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("legacy-recovery.db");
        let tombstone_path = dir.path().join("tombstones.log");
        let legacy_ed: [u8; 32] = *b"LEGACY-RECOVERY-ED-PLAINTEXT-001";
        let legacy_kem: [u8; 32] = *b"LEGACY-RECOVERY-KEM-PLAINTEXT-01";

        prepare_sqlite_file(&db_path).unwrap();
        {
            let conn = Connection::open(&db_path).unwrap();
            conn.execute_batch(
                "CREATE TABLE recovery_config (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    ed_seed BLOB NOT NULL,
                    kem_secret BLOB NOT NULL
                );",
            )
            .unwrap();
            conn.execute(
                "INSERT INTO recovery_config (id, ed_seed, kem_secret) VALUES (1, ?1, ?2)",
                params![legacy_ed.as_slice(), legacy_kem.as_slice()],
            )
            .unwrap();
        }

        let alice = TestCaller::new(ALICE_DID);
        // Default open fails closed.
        let err = RecoveryState::open(RecoveryConfig {
            service_did: SERVICE_DID.to_owned(),
            service_endpoint: None,
            db_path: Some(db_path.clone()),
            tombstone_path: tombstone_path.clone(),
            ed_signing_seed: Zeroizing::new([0x55; 32]),
            kem_secret: Zeroizing::new([0x66; 32]),
            scrub_legacy_keys: false,
            kek_id: "test-kek".to_owned(),
            kek_bytes: Zeroizing::new(vec![0x5a; 32]),
            max_bad_attempts: MAX_BAD_ATTEMPTS,
            lockout_secs: DEFAULT_LOCKOUT_SECS,
            rate_limiter_max_entries: DEFAULT_RATE_LIMITER_MAX_ENTRIES,
            trusted_proxies: Vec::new(),
            max_tombstones_per_did: DEFAULT_MAX_TOMBSTONES_PER_DID,
            max_tombstones_total: DEFAULT_MAX_TOMBSTONES_TOTAL,
            backup_retention_secs: DEFAULT_BACKUP_RETENTION_SECS,
            tombstone_retention_secs: DEFAULT_TOMBSTONE_RETENTION_SECS,
            key_resolver: TestCaller::key_resolver(&[&alice]),
        });
        assert!(matches!(err, Err(RecoveryError::Config(_))));

        // Opening with scrub_legacy_keys = true removes the table and vacuums key bytes.
        let state = RecoveryState::open(RecoveryConfig {
            service_did: SERVICE_DID.to_owned(),
            service_endpoint: None,
            db_path: Some(db_path.clone()),
            tombstone_path,
            ed_signing_seed: Zeroizing::new([0x55; 32]),
            kem_secret: Zeroizing::new([0x66; 32]),
            scrub_legacy_keys: true,
            kek_id: "test-kek".to_owned(),
            kek_bytes: Zeroizing::new(vec![0x5a; 32]),
            max_bad_attempts: MAX_BAD_ATTEMPTS,
            lockout_secs: DEFAULT_LOCKOUT_SECS,
            rate_limiter_max_entries: DEFAULT_RATE_LIMITER_MAX_ENTRIES,
            trusted_proxies: Vec::new(),
            max_tombstones_per_did: DEFAULT_MAX_TOMBSTONES_PER_DID,
            max_tombstones_total: DEFAULT_MAX_TOMBSTONES_TOTAL,
            backup_retention_secs: DEFAULT_BACKUP_RETENTION_SECS,
            tombstone_retention_secs: DEFAULT_TOMBSTONE_RETENTION_SECS,
            key_resolver: TestCaller::key_resolver(&[&alice]),
        })
        .unwrap();
        {
            let conn = state.db.writer_lock();
            let has_legacy: bool = conn
                .query_row(
                    "SELECT EXISTS (SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'recovery_config')",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert!(!has_legacy);
        }
        drop(state);

        let raw = std::fs::read(&db_path).unwrap();
        assert!(
            !raw.windows(legacy_ed.len()).any(|w| w == legacy_ed),
            "legacy Ed25519 key bytes must be scrubbed from disk after vacuum"
        );
        assert!(
            !raw.windows(legacy_kem.len()).any(|w| w == legacy_kem),
            "legacy X25519 KEM bytes must be scrubbed from disk after vacuum"
        );
    }

    #[test]
    fn ip_cidr_parsing_and_matching() {
        let cidrs = parse_trusted_proxies("127.0.0.1, 10.0.0.0/8, ::1, 2001:db8::/32, ").unwrap();
        assert_eq!(cidrs.len(), 4);

        assert!(cidrs[0].contains("127.0.0.1".parse().unwrap()));
        assert!(cidrs[0].contains("::ffff:127.0.0.1".parse().unwrap()));
        assert!(!cidrs[0].contains("127.0.0.2".parse().unwrap()));

        assert!(cidrs[1].contains("10.25.3.4".parse().unwrap()));
        assert!(!cidrs[1].contains("11.0.0.1".parse().unwrap()));

        assert!(cidrs[2].contains("::1".parse().unwrap()));
        assert!(!cidrs[2].contains("::2".parse().unwrap()));

        assert!(cidrs[3].contains("2001:db8:abcd::1".parse().unwrap()));
        assert!(!cidrs[3].contains("2001:db9::1".parse().unwrap()));

        let all_v4: IpCidr = "0.0.0.0/0".parse().unwrap();
        assert!(all_v4.contains("203.0.113.5".parse().unwrap()));
        let all_v6: IpCidr = "::/0".parse().unwrap();
        assert!(all_v6.contains("2001:db8::1".parse().unwrap()));

        for bad in ["1.2.3.4/33", "::1/129", "not-an-ip", "1.2.3.4/abc", ""] {
            assert!(bad.parse::<IpCidr>().is_err(), "expected error for '{bad}'");
        }
    }

    #[test]
    fn client_ip_trusted_proxy_and_spoofing() {
        let trusted = parse_trusted_proxies("127.0.0.1, 10.0.0.0/8").unwrap();
        let peer_of =
            |addr: &str| Some(Extension(ConnectInfo(addr.parse::<SocketAddr>().unwrap())));

        // No peer -> Ok(None).
        assert_eq!(client_ip(None, &HeaderMap::new(), &trusted).unwrap(), None);

        // Untrusted non-loopback peer ignores spoofed X-Forwarded-For.
        let mut spoofed = HeaderMap::new();
        spoofed.insert("x-forwarded-for", HeaderValue::from_static("203.0.113.99"));
        assert_eq!(
            client_ip(peer_of("198.51.100.7:12345"), &spoofed, &trusted).unwrap(),
            Some("198.51.100.7".to_owned())
        );

        // Loopback peer when trusted_proxies is empty -> Ok(None) (skips per-IP lockout).
        assert_eq!(
            client_ip(peer_of("127.0.0.1:12345"), &spoofed, &[]).unwrap(),
            None
        );
        assert_eq!(
            client_ip(peer_of("[::1]:12345"), &spoofed, &[]).unwrap(),
            None
        );

        // Trusted proxy with multi-hop XFF picks right-most untrusted hop.
        let mut multi = HeaderMap::new();
        multi.insert(
            "x-forwarded-for",
            HeaderValue::from_static("198.51.100.1, 203.0.113.5, 10.0.0.2"),
        );
        assert_eq!(
            client_ip(peer_of("127.0.0.1:5000"), &multi, &trusted).unwrap(),
            Some("203.0.113.5".to_owned())
        );

        // Trusted proxy with multiple XFF headers picks right-most untrusted hop across all.
        let mut multi_hdr = HeaderMap::new();
        multi_hdr.append("x-forwarded-for", HeaderValue::from_static("198.51.100.1"));
        multi_hdr.append(
            "x-forwarded-for",
            HeaderValue::from_static("203.0.113.8, 10.1.2.3"),
        );
        assert_eq!(
            client_ip(peer_of("127.0.0.1:5000"), &multi_hdr, &trusted).unwrap(),
            Some("203.0.113.8".to_owned())
        );

        // Trusted proxy with garbage or non-UTF-8 on the left still picks valid right-most hop.
        let mut left_garbage = HeaderMap::new();
        left_garbage.insert(
            "x-forwarded-for",
            HeaderValue::from_static("garbage, 203.0.113.42"),
        );
        assert_eq!(
            client_ip(peer_of("127.0.0.1:5000"), &left_garbage, &trusted).unwrap(),
            Some("203.0.113.42".to_owned())
        );

        let mut left_non_utf8_separate = HeaderMap::new();
        left_non_utf8_separate.append(
            "x-forwarded-for",
            HeaderValue::from_bytes(&[0xff, 0xfe]).unwrap(),
        );
        left_non_utf8_separate.append(
            "x-forwarded-for",
            HeaderValue::from_static("203.0.113.43, 10.0.0.9"),
        );
        assert_eq!(
            client_ip(peer_of("127.0.0.1:5000"), &left_non_utf8_separate, &trusted).unwrap(),
            Some("203.0.113.43".to_owned())
        );

        let mut left_non_utf8_combined = HeaderMap::new();
        left_non_utf8_combined.insert(
            "x-forwarded-for",
            HeaderValue::from_bytes(b"\xff\xfe, 203.0.113.44, 10.0.0.9").unwrap(),
        );
        assert_eq!(
            client_ip(peer_of("127.0.0.1:5000"), &left_non_utf8_combined, &trusted).unwrap(),
            Some("203.0.113.44".to_owned())
        );

        // Trusted proxy with malformed right-most hop, missing XFF, or all-trusted hops -> 400 InvalidRequest.
        let assert_invalid = |res: Result<Option<String>>| {
            assert!(
                matches!(
                    res,
                    Err(RecoveryError::Api {
                        status: StatusCode::BAD_REQUEST,
                        code: "InvalidRequest",
                        ..
                    })
                ),
                "expected 400 InvalidRequest, got {res:?}"
            );
        };
        let mut right_garbage = HeaderMap::new();
        right_garbage.insert(
            "x-forwarded-for",
            HeaderValue::from_static("203.0.113.42, not-an-ip"),
        );
        assert_invalid(client_ip(
            peer_of("127.0.0.1:5000"),
            &right_garbage,
            &trusted,
        ));
        let mut right_non_utf8 = HeaderMap::new();
        right_non_utf8.insert(
            "x-forwarded-for",
            HeaderValue::from_bytes(b"203.0.113.42, \xff\xfe").unwrap(),
        );
        assert_invalid(client_ip(
            peer_of("127.0.0.1:5000"),
            &right_non_utf8,
            &trusted,
        ));
        assert_invalid(client_ip(
            peer_of("127.0.0.1:5000"),
            &HeaderMap::new(),
            &trusted,
        ));
        let mut all_trusted = HeaderMap::new();
        all_trusted.insert(
            "x-forwarded-for",
            HeaderValue::from_static("10.0.0.1, 127.0.0.1"),
        );
        assert_invalid(client_ip(peer_of("127.0.0.1:5000"), &all_trusted, &trusted));
    }

    #[test]
    fn rate_limiter_bounds_capacity_sweeps_expired_and_evicts_oldest_inactive() {
        let lockout = Duration::from_secs(60);
        let mut limiter = RateLimiter::new(2, lockout, 3);
        let t0 = Instant::now();

        // Fill capacity with 3 entries: did-locked (locked out), did-old (inactive), did-mid (inactive).
        limiter.record_bad_attempt_at("did-locked", Some("1.1.1.1"), t0);
        limiter.record_bad_attempt_at("did-locked", Some("1.1.1.1"), t0);
        assert!(
            limiter
                .check_allowed_at("did-locked", Some("1.1.1.1"), t0)
                .is_err()
        );

        limiter.record_bad_attempt_at("did-old", Some("2.2.2.2"), t0 + Duration::from_secs(1));
        limiter.record_bad_attempt_at("did-mid", Some("3.3.3.3"), t0 + Duration::from_secs(2));
        assert_eq!(limiter.by_did.len(), 3);
        assert_eq!(limiter.by_ip.len(), 3);

        // Inserting a 4th key must evict the oldest inactive window (did-old / 2.2.2.2),
        // keeping the active lockout (did-locked / 1.1.1.1).
        limiter.record_bad_attempt_at("did-new", Some("4.4.4.4"), t0 + Duration::from_secs(3));
        assert_eq!(limiter.by_did.len(), 3);
        assert_eq!(limiter.by_ip.len(), 3);
        assert!(limiter.by_did.contains_key("did-locked"));
        assert!(!limiter.by_did.contains_key("did-old"));
        assert!(limiter.by_did.contains_key("did-mid"));
        assert!(limiter.by_did.contains_key("did-new"));
        assert!(!limiter.by_ip.contains_key("2.2.2.2"));

        // After lockout elapses, inserting a new key sweeps all expired entries.
        let t_after = t0 + Duration::from_secs(120);
        limiter.record_bad_attempt_at("did-fresh", Some("5.5.5.5"), t_after);
        assert_eq!(limiter.by_did.len(), 1);
        assert_eq!(limiter.by_ip.len(), 1);
        assert!(limiter.by_did.contains_key("did-fresh"));

        // Stress: inserting 50 distinct keys never exceeds max_entries (3).
        for i in 0..50u32 {
            let did = format!("did:plc:stress{i}");
            let ip = format!("203.0.113.{}", i % 250);
            limiter.record_bad_attempt_at(
                &did,
                Some(&ip),
                t_after + Duration::from_millis(u64::from(i)),
            );
            limiter.record_bad_attempt_at(
                &did,
                Some(&ip),
                t_after + Duration::from_millis(u64::from(i)),
            );
            assert!(limiter.by_did.len() <= 3);
            assert!(limiter.by_ip.len() <= 3);
        }
    }

    async fn put_share_http(
        client: &reqwest::Client,
        base: &str,
        caller: &TestCaller,
        vid: [u8; 16],
        token: [u8; 32],
    ) -> reqwest::Response {
        let verifier = fetch_verifier(caller.did(), &vid, &token);
        client
            .post(format!("{base}/xrpc/{PUT_RECOVERY_SHARE}"))
            .header(
                "authorization",
                caller.bearer(SERVICE_DID, PUT_RECOVERY_SHARE),
            )
            .json(&json!({
                "vdeviceId": AtBytes(vid.to_vec()),
                "share": AtBytes(vec![0x7a; 32]),
                "fetchVerifier": AtBytes(verifier.to_vec()),
                "mechanism": "code",
            }))
            .send()
            .await
            .unwrap()
    }

    async fn get_share_http(
        client: &reqwest::Client,
        base: &str,
        caller: &TestCaller,
        vid: [u8; 16],
        token: [u8; 32],
        eph_pk: &[u8],
        xff: Option<&str>,
    ) -> reqwest::Response {
        let mut req = client
            .post(format!("{base}/xrpc/{GET_RECOVERY_SHARE}"))
            .header(
                "authorization",
                caller.bearer(SERVICE_DID, GET_RECOVERY_SHARE),
            )
            .json(&json!({
                "vdeviceId": AtBytes(vid.to_vec()),
                "fetchToken": AtBytes(token.to_vec()),
                "recipientPublicKey": AtBytes(eph_pk.to_vec()),
            }));
        if let Some(xff_val) = xff {
            req = req.header("x-forwarded-for", xff_val);
        }
        req.send().await.unwrap()
    }

    async fn delete_share_http(
        client: &reqwest::Client,
        base: &str,
        caller: &TestCaller,
        vid: [u8; 16],
    ) -> reqwest::Response {
        client
            .post(format!("{base}/xrpc/{DELETE_RECOVERY_SHARE}"))
            .header(
                "authorization",
                caller.bearer(SERVICE_DID, DELETE_RECOVERY_SHARE),
            )
            .json(&json!({
                "vdeviceId": AtBytes(vid.to_vec()),
            }))
            .send()
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn trusted_proxy_isolates_rate_limits_between_accounts() {
        let alice = TestCaller::new("did:plc:aliceproxytestaaaaaaaaaa");
        let bob = TestCaller::new("did:plc:bobproxytestbbbbbbbbbbbb");
        let dir = tempfile::tempdir().unwrap();
        let state = RecoveryState::open(RecoveryConfig {
            service_did: SERVICE_DID.to_owned(),
            service_endpoint: None,
            db_path: None,
            tombstone_path: dir.path().join("tombstones.log"),
            ed_signing_seed: Zeroizing::new([0x11; 32]),
            kem_secret: Zeroizing::new([0x22; 32]),
            scrub_legacy_keys: false,
            kek_id: "test-kek".to_owned(),
            kek_bytes: Zeroizing::new(vec![0x5a; 32]),
            max_bad_attempts: MAX_BAD_ATTEMPTS,
            lockout_secs: DEFAULT_LOCKOUT_SECS,
            rate_limiter_max_entries: DEFAULT_RATE_LIMITER_MAX_ENTRIES,
            trusted_proxies: parse_trusted_proxies("127.0.0.1/32, ::1").unwrap(),
            max_tombstones_per_did: DEFAULT_MAX_TOMBSTONES_PER_DID,
            max_tombstones_total: DEFAULT_MAX_TOMBSTONES_TOTAL,
            backup_retention_secs: DEFAULT_BACKUP_RETENTION_SECS,
            tombstone_retention_secs: DEFAULT_TOMBSTONE_RETENTION_SECS,
            key_resolver: TestCaller::key_resolver(&[&alice, &bob]),
        })
        .unwrap();
        let server = RecoveryServer::serve_on("127.0.0.1:0", state)
            .await
            .unwrap();
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let base = server.base_url().to_owned();

        let vid_a = [0x11u8; 16];
        let vid_b = [0x22u8; 16];
        let good_token = [0x44u8; 32];
        let bad_token = [0x01u8; 32];
        assert_eq!(
            put_share_http(&client, &base, &alice, vid_a, good_token)
                .await
                .status(),
            StatusCode::OK
        );
        assert_eq!(
            put_share_http(&client, &base, &bob, vid_b, good_token)
                .await
                .status(),
            StatusCode::OK
        );

        let eph_pk = RecoveryTransitKeypair::generate()
            .unwrap()
            .public_key_bytes();
        // Alice sends MAX_BAD_ATTEMPTS wrong tokens via the trusted proxy from client IP 203.0.113.10.
        for _ in 0..MAX_BAD_ATTEMPTS {
            let res = get_share_http(
                &client,
                &base,
                &alice,
                vid_a,
                bad_token,
                &eph_pk,
                Some("203.0.113.10"),
            )
            .await;
            assert_eq!(res.status(), StatusCode::NOT_FOUND);
        }

        // Alice is locked out even with her valid token.
        let alice_locked = get_share_http(
            &client,
            &base,
            &alice,
            vid_a,
            good_token,
            &eph_pk,
            Some("203.0.113.10"),
        )
        .await;
        assert_eq!(alice_locked.status(), StatusCode::TOO_MANY_REQUESTS);

        // Bob through the SAME trusted proxy from a different client IP succeeds!
        let bob_ok = get_share_http(
            &client,
            &base,
            &bob,
            vid_b,
            good_token,
            &eph_pk,
            Some("203.0.113.20"),
        )
        .await;
        assert_eq!(bob_ok.status(), StatusCode::OK);

        // If Bob instead shares Alice's locked-out forwarded IP, per-IP lockout applies.
        let bob_same_ip = get_share_http(
            &client,
            &base,
            &bob,
            vid_b,
            good_token,
            &eph_pk,
            Some("203.0.113.10"),
        )
        .await;
        assert_eq!(bob_same_ip.status(), StatusCode::TOO_MANY_REQUESTS);

        server.shutdown().await;
    }

    #[tokio::test]
    async fn trusted_proxy_without_valid_forwarded_ip_returns_400_and_never_limits_proxy_ip() {
        let alice = TestCaller::new("did:plc:alicenoxfftestaaaaaaaaaa");
        let bob = TestCaller::new("did:plc:bobnoxfftestbbbbbbbbbbbb");
        let dir = tempfile::tempdir().unwrap();
        let state = RecoveryState::open(RecoveryConfig {
            service_did: SERVICE_DID.to_owned(),
            service_endpoint: None,
            db_path: None,
            tombstone_path: dir.path().join("tombstones.log"),
            ed_signing_seed: Zeroizing::new([0x11; 32]),
            kem_secret: Zeroizing::new([0x22; 32]),
            scrub_legacy_keys: false,
            kek_id: "test-kek".to_owned(),
            kek_bytes: Zeroizing::new(vec![0x5a; 32]),
            max_bad_attempts: MAX_BAD_ATTEMPTS,
            lockout_secs: DEFAULT_LOCKOUT_SECS,
            rate_limiter_max_entries: DEFAULT_RATE_LIMITER_MAX_ENTRIES,
            trusted_proxies: parse_trusted_proxies("127.0.0.1/32, ::1").unwrap(),
            max_tombstones_per_did: DEFAULT_MAX_TOMBSTONES_PER_DID,
            max_tombstones_total: DEFAULT_MAX_TOMBSTONES_TOTAL,
            backup_retention_secs: DEFAULT_BACKUP_RETENTION_SECS,
            tombstone_retention_secs: DEFAULT_TOMBSTONE_RETENTION_SECS,
            key_resolver: TestCaller::key_resolver(&[&alice, &bob]),
        })
        .unwrap();
        let server = RecoveryServer::serve_on("127.0.0.1:0", Arc::clone(&state))
            .await
            .unwrap();
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let base = server.base_url().to_owned();

        let vid_a = [0x11u8; 16];
        let vid_b = [0x22u8; 16];
        let good_token = [0x44u8; 32];
        let bad_token = [0x01u8; 32];
        assert_eq!(
            put_share_http(&client, &base, &alice, vid_a, good_token)
                .await
                .status(),
            StatusCode::OK
        );
        assert_eq!(
            put_share_http(&client, &base, &bob, vid_b, good_token)
                .await
                .status(),
            StatusCode::OK
        );

        let eph_pk = RecoveryTransitKeypair::generate()
            .unwrap()
            .public_key_bytes();
        // Missing XFF and malformed rightmost hop both return 400 InvalidRequest.
        for xff in [None, Some("203.0.113.10, not-an-ip"), Some("127.0.0.1")] {
            let res = get_share_http(&client, &base, &alice, vid_a, bad_token, &eph_pk, xff).await;
            assert_eq!(res.status(), StatusCode::BAD_REQUEST);
            let body: Value = res.json().await.unwrap();
            assert_eq!(body["error"], "InvalidRequest");
        }

        // Neither the trusted proxy IP nor Alice's DID was penalized by the rejected requests,
        // and Bob with a valid forwarded IP still succeeds.
        assert!(
            !state
                .limiter
                .lock()
                .unwrap()
                .by_ip
                .contains_key("127.0.0.1")
        );
        assert_eq!(
            get_share_http(
                &client,
                &base,
                &bob,
                vid_b,
                good_token,
                &eph_pk,
                Some("203.0.113.20"),
            )
            .await
            .status(),
            StatusCode::OK
        );

        server.shutdown().await;
    }

    #[tokio::test]
    async fn loopback_without_trusted_proxies_locks_out_only_attacking_did() {
        let alice = TestCaller::new("did:plc:aliceloopbackaaaaaaaaaaa");
        let bob = TestCaller::new("did:plc:bobloopbackbbbbbbbbbbbbb");
        let dir = tempfile::tempdir().unwrap();
        let server = RecoveryServer::start_ephemeral(
            SERVICE_DID,
            None,
            dir.path().join("tombstones.log"),
            TestCaller::key_resolver(&[&alice, &bob]),
        )
        .await
        .unwrap();
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let base = server.base_url().to_owned();

        let vid_a = [0x11u8; 16];
        let vid_b = [0x22u8; 16];
        let good_token = [0x44u8; 32];
        let bad_token = [0x01u8; 32];
        assert_eq!(
            put_share_http(&client, &base, &alice, vid_a, good_token)
                .await
                .status(),
            StatusCode::OK
        );
        assert_eq!(
            put_share_http(&client, &base, &bob, vid_b, good_token)
                .await
                .status(),
            StatusCode::OK
        );

        let eph_pk = RecoveryTransitKeypair::generate()
            .unwrap()
            .public_key_bytes();
        for _ in 0..MAX_BAD_ATTEMPTS {
            let res = get_share_http(&client, &base, &alice, vid_a, bad_token, &eph_pk, None).await;
            assert_eq!(res.status(), StatusCode::NOT_FOUND);
        }

        // Alice is locked out by DID.
        let alice_locked =
            get_share_http(&client, &base, &alice, vid_a, good_token, &eph_pk, None).await;
        assert_eq!(alice_locked.status(), StatusCode::TOO_MANY_REQUESTS);

        // Bob arriving over loopback is NOT locked out.
        let bob_ok = get_share_http(&client, &base, &bob, vid_b, good_token, &eph_pk, None).await;
        assert_eq!(bob_ok.status(), StatusCode::OK);

        server.shutdown().await;
    }

    #[tokio::test]
    async fn untrusted_non_loopback_peer_ignores_spoofed_xff() {
        use axum::body::Body;
        use axum::http::{Method, Request};
        use tower::ServiceExt as _;

        let alice = TestCaller::new("did:plc:aliceuntrustedaaaaaaaaaa");
        let bob = TestCaller::new("did:plc:bobuntrustedbbbbbbbbbbbb");
        let dir = tempfile::tempdir().unwrap();
        let state = RecoveryState::open(RecoveryConfig {
            service_did: SERVICE_DID.to_owned(),
            service_endpoint: None,
            db_path: None,
            tombstone_path: dir.path().join("tombstones.log"),
            ed_signing_seed: Zeroizing::new([0x11; 32]),
            kem_secret: Zeroizing::new([0x22; 32]),
            scrub_legacy_keys: false,
            kek_id: "test-kek".to_owned(),
            kek_bytes: Zeroizing::new(vec![0x5a; 32]),
            max_bad_attempts: MAX_BAD_ATTEMPTS,
            lockout_secs: DEFAULT_LOCKOUT_SECS,
            rate_limiter_max_entries: DEFAULT_RATE_LIMITER_MAX_ENTRIES,
            trusted_proxies: parse_trusted_proxies("10.0.0.0/8").unwrap(),
            max_tombstones_per_did: DEFAULT_MAX_TOMBSTONES_PER_DID,
            max_tombstones_total: DEFAULT_MAX_TOMBSTONES_TOTAL,
            backup_retention_secs: DEFAULT_BACKUP_RETENTION_SECS,
            tombstone_retention_secs: DEFAULT_TOMBSTONE_RETENTION_SECS,
            key_resolver: TestCaller::key_resolver(&[&alice, &bob]),
        })
        .unwrap();

        let peer_addr: SocketAddr = "198.51.100.7:40000".parse().unwrap();
        let eph_pk = RecoveryTransitKeypair::generate()
            .unwrap()
            .public_key_bytes();

        for i in 0..MAX_BAD_ATTEMPTS {
            let body = json!({
                "vdeviceId": AtBytes(vec![0x11; 16]),
                "fetchToken": AtBytes(vec![0x01; 32]),
                "recipientPublicKey": AtBytes(eph_pk.to_vec()),
            });
            let mut req = Request::builder()
                .method(Method::POST)
                .uri(format!("/xrpc/{GET_RECOVERY_SHARE}"))
                .header(
                    "authorization",
                    alice.bearer(SERVICE_DID, GET_RECOVERY_SHARE),
                )
                .header("x-forwarded-for", format!("203.0.113.{}", i + 1))
                .body(Body::from(body.to_string()))
                .unwrap();
            req.extensions_mut().insert(ConnectInfo(peer_addr));
            let res = router(Arc::clone(&state)).oneshot(req).await.unwrap();
            assert_eq!(res.status(), StatusCode::NOT_FOUND);
        }

        // Bob from the same untrusted peer IP is locked out despite a spoofed X-Forwarded-For.
        let body = json!({
            "vdeviceId": AtBytes(vec![0x22; 16]),
            "fetchToken": AtBytes(vec![0x44; 32]),
            "recipientPublicKey": AtBytes(eph_pk.to_vec()),
        });
        let mut req = Request::builder()
            .method(Method::POST)
            .uri(format!("/xrpc/{GET_RECOVERY_SHARE}"))
            .header("authorization", bob.bearer(SERVICE_DID, GET_RECOVERY_SHARE))
            .header("x-forwarded-for", "203.0.113.99")
            .body(Body::from(body.to_string()))
            .unwrap();
        req.extensions_mut().insert(ConnectInfo(peer_addr));
        let res = router(Arc::clone(&state)).oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::TOO_MANY_REQUESTS);
    }

    #[tokio::test]
    async fn tombstone_quotas_bound_per_did_and_global_growth() {
        let alice = TestCaller::new("did:plc:alicetombstoneaaaaaaaaaa");
        let bob = TestCaller::new("did:plc:bobtombstonebbbbbbbbbbbb");
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("recovery.db");
        let tombstone_path = dir.path().join("tombstones.log");

        let open_server = |max_total: usize| {
            let state = RecoveryState::open(RecoveryConfig {
                service_did: SERVICE_DID.to_owned(),
                service_endpoint: None,
                db_path: Some(db_path.clone()),
                tombstone_path: tombstone_path.clone(),
                ed_signing_seed: Zeroizing::new([0x11; 32]),
                kem_secret: Zeroizing::new([0x22; 32]),
                scrub_legacy_keys: false,
                kek_id: "test-kek".to_owned(),
                kek_bytes: Zeroizing::new(vec![0x5a; 32]),
                max_bad_attempts: MAX_BAD_ATTEMPTS,
                lockout_secs: DEFAULT_LOCKOUT_SECS,
                rate_limiter_max_entries: DEFAULT_RATE_LIMITER_MAX_ENTRIES,
                trusted_proxies: Vec::new(),
                max_tombstones_per_did: 2,
                max_tombstones_total: max_total,
                backup_retention_secs: DEFAULT_BACKUP_RETENTION_SECS,
                tombstone_retention_secs: DEFAULT_TOMBSTONE_RETENTION_SECS,
                key_resolver: TestCaller::key_resolver(&[&alice, &bob]),
            })
            .unwrap();
            RecoveryServer::serve_on("127.0.0.1:0", state)
        };

        let server = open_server(3).await.unwrap();
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let base = server.base_url().to_owned();
        let token = [0x44u8; 32];

        // Alice creates 2 shares, reaching max_tombstones_per_did = 2 via live shares.
        for i in 1..=2u8 {
            let vid = [i; 16];
            assert_eq!(
                put_share_http(&client, &base, &alice, vid, token)
                    .await
                    .status(),
                StatusCode::OK
            );
        }

        // A 3rd share for Alice is rejected at admission because tombstones (0) + live (2) >= 2.
        let alice_put_3 = put_share_http(&client, &base, &alice, [3; 16], token).await;
        assert_eq!(alice_put_3.status(), QUOTA_EXCEEDED_STATUS);
        assert!(alice_put_3.headers().get(RETRY_AFTER).is_none());
        let alice_put_3_body: Value = alice_put_3.json().await.unwrap();
        assert_eq!(alice_put_3_body["error"], "RecoveryTombstoneLimitReached");

        // Bob can still store 1 share, reaching max_tombstones_total = 3 (0 tombstones + 3 live).
        assert_eq!(
            put_share_http(&client, &base, &bob, [10; 16], token)
                .await
                .status(),
            StatusCode::OK
        );
        let bob_put_2 = put_share_http(&client, &base, &bob, [11; 16], token).await;
        assert_eq!(bob_put_2.status(), QUOTA_EXCEEDED_STATUS);
        assert!(bob_put_2.headers().get(RETRY_AFTER).is_none());

        // Alice deletes both live shares (reaching 2 tombstones for Alice).
        assert_eq!(
            delete_share_http(&client, &base, &alice, [1; 16])
                .await
                .status(),
            StatusCode::OK
        );
        assert_eq!(
            delete_share_http(&client, &base, &alice, [2; 16])
                .await
                .status(),
            StatusCode::OK
        );

        // Idempotent re-delete of an already-tombstoned share still succeeds with 200 OK.
        assert_eq!(
            delete_share_http(&client, &base, &alice, [1; 16])
                .await
                .status(),
            StatusCode::OK
        );

        // Storing a new share for Alice still fails with QUOTA_EXCEEDED_STATUS once her tombstone quota is reached.
        let alice_put_4 = put_share_http(&client, &base, &alice, [4; 16], token).await;
        assert_eq!(alice_put_4.status(), QUOTA_EXCEEDED_STATUS);
        assert!(alice_put_4.headers().get(RETRY_AFTER).is_none());

        // Restart with max_tombstones_total = 2 (already completely full of Alice's 2 tombstones!).
        server.shutdown().await;
        let restarted = open_server(2).await.unwrap();
        let rbase = restarted.base_url().to_owned();

        // New puts are rejected with QUOTA_EXCEEDED_STATUS for both Alice and Bob because max_tombstones_total is full.
        let alice_put_5 = put_share_http(&client, &rbase, &alice, [5; 16], token).await;
        assert_eq!(alice_put_5.status(), QUOTA_EXCEEDED_STATUS);
        assert!(alice_put_5.headers().get(RETRY_AFTER).is_none());
        let bob_put_3 = put_share_http(&client, &rbase, &bob, [12; 16], token).await;
        assert_eq!(bob_put_3.status(), QUOTA_EXCEEDED_STATUS);
        assert!(bob_put_3.headers().get(RETRY_AFTER).is_none());

        // Even with max_tombstones_total already full, Bob can STILL delete his existing live share!
        assert_eq!(
            delete_share_http(&client, &rbase, &bob, [10; 16])
                .await
                .status(),
            StatusCode::OK
        );

        // Verify Bob's tombstone was recorded and his SQLite row was deleted.
        assert_eq!(
            restarted.state().tombstones.lock().unwrap().total_count(),
            3
        );
        assert!(
            restarted
                .state()
                .tombstones
                .lock()
                .unwrap()
                .contains(bob.did(), &[10; 16])
        );
        restarted.shutdown().await;
    }

    #[test]
    fn tombstone_retention_must_exceed_backup_retention() {
        let alice = TestCaller::new("did:plc:aliceretentionaaaaaaaaaa");
        let dir = tempfile::tempdir().unwrap();
        let mk_config = |backup_secs: u64, tombstone_secs: u64| RecoveryConfig {
            service_did: SERVICE_DID.to_owned(),
            service_endpoint: None,
            db_path: Some(dir.path().join("recovery.db")),
            tombstone_path: dir.path().join("tombstones.log"),
            ed_signing_seed: Zeroizing::new([0x11; 32]),
            kem_secret: Zeroizing::new([0x22; 32]),
            scrub_legacy_keys: false,
            kek_id: "test-kek".to_owned(),
            kek_bytes: Zeroizing::new(vec![0x5a; 32]),
            max_bad_attempts: MAX_BAD_ATTEMPTS,
            lockout_secs: DEFAULT_LOCKOUT_SECS,
            rate_limiter_max_entries: DEFAULT_RATE_LIMITER_MAX_ENTRIES,
            trusted_proxies: Vec::new(),
            max_tombstones_per_did: DEFAULT_MAX_TOMBSTONES_PER_DID,
            max_tombstones_total: DEFAULT_MAX_TOMBSTONES_TOTAL,
            backup_retention_secs: backup_secs,
            tombstone_retention_secs: tombstone_secs,
            key_resolver: TestCaller::key_resolver(&[&alice]),
        };

        assert!(matches!(
            RecoveryState::open(mk_config(0, 60)),
            Err(RecoveryError::Config(_))
        ));
        assert!(matches!(
            RecoveryState::open(mk_config(3600, 3600)),
            Err(RecoveryError::Config(_))
        ));
        assert!(matches!(
            RecoveryState::open(mk_config(3600, 1800)),
            Err(RecoveryError::Config(_))
        ));
        assert!(RecoveryState::open(mk_config(3600, 3601)).is_ok());
    }

    #[test]
    fn tombstone_journal_compaction_prunes_expired_preserves_hmac_and_restores_admission() {
        let alice = TestCaller::new("did:plc:alicecompactaaaaaaaaaaaa");
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("recovery.db");
        let tombstone_path = dir.path().join("tombstones.log");

        let mk_config = || RecoveryConfig {
            service_did: SERVICE_DID.to_owned(),
            service_endpoint: None,
            db_path: Some(db_path.clone()),
            tombstone_path: tombstone_path.clone(),
            ed_signing_seed: Zeroizing::new([0x11; 32]),
            kem_secret: Zeroizing::new([0x22; 32]),
            scrub_legacy_keys: false,
            kek_id: "test-kek".to_owned(),
            kek_bytes: Zeroizing::new(vec![0x5a; 32]),
            max_bad_attempts: MAX_BAD_ATTEMPTS,
            lockout_secs: DEFAULT_LOCKOUT_SECS,
            rate_limiter_max_entries: DEFAULT_RATE_LIMITER_MAX_ENTRIES,
            trusted_proxies: Vec::new(),
            max_tombstones_per_did: 2,
            max_tombstones_total: 10,
            backup_retention_secs: 60,
            tombstone_retention_secs: 120,
            key_resolver: TestCaller::key_resolver(&[&alice]),
        };

        let state = RecoveryState::open(mk_config()).unwrap();
        let now = Utc::now();
        let old_ts =
            (now - chrono::TimeDelta::seconds(300)).to_rfc3339_opts(SecondsFormat::Millis, true);
        let recent_ts =
            (now - chrono::TimeDelta::seconds(30)).to_rfc3339_opts(SecondsFormat::Millis, true);

        // Record one expired tombstone and one active tombstone, filling Alice's cap of 2.
        {
            let mut journal = state.tombstones.lock().unwrap();
            journal
                .record_and_fsync(alice.did(), &[1u8; 16], &old_ts)
                .unwrap();
            journal
                .record_and_fsync(alice.did(), &[2u8; 16], &recent_ts)
                .unwrap();
            assert_eq!(journal.count_for_did(alice.did()), 2);
        }

        // Compacting at `now` removes only the expired entry ([1; 16]) and keeps [2; 16].
        let pruned = state.compact_tombstones_at(now).unwrap();
        assert_eq!(pruned, 1);
        {
            let journal = state.tombstones.lock().unwrap();
            assert_eq!(journal.count_for_did(alice.did()), 1);
            assert!(!journal.contains(alice.did(), &[1u8; 16]));
            assert!(journal.contains(alice.did(), &[2u8; 16]));
        }

        // Reloading from disk verifies full HMAC integrity and 0600 permissions.
        drop(state);
        let reloaded = RecoveryState::open(mk_config()).unwrap();
        {
            let journal = reloaded.tombstones.lock().unwrap();
            assert_eq!(journal.count_for_did(alice.did()), 1);
            assert!(journal.contains(alice.did(), &[2u8; 16]));
        }

        // Admission for Alice is restored because her count dropped from 2 to 1.
        let share = [0x99u8; 32];
        let verifier = fetch_verifier(alice.did(), &[3u8; 16], &[0x44u8; 32]);
        assert!(
            store_share(
                &reloaded,
                alice.did(),
                &[3u8; 16],
                &share,
                &verifier,
                "code"
            )
            .is_ok()
        );

        // A second live share now hits the cap of 2 (1 active tombstone + 1 live share).
        let verifier_4 = fetch_verifier(alice.did(), &[4u8; 16], &[0x44u8; 32]);
        let err = store_share(
            &reloaded,
            alice.did(),
            &[4u8; 16],
            &share,
            &verifier_4,
            "code",
        )
        .unwrap_err();
        assert!(matches!(
            err,
            RecoveryError::Api {
                status: QUOTA_EXCEEDED_STATUS,
                code: "RecoveryTombstoneLimitReached",
                retry_after: None,
                ..
            }
        ));
    }

    #[cfg(unix)]
    #[test]
    fn tombstone_journal_enforces_0600_unix_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let journal_path = dir.path().join("tombstones.log");
        let mac_key = Zeroizing::new([0x5au8; 32]);

        // Creating a fresh tombstone journal sets mode 0600.
        let journal = TombstoneJournal::open(&journal_path, mac_key.clone()).unwrap();
        drop(journal);
        let mode = std::fs::metadata(&journal_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "expected 0o600, got {mode:#o}");

        // Widening permissions to 0644 causes TombstoneJournal::open to reject it.
        std::fs::set_permissions(&journal_path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let err = TombstoneJournal::open(&journal_path, mac_key.clone());
        assert!(matches!(err, Err(RecoveryError::Config(_))));

        // Restoring 0600 allows reopening.
        std::fs::set_permissions(&journal_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(TombstoneJournal::open(&journal_path, mac_key).is_ok());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn tombstone_journal_upgrade_restart_preserves_nonempty_journal_contents() {
        use std::os::unix::fs::PermissionsExt;

        let alice = TestCaller::new("did:plc:upgradealice234567234567");
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("recovery.db");
        let tombstone_path = dir.path().join("tombstones.log");

        let make_config = || RecoveryConfig {
            service_did: SERVICE_DID.to_owned(),
            service_endpoint: None,
            db_path: Some(db_path.clone()),
            tombstone_path: tombstone_path.clone(),
            ed_signing_seed: Zeroizing::new([0x11; 32]),
            kem_secret: Zeroizing::new([0x22; 32]),
            scrub_legacy_keys: false,
            kek_id: "test-kek".to_owned(),
            kek_bytes: Zeroizing::new(vec![0x5a; 32]),
            max_bad_attempts: MAX_BAD_ATTEMPTS,
            lockout_secs: DEFAULT_LOCKOUT_SECS,
            rate_limiter_max_entries: DEFAULT_RATE_LIMITER_MAX_ENTRIES,
            trusted_proxies: Vec::new(),
            max_tombstones_per_did: DEFAULT_MAX_TOMBSTONES_PER_DID,
            max_tombstones_total: DEFAULT_MAX_TOMBSTONES_TOTAL,
            backup_retention_secs: DEFAULT_BACKUP_RETENTION_SECS,
            tombstone_retention_secs: DEFAULT_TOMBSTONE_RETENTION_SECS,
            key_resolver: TestCaller::key_resolver(&[&alice]),
        };

        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let token = [0x44u8; 32];
        let vid1 = [0x01u8; 16];
        let vid2 = [0x02u8; 16];

        // 1. Populate a nonempty tombstone journal via normal server operation, then stop.
        let initial_state = RecoveryState::open(make_config()).unwrap();
        let server = RecoveryServer::serve_on("127.0.0.1:0", initial_state)
            .await
            .unwrap();
        let base = server.base_url().to_owned();
        assert_eq!(
            put_share_http(&client, &base, &alice, vid1, token)
                .await
                .status(),
            StatusCode::OK
        );
        assert_eq!(
            put_share_http(&client, &base, &alice, vid2, token)
                .await
                .status(),
            StatusCode::OK
        );
        assert_eq!(
            delete_share_http(&client, &base, &alice, vid1)
                .await
                .status(),
            StatusCode::OK
        );
        server.shutdown().await;

        let original_bytes = std::fs::read(&tombstone_path).unwrap();
        let original_text = std::str::from_utf8(&original_bytes).unwrap();
        assert_eq!(
            original_text.lines().count(),
            2,
            "pre-existing journal should contain header plus one tombstone entry"
        );

        // 2. Simulate an earlier version's umask-inherited broader file mode (0644).
        std::fs::set_permissions(&tombstone_path, std::fs::Permissions::from_mode(0o644)).unwrap();

        // Startup must fail closed without modifying the journal file.
        let err = match RecoveryState::open(make_config()) {
            Ok(_) => panic!("expected 0644 tombstone journal to fail startup validation"),
            Err(err) => err,
        };
        assert!(
            matches!(&err, RecoveryError::Config(msg) if msg.contains("group/other")),
            "expected Config error about group/other permissions, got {err:?}"
        );
        assert_eq!(
            std::fs::read(&tombstone_path).unwrap(),
            original_bytes,
            "failed startup must not modify journal contents"
        );

        // 3. Follow the supported upgrade procedure: tighten permissions in place to 0600.
        std::fs::set_permissions(&tombstone_path, std::fs::Permissions::from_mode(0o600)).unwrap();

        // 4. Restart using the pre-existing nonempty journal and verify contents & enforcement.
        let restarted_state = RecoveryState::open(make_config()).unwrap();
        assert_eq!(
            std::fs::read(&tombstone_path).unwrap(),
            original_bytes,
            "restart must preserve pre-existing journal contents byte-for-byte"
        );
        {
            let tombstones = restarted_state.tombstones.lock().unwrap();
            assert_eq!(tombstones.total_count(), 1);
            assert!(tombstones.contains(alice.did(), &vid1));
        }

        let restarted = RecoveryServer::serve_on("127.0.0.1:0", restarted_state)
            .await
            .unwrap();
        let rbase = restarted.base_url().to_owned();

        // Pre-existing tombstone for vid1 is still enforced (cannot resurrect).
        assert_eq!(
            put_share_http(&client, &rbase, &alice, vid1, token)
                .await
                .status(),
            StatusCode::CONFLICT
        );

        // Pre-existing live share vid2 remains readable.
        let eph_pk = RecoveryTransitKeypair::generate()
            .unwrap()
            .public_key_bytes();
        assert_eq!(
            get_share_http(&client, &rbase, &alice, vid2, token, &eph_pk, None)
                .await
                .status(),
            StatusCode::OK
        );

        // Appending a new tombstone after restart preserves all prior journal bytes verbatim.
        assert_eq!(
            delete_share_http(&client, &rbase, &alice, vid2)
                .await
                .status(),
            StatusCode::OK
        );
        let updated_bytes = std::fs::read(&tombstone_path).unwrap();
        assert!(
            updated_bytes.starts_with(&original_bytes),
            "new tombstone entries must append without altering pre-existing journal bytes"
        );
        assert_eq!(
            std::str::from_utf8(&updated_bytes).unwrap().lines().count(),
            3
        );
        assert_eq!(
            restarted.state().tombstones.lock().unwrap().total_count(),
            2
        );
        restarted.shutdown().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_invalid_get_requests_never_exceed_max_bad_attempts_per_did() {
        use axum::body::Body;
        use axum::http::{Method, Request};
        use tower::ServiceExt as _;

        let alice = TestCaller::new("did:plc:aliceconcurrentdidtestaa");
        let dir = tempfile::tempdir().unwrap();
        let state = RecoveryState::open(RecoveryConfig {
            service_did: SERVICE_DID.to_owned(),
            service_endpoint: None,
            db_path: None,
            tombstone_path: dir.path().join("tombstones.log"),
            ed_signing_seed: Zeroizing::new([0x11; 32]),
            kem_secret: Zeroizing::new([0x22; 32]),
            scrub_legacy_keys: false,
            kek_id: "test-kek".to_owned(),
            kek_bytes: Zeroizing::new(vec![0x5a; 32]),
            max_bad_attempts: MAX_BAD_ATTEMPTS,
            lockout_secs: DEFAULT_LOCKOUT_SECS,
            rate_limiter_max_entries: DEFAULT_RATE_LIMITER_MAX_ENTRIES,
            trusted_proxies: Vec::new(),
            max_tombstones_per_did: DEFAULT_MAX_TOMBSTONES_PER_DID,
            max_tombstones_total: DEFAULT_MAX_TOMBSTONES_TOTAL,
            backup_retention_secs: DEFAULT_BACKUP_RETENTION_SECS,
            tombstone_retention_secs: DEFAULT_TOMBSTONE_RETENTION_SECS,
            key_resolver: TestCaller::key_resolver(&[&alice]),
        })
        .unwrap();

        let vid = [0x42u8; 16];
        let good_token = [0x77u8; 32];
        let bad_token = [0x01u8; 32];
        let verifier = fetch_verifier(alice.did(), &vid, &good_token);
        store_share(&state, alice.did(), &vid, &[0x99; 32], &verifier, "code").unwrap();

        // Hold the in-memory DB lock so all 20 concurrent requests race through reservation
        // before any of them can finish state.db.read.
        let (locked_tx, locked_rx) = std::sync::mpsc::channel::<()>();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let state_for_db = Arc::clone(&state);
        let db_holder = std::thread::spawn(move || {
            let _guard = state_for_db.db.writer_lock();
            locked_tx.send(()).unwrap();
            release_rx.recv().unwrap();
        });
        locked_rx.recv().unwrap();

        let eph_pk = RecoveryTransitKeypair::generate()
            .unwrap()
            .public_key_bytes();
        let barrier = Arc::new(tokio::sync::Barrier::new(20));
        let mut handles = Vec::with_capacity(20);
        for _ in 0..20 {
            let state = Arc::clone(&state);
            let bearer = alice.bearer(SERVICE_DID, GET_RECOVERY_SHARE);
            let barrier = Arc::clone(&barrier);
            handles.push(tokio::spawn(async move {
                barrier.wait().await;
                let body = json!({
                    "vdeviceId": AtBytes(vid.to_vec()),
                    "fetchToken": AtBytes(bad_token.to_vec()),
                    "recipientPublicKey": AtBytes(eph_pk.to_vec()),
                });
                let req = Request::builder()
                    .method(Method::POST)
                    .uri(format!("/xrpc/{GET_RECOVERY_SHARE}"))
                    .header("authorization", bearer)
                    .body(Body::from(body.to_string()))
                    .unwrap();
                router(state).oneshot(req).await.unwrap().status()
            }));
        }

        // Wait until the 5 allowed slots are reserved in-flight, then release the DB lock.
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            let in_flight = state
                .limiter
                .lock()
                .unwrap()
                .by_did
                .get(alice.did())
                .map_or(0, |w| w.in_flight);
            if in_flight == MAX_BAD_ATTEMPTS {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "expected {MAX_BAD_ATTEMPTS} in-flight reservations, saw {in_flight}"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        release_tx.send(()).unwrap();
        db_holder.join().unwrap();

        let mut not_found = 0u32;
        let mut rate_limited = 0u32;
        for h in handles {
            match h.await.unwrap() {
                StatusCode::NOT_FOUND => not_found += 1,
                StatusCode::TOO_MANY_REQUESTS => rate_limited += 1,
                other => panic!("unexpected status {other}"),
            }
        }
        assert_eq!(not_found, MAX_BAD_ATTEMPTS);
        assert_eq!(rate_limited, 20 - MAX_BAD_ATTEMPTS);

        let window = state
            .limiter
            .lock()
            .unwrap()
            .by_did
            .get(alice.did())
            .cloned()
            .expect("DID window should exist");
        assert_eq!(window.in_flight, 0);
        assert_eq!(window.failures, MAX_BAD_ATTEMPTS);
        assert!(window.locked_until.is_some());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_invalid_get_requests_never_exceed_max_bad_attempts_per_ip() {
        use axum::body::Body;
        use axum::http::{Method, Request};
        use tower::ServiceExt as _;

        let callers: Vec<TestCaller> = (0..20usize)
            .map(|i| {
                let c = (b'a' + (i as u8)) as char;
                TestCaller::new(&format!(
                    "did:plc:ipbursttest{c}{c}{c}{c}{c}{c}{c}{c}{c}{c}{c}{c}{c}"
                ))
            })
            .collect();
        let caller_refs: Vec<&TestCaller> = callers.iter().collect();
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("concurrent-ip.db");
        let state = RecoveryState::open(RecoveryConfig {
            service_did: SERVICE_DID.to_owned(),
            service_endpoint: None,
            db_path: Some(db_path),
            tombstone_path: dir.path().join("tombstones.log"),
            ed_signing_seed: Zeroizing::new([0x11; 32]),
            kem_secret: Zeroizing::new([0x22; 32]),
            scrub_legacy_keys: false,
            kek_id: "test-kek".to_owned(),
            kek_bytes: Zeroizing::new(vec![0x5a; 32]),
            max_bad_attempts: MAX_BAD_ATTEMPTS,
            lockout_secs: DEFAULT_LOCKOUT_SECS,
            rate_limiter_max_entries: DEFAULT_RATE_LIMITER_MAX_ENTRIES,
            trusted_proxies: parse_trusted_proxies("127.0.0.1/32").unwrap(),
            max_tombstones_per_did: DEFAULT_MAX_TOMBSTONES_PER_DID,
            max_tombstones_total: DEFAULT_MAX_TOMBSTONES_TOTAL,
            backup_retention_secs: DEFAULT_BACKUP_RETENTION_SECS,
            tombstone_retention_secs: DEFAULT_TOMBSTONE_RETENTION_SECS,
            key_resolver: TestCaller::key_resolver(&caller_refs),
        })
        .unwrap();

        let eph_pk = RecoveryTransitKeypair::generate()
            .unwrap()
            .public_key_bytes();
        let peer_addr: SocketAddr = "127.0.0.1:50000".parse().unwrap();
        let barrier = Arc::new(tokio::sync::Barrier::new(20));
        let mut handles = Vec::with_capacity(20);
        for caller in &callers {
            let state = Arc::clone(&state);
            let bearer = caller.bearer(SERVICE_DID, GET_RECOVERY_SHARE);
            let barrier = Arc::clone(&barrier);
            handles.push(tokio::spawn(async move {
                barrier.wait().await;
                let body = json!({
                    "vdeviceId": AtBytes(vec![0x55; 16]),
                    "fetchToken": AtBytes(vec![0x01; 32]),
                    "recipientPublicKey": AtBytes(eph_pk.to_vec()),
                });
                let mut req = Request::builder()
                    .method(Method::POST)
                    .uri(format!("/xrpc/{GET_RECOVERY_SHARE}"))
                    .header("authorization", bearer)
                    .header("x-forwarded-for", "203.0.113.77")
                    .body(Body::from(body.to_string()))
                    .unwrap();
                req.extensions_mut().insert(ConnectInfo(peer_addr));
                router(state).oneshot(req).await.unwrap().status()
            }));
        }

        let mut not_found = 0u32;
        let mut rate_limited = 0u32;
        for h in handles {
            match h.await.unwrap() {
                StatusCode::NOT_FOUND => not_found += 1,
                StatusCode::TOO_MANY_REQUESTS => rate_limited += 1,
                other => panic!("unexpected status {other}"),
            }
        }
        assert_eq!(not_found, MAX_BAD_ATTEMPTS);
        assert_eq!(rate_limited, 20 - MAX_BAD_ATTEMPTS);

        let ip_window = state
            .limiter
            .lock()
            .unwrap()
            .by_ip
            .get("203.0.113.77")
            .cloned()
            .expect("IP window should exist");
        assert_eq!(ip_window.in_flight, 0);
        assert_eq!(ip_window.failures, MAX_BAD_ATTEMPTS);
        assert!(ip_window.locked_until.is_some());
    }

    #[tokio::test]
    async fn valid_get_releases_reservation_and_clears_did_window_and_drop_refunds() {
        let alice = TestCaller::new("did:plc:alicereservationtestaaaa");
        let dir = tempfile::tempdir().unwrap();
        let state = RecoveryState::open(RecoveryConfig {
            service_did: SERVICE_DID.to_owned(),
            service_endpoint: None,
            db_path: None,
            tombstone_path: dir.path().join("tombstones.log"),
            ed_signing_seed: Zeroizing::new([0x11; 32]),
            kem_secret: Zeroizing::new([0x22; 32]),
            scrub_legacy_keys: false,
            kek_id: "test-kek".to_owned(),
            kek_bytes: Zeroizing::new(vec![0x5a; 32]),
            max_bad_attempts: MAX_BAD_ATTEMPTS,
            lockout_secs: DEFAULT_LOCKOUT_SECS,
            rate_limiter_max_entries: DEFAULT_RATE_LIMITER_MAX_ENTRIES,
            trusted_proxies: parse_trusted_proxies("127.0.0.1/32").unwrap(),
            max_tombstones_per_did: DEFAULT_MAX_TOMBSTONES_PER_DID,
            max_tombstones_total: DEFAULT_MAX_TOMBSTONES_TOTAL,
            backup_retention_secs: DEFAULT_BACKUP_RETENTION_SECS,
            tombstone_retention_secs: DEFAULT_TOMBSTONE_RETENTION_SECS,
            key_resolver: TestCaller::key_resolver(&[&alice]),
        })
        .unwrap();

        // Dropping an active AttemptReservation refunds in_flight for both DID and IP.
        {
            let _guard = AttemptReservation::reserve(
                Arc::clone(&state),
                alice.did().to_owned(),
                Some("203.0.113.88".to_owned()),
            )
            .unwrap();
            let limiter = state.limiter.lock().unwrap();
            assert_eq!(limiter.by_did.get(alice.did()).unwrap().in_flight, 1);
            assert_eq!(limiter.by_ip.get("203.0.113.88").unwrap().in_flight, 1);
        }
        {
            let limiter = state.limiter.lock().unwrap();
            assert!(!limiter.by_did.contains_key(alice.did()));
            assert!(!limiter.by_ip.contains_key("203.0.113.88"));
        }

        let server = RecoveryServer::serve_on("127.0.0.1:0", Arc::clone(&state))
            .await
            .unwrap();
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let base = server.base_url().to_owned();

        let vid = [0x31u8; 16];
        let good_token = [0x44u8; 32];
        let bad_token = [0x01u8; 32];
        assert_eq!(
            put_share_http(&client, &base, &alice, vid, good_token)
                .await
                .status(),
            StatusCode::OK
        );

        let eph_pk = RecoveryTransitKeypair::generate()
            .unwrap()
            .public_key_bytes();
        // Record 4 bad attempts (just under MAX_BAD_ATTEMPTS = 5).
        for _ in 0..(MAX_BAD_ATTEMPTS - 1) {
            let res = get_share_http(
                &client,
                &base,
                &alice,
                vid,
                bad_token,
                &eph_pk,
                Some("203.0.113.89"),
            )
            .await;
            assert_eq!(res.status(), StatusCode::NOT_FOUND);
        }
        assert_eq!(
            state
                .limiter
                .lock()
                .unwrap()
                .by_did
                .get(alice.did())
                .unwrap()
                .failures,
            MAX_BAD_ATTEMPTS - 1
        );

        // A valid request succeeds, releases its reservation, and clears Alice's DID failure window.
        let ok = get_share_http(
            &client,
            &base,
            &alice,
            vid,
            good_token,
            &eph_pk,
            Some("203.0.113.90"),
        )
        .await;
        assert_eq!(ok.status(), StatusCode::OK);
        {
            let limiter = state.limiter.lock().unwrap();
            assert!(!limiter.by_did.contains_key(alice.did()));
            assert!(!limiter.by_ip.contains_key("203.0.113.90"));
        }

        // Alice can now make another full window of attempts before DID lockout engages.
        for _ in 0..MAX_BAD_ATTEMPTS {
            let res = get_share_http(
                &client,
                &base,
                &alice,
                vid,
                bad_token,
                &eph_pk,
                Some("203.0.113.91"),
            )
            .await;
            assert_eq!(res.status(), StatusCode::NOT_FOUND);
        }
        let locked = get_share_http(
            &client,
            &base,
            &alice,
            vid,
            good_token,
            &eph_pk,
            Some("203.0.113.92"),
        )
        .await;
        assert_eq!(locked.status(), StatusCode::TOO_MANY_REQUESTS);

        server.shutdown().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cancelled_get_request_refunds_in_flight_reservation() {
        use axum::body::Body;
        use axum::http::{Method, Request};
        use tower::ServiceExt as _;

        let alice = TestCaller::new("did:plc:alicecanceltestaaaaaaaaa");
        let dir = tempfile::tempdir().unwrap();
        let state = RecoveryState::open(RecoveryConfig {
            service_did: SERVICE_DID.to_owned(),
            service_endpoint: None,
            db_path: None,
            tombstone_path: dir.path().join("tombstones.log"),
            ed_signing_seed: Zeroizing::new([0x11; 32]),
            kem_secret: Zeroizing::new([0x22; 32]),
            scrub_legacy_keys: false,
            kek_id: "test-kek".to_owned(),
            kek_bytes: Zeroizing::new(vec![0x5a; 32]),
            max_bad_attempts: MAX_BAD_ATTEMPTS,
            lockout_secs: DEFAULT_LOCKOUT_SECS,
            rate_limiter_max_entries: DEFAULT_RATE_LIMITER_MAX_ENTRIES,
            trusted_proxies: parse_trusted_proxies("127.0.0.1/32").unwrap(),
            max_tombstones_per_did: DEFAULT_MAX_TOMBSTONES_PER_DID,
            max_tombstones_total: DEFAULT_MAX_TOMBSTONES_TOTAL,
            backup_retention_secs: DEFAULT_BACKUP_RETENTION_SECS,
            tombstone_retention_secs: DEFAULT_TOMBSTONE_RETENTION_SECS,
            key_resolver: TestCaller::key_resolver(&[&alice]),
        })
        .unwrap();

        // Hold the in-memory DB lock so the request parks at state.db.read after reserving.
        let (locked_tx, locked_rx) = std::sync::mpsc::channel::<()>();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let state_for_db = Arc::clone(&state);
        let db_holder = std::thread::spawn(move || {
            let _guard = state_for_db.db.writer_lock();
            locked_tx.send(()).unwrap();
            release_rx.recv().unwrap();
        });
        locked_rx.recv().unwrap();

        let eph_pk = RecoveryTransitKeypair::generate()
            .unwrap()
            .public_key_bytes();
        let peer_addr: SocketAddr = "127.0.0.1:41000".parse().unwrap();
        let body = json!({
            "vdeviceId": AtBytes(vec![0x11; 16]),
            "fetchToken": AtBytes(vec![0x01; 32]),
            "recipientPublicKey": AtBytes(eph_pk.to_vec()),
        });
        let mut req = Request::builder()
            .method(Method::POST)
            .uri(format!("/xrpc/{GET_RECOVERY_SHARE}"))
            .header(
                "authorization",
                alice.bearer(SERVICE_DID, GET_RECOVERY_SHARE),
            )
            .header("x-forwarded-for", "203.0.113.55")
            .body(Body::from(body.to_string()))
            .unwrap();
        req.extensions_mut().insert(ConnectInfo(peer_addr));

        let state_for_req = Arc::clone(&state);
        let handle = tokio::spawn(async move { router(state_for_req).oneshot(req).await });

        // Wait until the reservation is active in-flight for both DID and IP.
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            let (did_in_flight, ip_in_flight) = {
                let limiter = state.limiter.lock().unwrap();
                (
                    limiter.by_did.get(alice.did()).map_or(0, |w| w.in_flight),
                    limiter.by_ip.get("203.0.113.55").map_or(0, |w| w.in_flight),
                )
            };
            if did_in_flight == 1 && ip_in_flight == 1 {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "expected active reservation before cancellation, saw did={did_in_flight} ip={ip_in_flight}"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }

        // Cancel the in-flight request while it is still awaiting state.db.read.
        handle.abort();
        let _ = handle.await;

        // Release the DB lock and verify AttemptReservation's Drop guard refunded both slots.
        release_tx.send(()).unwrap();
        db_holder.join().unwrap();

        let limiter = state.limiter.lock().unwrap();
        assert!(!limiter.by_did.contains_key(alice.did()));
        assert!(!limiter.by_ip.contains_key("203.0.113.55"));
    }

    #[tokio::test]
    async fn non_utf8_left_xff_header_still_rate_limits_true_client_ip() {
        use axum::body::Body;
        use axum::http::{Method, Request};
        use tower::ServiceExt as _;

        let alice = TestCaller::new("did:plc:alicenonutfaaaaaaaaaaaaa");
        let bob = TestCaller::new("did:plc:bobnonutfbbbbbbbbbbbbbbb");
        let dir = tempfile::tempdir().unwrap();
        let state = RecoveryState::open(RecoveryConfig {
            service_did: SERVICE_DID.to_owned(),
            service_endpoint: None,
            db_path: None,
            tombstone_path: dir.path().join("tombstones.log"),
            ed_signing_seed: Zeroizing::new([0x11; 32]),
            kem_secret: Zeroizing::new([0x22; 32]),
            scrub_legacy_keys: false,
            kek_id: "test-kek".to_owned(),
            kek_bytes: Zeroizing::new(vec![0x5a; 32]),
            max_bad_attempts: MAX_BAD_ATTEMPTS,
            lockout_secs: DEFAULT_LOCKOUT_SECS,
            rate_limiter_max_entries: DEFAULT_RATE_LIMITER_MAX_ENTRIES,
            trusted_proxies: parse_trusted_proxies("127.0.0.1/32, 10.0.0.0/8").unwrap(),
            max_tombstones_per_did: DEFAULT_MAX_TOMBSTONES_PER_DID,
            max_tombstones_total: DEFAULT_MAX_TOMBSTONES_TOTAL,
            backup_retention_secs: DEFAULT_BACKUP_RETENTION_SECS,
            tombstone_retention_secs: DEFAULT_TOMBSTONE_RETENTION_SECS,
            key_resolver: TestCaller::key_resolver(&[&alice, &bob]),
        })
        .unwrap();

        let peer_addr: SocketAddr = "127.0.0.1:41000".parse().unwrap();
        let eph_pk = RecoveryTransitKeypair::generate()
            .unwrap()
            .public_key_bytes();

        for _ in 0..MAX_BAD_ATTEMPTS {
            let body = json!({
                "vdeviceId": AtBytes(vec![0x11; 16]),
                "fetchToken": AtBytes(vec![0x01; 32]),
                "recipientPublicKey": AtBytes(eph_pk.to_vec()),
            });
            let mut req = Request::builder()
                .method(Method::POST)
                .uri(format!("/xrpc/{GET_RECOVERY_SHARE}"))
                .header(
                    "authorization",
                    alice.bearer(SERVICE_DID, GET_RECOVERY_SHARE),
                )
                .header(
                    "x-forwarded-for",
                    HeaderValue::from_bytes(&[0xff, 0xfe]).unwrap(),
                )
                .header("x-forwarded-for", "203.0.113.55, 10.0.0.5")
                .body(Body::from(body.to_string()))
                .unwrap();
            req.extensions_mut().insert(ConnectInfo(peer_addr));
            let res = router(Arc::clone(&state)).oneshot(req).await.unwrap();
            assert_eq!(res.status(), StatusCode::NOT_FOUND);
        }

        // Bob arriving from the same true client IP (with garbage on the left) is locked out by IP.
        let body = json!({
            "vdeviceId": AtBytes(vec![0x22; 16]),
            "fetchToken": AtBytes(vec![0x44; 32]),
            "recipientPublicKey": AtBytes(eph_pk.to_vec()),
        });
        let mut req = Request::builder()
            .method(Method::POST)
            .uri(format!("/xrpc/{GET_RECOVERY_SHARE}"))
            .header("authorization", bob.bearer(SERVICE_DID, GET_RECOVERY_SHARE))
            .header(
                "x-forwarded-for",
                HeaderValue::from_bytes(b"\xff\xfe, 203.0.113.55, 10.0.0.5").unwrap(),
            )
            .body(Body::from(body.to_string()))
            .unwrap();
        req.extensions_mut().insert(ConnectInfo(peer_addr));
        let res = router(Arc::clone(&state)).oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::TOO_MANY_REQUESTS);
    }

    #[test]
    fn shares_without_a_tombstone_journal_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("recovery.db");
        let journal = dir.path().join("tombstones.log");
        let open = |tombstone_path: &Path| {
            RecoveryState::open(RecoveryConfig {
                service_did: SERVICE_DID.to_owned(),
                service_endpoint: None,
                db_path: Some(db_path.clone()),
                tombstone_path: tombstone_path.to_path_buf(),
                ed_signing_seed: Zeroizing::new([0x55; 32]),
                kem_secret: Zeroizing::new([0x66; 32]),
                scrub_legacy_keys: false,
                kek_id: "test-kek".to_owned(),
                kek_bytes: Zeroizing::new(vec![0x5a; 32]),
                max_bad_attempts: MAX_BAD_ATTEMPTS,
                lockout_secs: DEFAULT_LOCKOUT_SECS,
                rate_limiter_max_entries: DEFAULT_RATE_LIMITER_MAX_ENTRIES,
                trusted_proxies: Vec::new(),
                max_tombstones_per_did: DEFAULT_MAX_TOMBSTONES_PER_DID,
                max_tombstones_total: DEFAULT_MAX_TOMBSTONES_TOTAL,
                backup_retention_secs: DEFAULT_BACKUP_RETENTION_SECS,
                tombstone_retention_secs: DEFAULT_TOMBSTONE_RETENTION_SECS,
                key_resolver: TestCaller::key_resolver(&[]),
            })
        };

        drop(open(&journal).unwrap());
        let missing = dir.path().join("missing.log");
        drop(open(&missing).expect("a database with no shares needs no earlier journal"));
        std::fs::remove_file(&missing).unwrap();

        Connection::open(&db_path)
            .unwrap()
            .execute(
                "INSERT INTO recovery_shares
                    (did, vdevice_id, mechanism, fetch_verifier, kek_key_id, nonce,
                     encrypted_share, created_at)
                 VALUES (?1, ?2, 'code', x'00', 'test-kek', x'00', x'00', '2026-01-01T00:00:00Z')",
                params![ALICE_DID, [7u8; 16].as_slice()],
            )
            .unwrap();

        // Twice: a refused start must not leave a journal behind that lets the next one through.
        for _ in 0..2 {
            let error = open(&missing).err().expect("missing journal must refuse");
            assert!(error.to_string().contains("tombstone journal"), "{error}");
            assert!(!missing.exists());
        }
        let empty = dir.path().join("empty.log");
        File::create(&empty).unwrap();
        assert!(open(&empty).is_err());
        assert!(open(&journal).is_ok());
    }
}
