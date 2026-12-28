//! Standalone Labyrinth epoch-head and `RecoveryCustodianBinding` transparency
//! witness service (`#labyrinth_witness`, `CB-47`, `CB-48`).

#![forbid(unsafe_code)]

mod db;

use std::fs::OpenOptions;
use std::io::ErrorKind;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use axum::{
    Json, Router,
    body::Bytes,
    extract::{RawQuery, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use chrono::{SecondsFormat, Utc};
use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};
use labyrinth_protocol::{
    EpochPublicHeader, ProtocolError, RecoveryCustodianBinding, limits::MAX_EPOCH_NUMBER,
    transcripts::push_len_prefixed, verify_epoch_public_chain,
};
use labyrinth_service_auth::{CallerAuth, CallerAuthError, ServiceAuthKeyResolver};
use rand::RngCore as _;
use rusqlite::{OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::{Value, json};
use tokio::sync::oneshot;
use zeroize::Zeroizing;

pub const WITNESS_EPOCH_DOMAIN_V1: &[u8] = b"CATBIRD-LABYRINTH-WITNESS-EPOCH-V1\0";
pub const WITNESS_CUSTODIAN_DOMAIN_V1: &[u8] = b"CATBIRD-LABYRINTH-WITNESS-CUSTODIAN-V1\0";
const MAX_CHAIN_HEADERS: usize = 1024;

/// This service's id in its DID document. A token names the bare DID or `did#id`.
const SERVICE_ID: &str = "labyrinth_witness";

// Route NSIDs. The router path and the token's required `lxm` both come from these.
const PUBLISH_EPOCH_HEAD: &str = "blue.catbird.partridge.publishEpochHead";
const PURGE_MAILBOX: &str = "blue.catbird.partridge.purgeMailbox";
const PUBLISH_CUSTODIAN_BINDING: &str = "blue.catbird.partridge.publishCustodianBinding";

#[derive(Debug, thiserror::Error)]
pub enum WitnessError {
    #[error("{code}: {message}")]
    Api {
        status: StatusCode,
        code: &'static str,
        message: String,
    },
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("configuration error: {0}")]
    Config(String),
}

impl WitnessError {
    fn api(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        Self::Api {
            status,
            code,
            message: message.into(),
        }
    }
    fn forbidden(message: impl Into<String>) -> Self {
        Self::api(StatusCode::FORBIDDEN, "Forbidden", message)
    }
    fn invalid(message: impl Into<String>) -> Self {
        Self::api(StatusCode::BAD_REQUEST, "InvalidRequest", message)
    }
    fn conflict(code: &'static str, message: impl Into<String>) -> Self {
        Self::api(StatusCode::CONFLICT, code, message)
    }
    fn not_found(code: &'static str, message: impl Into<String>) -> Self {
        Self::api(StatusCode::NOT_FOUND, code, message)
    }
    fn internal() -> Self {
        Self::api(
            StatusCode::INTERNAL_SERVER_ERROR,
            "InternalServerError",
            "internal witness server error",
        )
    }
}

impl IntoResponse for WitnessError {
    fn into_response(self) -> Response {
        match self {
            Self::Api {
                status,
                code,
                message,
            } => (status, Json(json!({ "error": code, "message": message }))).into_response(),
            Self::Sqlite(_) | Self::Io(_) | Self::Config(_) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({
                    "error": "InternalServerError",
                    "message": "internal witness storage error",
                })),
            )
                .into_response(),
        }
    }
}

impl From<CallerAuthError> for WitnessError {
    fn from(error: CallerAuthError) -> Self {
        Self::api(
            StatusCode::UNAUTHORIZED,
            error.code(),
            "a valid account service token is required",
        )
    }
}

pub type Result<T, E = WitnessError> = core::result::Result<T, E>;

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

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TransportAttestationWire {
    pub transport_pubkey: AtBytes,
    pub sig: AtBytes,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EpochPublicWire {
    pub epoch_number: u64,
    pub auth_pubkey: AtBytes,
    pub encryption_pubkey: AtBytes,
    pub signing_pubkey: AtBytes,
    pub members_hash: AtBytes,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_epoch_head: Option<AtBytes>,
    pub epoch_head: AtBytes,
    pub self_sig: AtBytes,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prev_sig: Option<AtBytes>,
    pub attestation: TransportAttestationWire,
}

fn fixed<const N: usize>(bytes: &[u8], field: &str) -> Result<[u8; N]> {
    bytes
        .try_into()
        .map_err(|_| WitnessError::invalid(format!("{field} must be {N} bytes")))
}

/// Converts to SQLite's signed integer. A plain cast would turn 2^63 and above negative.
fn sql_integer(value: u64, field: &str) -> Result<i64> {
    i64::try_from(value).map_err(|_| WitnessError::invalid(format!("{field} exceeds 2^63 - 1")))
}

impl EpochPublicWire {
    pub fn to_protocol_header(&self) -> Result<EpochPublicHeader> {
        if self.epoch_number > MAX_EPOCH_NUMBER {
            return Err(WitnessError::invalid("epochNumber exceeds 2^40"));
        }
        Ok(EpochPublicHeader {
            seq: self.epoch_number,
            auth_pubkey: fixed(&self.auth_pubkey.0, "authPubkey")?,
            encryption_pubkey: self.encryption_pubkey.0.clone(),
            signing_pubkey: fixed(&self.signing_pubkey.0, "signingPubkey")?,
            members_hash: fixed(&self.members_hash.0, "membersHash")?,
            prev_head: self
                .previous_epoch_head
                .as_ref()
                .map(|b| fixed(&b.0, "previousEpochHead"))
                .transpose()?,
            head: fixed(&self.epoch_head.0, "epochHead")?,
            self_sig: fixed(&self.self_sig.0, "selfSig")?,
            prev_sig: self
                .prev_sig
                .as_ref()
                .map(|b| fixed(&b.0, "prevSig"))
                .transpose()?,
            attestation_pubkey: fixed(
                &self.attestation.transport_pubkey.0,
                "attestation.transportPubkey",
            )?,
            attestation_sig: fixed(&self.attestation.sig.0, "attestation.sig")?,
        })
    }
}

fn is_bare_did(did: &str) -> bool {
    (did.starts_with("did:plc:") || did.starts_with("did:web:"))
        && !did.contains('#')
        && did.len() <= 256
}

fn validate_did(did: &str, label: &str) -> Result<()> {
    if !is_bare_did(did) {
        return Err(WitnessError::invalid(format!("{label} must be a bare DID")));
    }
    Ok(())
}

/// Canonical domain-separated bytes co-signed by the witness for an `EpochPublicHeader`.
pub fn witness_epoch_signing_bytes(
    witness_did: &str,
    account_did: &str,
    header: &EpochPublicHeader,
) -> Vec<u8> {
    let canonical = header.canonical_bytes();
    let mut out = Vec::with_capacity(
        WITNESS_EPOCH_DOMAIN_V1.len()
            + witness_did.len()
            + account_did.len()
            + canonical.len()
            + 16,
    );
    out.extend_from_slice(WITNESS_EPOCH_DOMAIN_V1);
    push_len_prefixed(&mut out, witness_did.as_bytes());
    push_len_prefixed(&mut out, account_did.as_bytes());
    push_len_prefixed(&mut out, &canonical);
    out
}

/// Verify a witness co-signature over an epoch head.
pub fn verify_witness_epoch_signature(
    verifying_key: &VerifyingKey,
    witness_did: &str,
    account_did: &str,
    header: &EpochPublicHeader,
    sig_bytes: &[u8],
) -> Result<()> {
    let arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| WitnessError::invalid("witness signature must be 64 bytes"))?;
    let sig = Signature::from_bytes(&arr);
    let msg = witness_epoch_signing_bytes(witness_did, account_did, header);
    verifying_key.verify_strict(&msg, &sig).map_err(|_| {
        WitnessError::api(
            StatusCode::BAD_REQUEST,
            "InvalidSignature",
            "bad witness signature",
        )
    })
}

/// Canonical domain-separated bytes co-signed by the witness for a `RecoveryCustodianBinding`.
pub fn witness_custodian_signing_bytes(
    witness_did: &str,
    binding: &RecoveryCustodianBinding,
) -> Vec<u8> {
    let canonical = binding.canonical_signable_bytes();
    let mut out = Vec::with_capacity(
        WITNESS_CUSTODIAN_DOMAIN_V1.len()
            + witness_did.len()
            + canonical.len()
            + binding.signature.len()
            + 16,
    );
    out.extend_from_slice(WITNESS_CUSTODIAN_DOMAIN_V1);
    push_len_prefixed(&mut out, witness_did.as_bytes());
    push_len_prefixed(&mut out, &canonical);
    push_len_prefixed(&mut out, &binding.signature);
    out
}

/// Verify a witness co-signature over a `RecoveryCustodianBinding`.
pub fn verify_witness_custodian_signature(
    verifying_key: &VerifyingKey,
    witness_did: &str,
    binding: &RecoveryCustodianBinding,
    sig_bytes: &[u8],
) -> Result<()> {
    let arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| WitnessError::invalid("witness signature must be 64 bytes"))?;
    let sig = Signature::from_bytes(&arr);
    let msg = witness_custodian_signing_bytes(witness_did, binding);
    verifying_key.verify_strict(&msg, &sig).map_err(|_| {
        WitnessError::api(
            StatusCode::BAD_REQUEST,
            "InvalidSignature",
            "bad witness signature",
        )
    })
}

fn map_protocol_err(err: ProtocolError) -> WitnessError {
    match err {
        ProtocolError::EpochRollback {
            latest_seq,
            floor_seq,
        } => WitnessError::conflict(
            "EpochRollback",
            format!("epoch {latest_seq} violates floor {floor_seq}"),
        ),
        ProtocolError::BadPublicKey(m) | ProtocolError::BadEpochSignature(m) => {
            WitnessError::invalid(m)
        }
        ProtocolError::MalformedEpochChain(m) => WitnessError::conflict("InvalidEpochChain", m),
        other => WitnessError::invalid(other.to_string()),
    }
}

fn validate_private_file_permissions(path: &Path, label: &str) -> Result<()> {
    let metadata = std::fs::metadata(path)
        .map_err(|e| WitnessError::Config(format!("read {label} metadata: {e}")))?;
    if !metadata.is_file() {
        return Err(WitnessError::Config(format!(
            "{label} path is not a regular file"
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err(WitnessError::Config(format!(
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
        Err(err) => Err(WitnessError::Io(err)),
    }
}

/// Decode a 32-byte Ed25519 signing seed from a 64-character hex string into zeroizing memory.
pub fn parse_signing_key_hex(hex_str: &str) -> Result<Zeroizing<[u8; 32]>> {
    let decoded = Zeroizing::new(
        hex::decode(hex_str.trim())
            .map_err(|_| WitnessError::Config("signing key must be valid hex".into()))?,
    );
    if decoded.len() != 32 {
        return Err(WitnessError::Config("signing key must be 32 bytes".into()));
    }
    let mut seed = Zeroizing::new([0u8; 32]);
    seed.copy_from_slice(&decoded);
    Ok(seed)
}

/// Load a 32-byte Ed25519 signing seed from an operator-managed `0600` file (raw 32 bytes or 64-char hex).
pub fn load_signing_key_file(path: &Path) -> Result<Zeroizing<[u8; 32]>> {
    validate_private_file_permissions(path, "signing key file")?;
    let raw = Zeroizing::new(
        std::fs::read(path)
            .map_err(|e| WitnessError::Config(format!("read signing key file: {e}")))?,
    );
    if raw.len() == 32 {
        let mut seed = Zeroizing::new([0u8; 32]);
        seed.copy_from_slice(&raw);
        return Ok(seed);
    }
    let as_str = std::str::from_utf8(&raw).map_err(|_| {
        WitnessError::Config("signing key file must contain 32 raw bytes or 64 hex chars".into())
    })?;
    parse_signing_key_hex(as_str)
}

fn validate_https_endpoint(url: &str) -> Result<String> {
    let trimmed = url.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(WitnessError::Config(
            "public service endpoint must be a valid https:// URL without whitespace".into(),
        ));
    }
    let Some(rest) = trimmed.strip_prefix("https://") else {
        return Err(WitnessError::Config(
            "public service endpoint must use the https:// scheme".into(),
        ));
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return Err(WitnessError::Config(
            "public service endpoint must include a valid host".into(),
        ));
    }
    if let Some((host, port)) = authority.rsplit_once(':')
        && !authority.ends_with(']')
        && (host.is_empty() || port.parse::<u16>().is_err())
    {
        return Err(WitnessError::Config(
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
            WitnessError::Config(
                "non-did:web service_did requires an explicit https:// service_endpoint".into(),
            )
        })?;
    validate_https_endpoint(&derived)
}

pub struct WitnessConfig {
    pub service_did: String,
    /// Optional explicit `https://` public endpoint override when different from the `did:web` origin.
    pub service_endpoint: Option<String>,
    pub db_path: Option<PathBuf>,
    /// 32-byte Ed25519 signing seed, zeroized in memory after constructing the signing key.
    pub signing_seed: Zeroizing<[u8; 32]>,
    /// When `true`, scrubs and drops any legacy `witness_config` plaintext key rows and vacuums the DB.
    pub scrub_legacy_keys: bool,
    /// Finds the signing keys that prove which account is calling.
    pub key_resolver: Arc<dyn ServiceAuthKeyResolver>,
}

pub struct WitnessState {
    service_did: String,
    key_id: String,
    service_endpoint: Mutex<String>,
    signing_key: SigningKey,
    db: db::DbPool,
    caller_auth: CallerAuth,
}

impl WitnessState {
    /// Open a configured [`WitnessState`] without storing private key material in SQLite.
    pub fn open(config: WitnessConfig) -> Result<Arc<Self>> {
        let WitnessConfig {
            service_did,
            service_endpoint,
            db_path,
            signing_seed,
            scrub_legacy_keys,
            key_resolver,
        } = config;
        validate_did(&service_did, "service_did")?;
        let resolved_endpoint =
            resolve_service_endpoint(&service_did, service_endpoint.as_deref())?;
        let key_id = format!("{service_did}#labyrinth-witness-1");

        if let Some(path) = db_path.as_deref()
            && path != Path::new(":memory:")
        {
            prepare_sqlite_file(path)?;
        }

        let db = db::DbPool::open(db_path.as_deref(), |conn| {
            let legacy_table_exists: bool = conn.query_row(
                "SELECT EXISTS (SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'witness_config')",
                [],
                |row| row.get(0),
            )?;
            if legacy_table_exists {
                let legacy_rows: i64 =
                    conn.query_row("SELECT COUNT(*) FROM witness_config", [], |row| row.get(0))?;
                if legacy_rows > 0 {
                    if !scrub_legacy_keys {
                        return Err(WitnessError::Config(
                            "legacy plaintext signing key found in witness_config table; migrate the key to a 0600 key file and restart with LABYRINTH_WITNESS_SCRUB_LEGACY_KEYS=1 (or scrub_legacy_keys = true) to scrub legacy rows".into(),
                        ));
                    }
                    conn.execute_batch(
                        "PRAGMA secure_delete = ON;
                         DELETE FROM witness_config;
                         DROP TABLE witness_config;
                         VACUUM;
                         PRAGMA wal_checkpoint(TRUNCATE);",
                    )?;
                } else {
                    conn.execute_batch("DROP TABLE witness_config;")?;
                }
            }

            conn.execute_batch(
                "CREATE TABLE IF NOT EXISTS epoch_heads (
                    did TEXT NOT NULL,
                    epoch_number INTEGER NOT NULL,
                    epoch_head BLOB NOT NULL,
                    previous_epoch_head BLOB,
                    epoch_public_json TEXT NOT NULL,
                    attestation_pubkey BLOB NOT NULL,
                    witness_sig BLOB NOT NULL,
                    received_at TEXT NOT NULL,
                    PRIMARY KEY (did, epoch_number)
                );
                CREATE TABLE IF NOT EXISTS epoch_head_floors (
                    did TEXT PRIMARY KEY,
                    max_epoch_number INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS custodian_bindings (
                    account_did TEXT NOT NULL,
                    share_generation INTEGER NOT NULL,
                    custodian_did TEXT NOT NULL,
                    prev_custodian_did TEXT,
                    epoch_number INTEGER NOT NULL,
                    signer_device_id TEXT NOT NULL,
                    signature BLOB NOT NULL,
                    binding_json TEXT NOT NULL,
                    witness_sig BLOB NOT NULL,
                    received_at TEXT NOT NULL,
                    PRIMARY KEY (account_did, share_generation)
                );",
            )?;
            Ok(())
        })?;

        let signing_key = SigningKey::from_bytes(&signing_seed);
        drop(signing_seed);

        Ok(Arc::new(Self {
            caller_auth: CallerAuth::new(&service_did, SERVICE_ID, key_resolver),
            service_did,
            key_id,
            service_endpoint: Mutex::new(resolved_endpoint),
            signing_key,
            db,
        }))
    }

    pub fn service_did(&self) -> &str {
        &self.service_did
    }

    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    pub fn verifying_key(&self) -> VerifyingKey {
        self.signing_key.verifying_key()
    }

    pub fn set_service_endpoint(&self, url: impl Into<String>) -> Result<()> {
        let validated = validate_https_endpoint(&url.into())?;
        *self.service_endpoint.lock().expect("endpoint lock") = validated;
        Ok(())
    }

    fn set_ephemeral_service_endpoint(&self, url: String) {
        *self.service_endpoint.lock().expect("endpoint lock") = url;
    }

    fn sign_epoch(&self, account_did: &str, header: &EpochPublicHeader) -> [u8; 64] {
        let msg = witness_epoch_signing_bytes(&self.service_did, account_did, header);
        self.signing_key.sign(&msg).to_bytes()
    }

    fn sign_custodian(&self, binding: &RecoveryCustodianBinding) -> [u8; 64] {
        let msg = witness_custodian_signing_bytes(&self.service_did, binding);
        self.signing_key.sign(&msg).to_bytes()
    }
}

/// Running ephemeral or configured `labyrinth-witness` HTTP server.
pub struct WitnessServer {
    addr: SocketAddr,
    base_url: String,
    state: Arc<WitnessState>,
    shutdown_tx: Option<oneshot::Sender<()>>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl WitnessServer {
    /// Start an ephemeral loopback `labyrinth-witness` HTTP server on `127.0.0.1:0`.
    pub async fn start_ephemeral(
        service_did: impl Into<String>,
        db_path_or_mem: Option<&Path>,
        key_resolver: Arc<dyn ServiceAuthKeyResolver>,
    ) -> Result<Self> {
        let mut signing_seed = Zeroizing::new([0u8; 32]);
        rand::rngs::OsRng.fill_bytes(&mut *signing_seed);
        let state = WitnessState::open(WitnessConfig {
            service_did: service_did.into(),
            service_endpoint: None,
            db_path: db_path_or_mem.map(Path::to_path_buf),
            signing_seed,
            scrub_legacy_keys: false,
            key_resolver,
        })?;
        Self::serve_on_inner("127.0.0.1:0", state, true).await
    }

    /// Start a server bound to `bind_addr` with an already-initialized [`WitnessState`].
    /// Preserves the configured HTTPS `service_endpoint` on `state`.
    pub async fn serve_on(bind_addr: &str, state: Arc<WitnessState>) -> Result<Self> {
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
        state: Arc<WitnessState>,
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
            let _ = axum::serve(listener, app)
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

    pub fn key_id(&self) -> &str {
        self.state.key_id()
    }

    pub fn verifying_key(&self) -> VerifyingKey {
        self.state.verifying_key()
    }

    pub fn public_key_bytes(&self) -> [u8; 32] {
        self.state.verifying_key().to_bytes()
    }

    pub fn state(&self) -> &Arc<WitnessState> {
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

impl Drop for WitnessServer {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

pub fn router(state: Arc<WitnessState>) -> Router {
    Router::new()
        .route("/health", get(health))
        .route("/.well-known/did.json", get(well_known_did))
        .route(
            &format!("/xrpc/{PUBLISH_EPOCH_HEAD}"),
            post(publish_epoch_head),
        )
        .route(
            "/xrpc/blue.catbird.partridge.getEpochHead",
            get(get_epoch_head),
        )
        .route(&format!("/xrpc/{PURGE_MAILBOX}"), post(purge_mailbox))
        .route(
            &format!("/xrpc/{PUBLISH_CUSTODIAN_BINDING}"),
            post(publish_custodian_binding),
        )
        .route(
            "/xrpc/blue.catbird.partridge.getCustodianBinding",
            get(get_custodian_binding),
        )
        .with_state(state)
}

fn now_rfc3339() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true)
}

/// A request may repeat its account DID, but only the verified caller's own.
fn require_own_account(caller: &str, stated: Option<&str>) -> Result<()> {
    match stated {
        Some(stated) if stated != caller => Err(WitnessError::forbidden(
            "the stated account is not the authenticated caller",
        )),
        _ => Ok(()),
    }
}

/// `GET /health`: 200 while stored data can be read, 503 otherwise.
///
/// The probe reads a table, because SQLite answers a bare `SELECT 1` without touching the file.
async fn health(State(state): State<Arc<WitnessState>>) -> Response {
    let probe = state
        .db
        .read(|conn| {
            Ok(
                conn.query_row("SELECT EXISTS (SELECT 1 FROM epoch_heads)", [], |row| {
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

async fn well_known_did(State(state): State<Arc<WitnessState>>) -> Json<Value> {
    let mut multikey = Vec::with_capacity(34);
    multikey.extend_from_slice(&[0xed, 0x01]);
    multikey.extend_from_slice(state.verifying_key().as_bytes());
    let multibase_pk = multibase::encode(multibase::Base::Base58Btc, multikey);
    let endpoint = state
        .service_endpoint
        .lock()
        .expect("endpoint lock")
        .clone();
    Json(json!({
        "@context": ["https://www.w3.org/ns/did/v1"],
        "id": state.service_did,
        "verificationMethod": [{
            "id": state.key_id,
            "type": "Multikey",
            "controller": state.service_did,
            "publicKeyMultibase": multibase_pk,
        }],
        "assertionMethod": [state.key_id],
        "service": [{
            "id": format!("#{SERVICE_ID}"),
            "type": "LabyrinthWitness",
            "serviceEndpoint": endpoint,
        }]
    }))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PublishEpochHeadIn {
    #[serde(default)]
    did: Option<String>,
    epoch: EpochPublicWire,
    #[serde(default)]
    promotion_sig: Option<AtBytes>,
}

/// The witness trusts a verified account token alone and keeps no device list, so someone holding
/// the account's sign-in session can purge the account's key history, register first keys and
/// publish a custodian binding. The 72-hour rule in `blue.catbird.partridge.purgeMailbox.json` is
/// enforced by the delivery service and not by the witness. `promotionSig` is accepted but not
/// verified by the witness.
async fn publish_epoch_head(
    State(state): State<Arc<WitnessState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<Value>> {
    let did = state
        .caller_auth
        .verify(&headers, PUBLISH_EPOCH_HEAD)
        .await?;
    let input: PublishEpochHeadIn =
        serde_json::from_slice(&body).map_err(|e| WitnessError::invalid(e.to_string()))?;
    if let Some(ref sig) = input.promotion_sig {
        fixed::<64>(&sig.0, "promotionSig")?;
    }
    require_own_account(&did, input.did.as_deref())?;
    let header = input.epoch.to_protocol_header()?;
    header.verify(&did, None).map_err(map_protocol_err)?;
    let epoch_json = serde_json::to_string(&input.epoch).map_err(|_| WitnessError::internal())?;
    let received_at = now_rfc3339();
    let seq_sql = sql_integer(header.seq, "epochNumber")?;
    let epoch_seq = header.seq;
    let epoch_head = header.head;
    let epoch_wire = input.epoch;
    let state_for_write = Arc::clone(&state);

    let (sig_bytes, final_received_at) = state
        .db
        .write(move |conn| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

            let existing: Option<(String, Vec<u8>, String)> = tx
                .query_row(
                    "SELECT epoch_public_json, witness_sig, received_at FROM epoch_heads
                     WHERE did = ?1 AND epoch_number = ?2",
                    params![&did, seq_sql],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                )
                .optional()?;
            if let Some((stored_json, stored_sig, stored_at)) = existing {
                let stored_wire: EpochPublicWire =
                    serde_json::from_str(&stored_json).map_err(|_| WitnessError::internal())?;
                if stored_wire == epoch_wire {
                    tx.commit()?;
                    return Ok((stored_sig, stored_at));
                }
                return Err(WitnessError::conflict(
                    "EpochHeadConflict",
                    "a different head is already recorded for this epoch",
                ));
            }

            let floor: Option<i64> = tx
                .query_row(
                    "SELECT max_epoch_number FROM epoch_head_floors WHERE did = ?1",
                    params![&did],
                    |row| row.get(0),
                )
                .optional()?;
            let floor = floor
                .map(|f| u64::try_from(f).map_err(|_| WitnessError::internal()))
                .transpose()?;

            let latest: Option<(i64, String)> = tx
                .query_row(
                    "SELECT epoch_number, epoch_public_json FROM epoch_heads
                     WHERE did = ?1 ORDER BY epoch_number DESC LIMIT 1",
                    params![&did],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .optional()?;

            match latest {
                Some((latest_seq, latest_json)) => {
                    let latest_seq =
                        u64::try_from(latest_seq).map_err(|_| WitnessError::internal())?;
                    if header.seq < latest_seq {
                        return Err(WitnessError::conflict(
                            "EpochRollback",
                            format!("epoch {} < latest {}", header.seq, latest_seq),
                        ));
                    }
                    if header.seq != latest_seq + 1 {
                        return Err(WitnessError::conflict(
                            "InvalidEpochChain",
                            format!("expected epoch {}, got {}", latest_seq + 1, header.seq),
                        ));
                    }
                    let prev_wire: EpochPublicWire =
                        serde_json::from_str(&latest_json).map_err(|_| WitnessError::internal())?;
                    let prev_header = prev_wire.to_protocol_header()?;
                    header
                        .verify(&did, Some(&prev_header))
                        .map_err(map_protocol_err)?;
                }
                None => match floor {
                    None => {
                        if header.seq != 0 || !header.is_genesis() {
                            return Err(WitnessError::conflict(
                                "InvalidEpochChain",
                                "initial epoch head must be genesis epoch 0",
                            ));
                        }
                    }
                    Some(f) => {
                        if header.seq <= f {
                            return Err(WitnessError::conflict(
                                "EpochRollback",
                                format!("epoch {} violates purge floor {}", header.seq, f),
                            ));
                        }
                        if header.seq != f + 1 || !header.is_genesis() {
                            return Err(WitnessError::conflict(
                                "InvalidEpochChain",
                                format!(
                                    "post-purge chain must restart as genesis at epoch {}",
                                    f + 1
                                ),
                            ));
                        }
                    }
                },
            }

            let witness_sig = state_for_write.sign_epoch(&did, &header);
            tx.execute(
                "INSERT INTO epoch_heads
                    (did, epoch_number, epoch_head, previous_epoch_head, epoch_public_json,
                     attestation_pubkey, witness_sig, received_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    &did,
                    seq_sql,
                    header.head.as_slice(),
                    header.prev_head.as_ref().map(|h| h.as_slice()),
                    &epoch_json,
                    header.attestation_pubkey.as_slice(),
                    witness_sig.as_slice(),
                    &received_at,
                ],
            )?;
            tx.commit()?;
            Ok((witness_sig.to_vec(), received_at))
        })
        .await?;

    Ok(Json(json!({
        "witnessDid": state.service_did,
        "witnessKeyId": state.key_id,
        "witnessSignature": AtBytes(sig_bytes),
        "epochNumber": epoch_seq,
        "epochHead": AtBytes(epoch_head.to_vec()),
        "receivedAt": final_received_at,
    })))
}

fn parse_query_params(raw: Option<&str>) -> std::collections::HashMap<String, String> {
    let mut map = std::collections::HashMap::new();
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

async fn get_epoch_head(
    State(state): State<Arc<WitnessState>>,
    RawQuery(q): RawQuery,
) -> Result<Json<Value>> {
    let params_map = parse_query_params(q.as_deref());
    let did = params_map
        .get("did")
        .ok_or_else(|| WitnessError::invalid("missing did query parameter"))?;
    validate_did(did, "did")?;
    let epoch_number = params_map
        .get("epochNumber")
        .map(|s| {
            s.parse::<u64>()
                .map_err(|_| WitnessError::invalid("invalid epochNumber"))
                .and_then(|n| {
                    if n > MAX_EPOCH_NUMBER {
                        Err(WitnessError::invalid("epochNumber exceeds 2^40"))
                    } else {
                        Ok(n)
                    }
                })
        })
        .transpose()?;

    let did_owned = did.clone();
    let epoch_sql = epoch_number
        .map(|n| sql_integer(n, "epochNumber"))
        .transpose()?;
    let (target_seq, target_json, witness_sig, received_at, rows) = state
        .db
        .read(move |conn| {
            // Read target and chain rows from a single WAL snapshot, then release the reader
            // connection before JSON decoding and chain verification.
            let tx = conn.unchecked_transaction()?;
            let target: Option<(i64, String, Vec<u8>, String)> = match epoch_sql {
                Some(n) => tx
                    .query_row(
                        "SELECT epoch_number, epoch_public_json, witness_sig, received_at
                         FROM epoch_heads WHERE did = ?1 AND epoch_number = ?2",
                        params![&did_owned, n],
                        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
                    )
                    .optional()?,
                None => tx
                    .query_row(
                        "SELECT epoch_number, epoch_public_json, witness_sig, received_at
                         FROM epoch_heads WHERE did = ?1 ORDER BY epoch_number DESC LIMIT 1",
                        params![&did_owned],
                        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
                    )
                    .optional()?,
            };
            let Some((target_seq, target_json, witness_sig, received_at)) = target else {
                return Err(WitnessError::not_found(
                    "EpochNotFound",
                    "epoch head not found",
                ));
            };

            let mut stmt = tx.prepare(
                "SELECT epoch_number, epoch_public_json FROM epoch_heads
                 WHERE did = ?1 AND epoch_number <= ?2
                 ORDER BY epoch_number DESC LIMIT ?3",
            )?;
            let rows: Vec<(u64, String)> = stmt
                .query_map(
                    params![&did_owned, target_seq, MAX_CHAIN_HEADERS as i64],
                    |row| {
                        let seq: i64 = row.get(0)?;
                        let json_str: String = row.get(1)?;
                        Ok((seq as u64, json_str))
                    },
                )?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            drop(stmt);
            tx.finish()?;
            Ok((target_seq, target_json, witness_sig, received_at, rows))
        })
        .await?;

    // Single-pass JSON decoding and epoch chain verification off-lock on the blocking pool.
    let did_for_verify = did.clone();
    let (epoch_wire, chain_wires, floor_seq) = tokio::task::spawn_blocking(
        move || -> Result<(EpochPublicWire, Vec<EpochPublicWire>, u64)> {
            let mut rows = rows;
            rows.reverse();
            let floor_seq = rows.first().map(|(seq, _)| *seq).unwrap_or(0);
            let mut chain_wires = Vec::with_capacity(rows.len());
            let mut chain_headers = Vec::with_capacity(rows.len());
            let mut target_wire: Option<EpochPublicWire> = None;
            let target_seq_u64 = u64::try_from(target_seq).map_err(|_| WitnessError::internal())?;
            for (seq, raw) in rows {
                let wire: EpochPublicWire =
                    serde_json::from_str(&raw).map_err(|_| WitnessError::internal())?;
                chain_headers.push(wire.to_protocol_header()?);
                if seq == target_seq_u64 {
                    target_wire = Some(wire.clone());
                }
                chain_wires.push(wire);
            }
            verify_epoch_public_chain(&did_for_verify, &chain_headers, floor_seq)
                .map_err(map_protocol_err)?;
            let epoch_wire = match target_wire {
                Some(w) => w,
                None => serde_json::from_str(&target_json).map_err(|_| WitnessError::internal())?,
            };
            Ok((epoch_wire, chain_wires, floor_seq))
        },
    )
    .await
    .map_err(|_| WitnessError::internal())??;

    Ok(Json(json!({
        "epoch": epoch_wire,
        "chain": chain_wires,
        "floorSeq": floor_seq,
        "witnessDid": state.service_did,
        "witnessKeyId": state.key_id,
        "witnessSignature": AtBytes(witness_sig),
        "receivedAt": received_at,
    })))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PurgeMailboxIn {
    #[serde(default)]
    did: Option<String>,
}

/// The witness trusts a verified account token alone and keeps no device list, so someone holding
/// the account's sign-in session can purge the account's key history, register first keys and
/// publish a custodian binding. The 72-hour rule in `blue.catbird.partridge.purgeMailbox.json` is
/// enforced by the delivery service and not by the witness. `promotionSig` is accepted but not
/// verified by the witness.
async fn purge_mailbox(
    State(state): State<Arc<WitnessState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<Value>> {
    let did = state.caller_auth.verify(&headers, PURGE_MAILBOX).await?;
    let input: PurgeMailboxIn = if body.is_empty() {
        PurgeMailboxIn { did: None }
    } else {
        serde_json::from_slice(&body).map_err(|e| WitnessError::invalid(e.to_string()))?
    };
    require_own_account(&did, input.did.as_deref())?;
    let new_floor = state
        .db
        .write(move |conn| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

            let max_head: Option<i64> = tx
                .query_row(
                    "SELECT MAX(epoch_number) FROM epoch_heads WHERE did = ?1",
                    params![&did],
                    |row| row.get(0),
                )
                .optional()?
                .flatten();
            let cur_floor: Option<i64> = tx
                .query_row(
                    "SELECT max_epoch_number FROM epoch_head_floors WHERE did = ?1",
                    params![&did],
                    |row| row.get(0),
                )
                .optional()?;
            let new_floor = match (cur_floor, max_head) {
                (Some(a), Some(b)) => Some(a.max(b)),
                (Some(a), None) | (None, Some(a)) => Some(a),
                (None, None) => None,
            };
            if let Some(floor) = new_floor {
                tx.execute(
                    "INSERT INTO epoch_head_floors (did, max_epoch_number) VALUES (?1, ?2)
                     ON CONFLICT(did) DO UPDATE SET max_epoch_number = MAX(max_epoch_number, excluded.max_epoch_number)",
                    params![&did, floor],
                )?;
            }
            tx.execute("DELETE FROM epoch_heads WHERE did = ?1", params![&did])?;
            tx.commit()?;
            Ok(new_floor)
        })
        .await?;

    let restart_epoch_number = new_floor.map_or(0u64, |f| (f as u64).saturating_add(1));
    Ok(Json(json!({
        "restartEpochNumber": restart_epoch_number,
    })))
}

#[derive(Deserialize)]
#[serde(untagged)]
enum PublishCustodianInput {
    Wrapped { binding: RecoveryCustodianBinding },
    Bare(RecoveryCustodianBinding),
}

async fn publish_custodian_binding(
    State(state): State<Arc<WitnessState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<Value>> {
    let did = state
        .caller_auth
        .verify(&headers, PUBLISH_CUSTODIAN_BINDING)
        .await?;
    let parsed: PublishCustodianInput =
        serde_json::from_slice(&body).map_err(|e| WitnessError::invalid(e.to_string()))?;
    let binding = match parsed {
        PublishCustodianInput::Wrapped { binding } | PublishCustodianInput::Bare(binding) => {
            binding
        }
    };
    require_own_account(&did, Some(&binding.account_did))?;
    binding.validate_structure().map_err(map_protocol_err)?;
    let share_generation = sql_integer(binding.share_generation, "share_generation")?;
    let epoch_number = sql_integer(binding.epoch_number, "epoch_number")?;
    let received_at = now_rfc3339();
    let binding_json = serde_json::to_string(&binding).map_err(|_| WitnessError::internal())?;
    let state_for_write = Arc::clone(&state);

    let (binding, witness_sig, final_received_at) = state
        .db
        .write(move |conn| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

            let attested_pk: Option<Vec<u8>> = tx
                .query_row(
                    "SELECT attestation_pubkey FROM epoch_heads
                     WHERE did = ?1 AND epoch_number = ?2",
                    params![&binding.account_did, epoch_number],
                    |row| row.get(0),
                )
                .optional()?;
            let Some(attested_pk_bytes) = attested_pk else {
                return Err(WitnessError::api(
                    StatusCode::BAD_REQUEST,
                    "EpochNotFound",
                    format!(
                        "no witnessed epoch {} found for {}",
                        binding.epoch_number, binding.account_did
                    ),
                ));
            };
            let attested_pk_arr: [u8; 32] = attested_pk_bytes
                .as_slice()
                .try_into()
                .map_err(|_| WitnessError::internal())?;
            binding
                .verify_bytes(&attested_pk_arr)
                .map_err(map_protocol_err)?;

            let latest_row: Option<(String, Vec<u8>, String)> = tx
                .query_row(
                    "SELECT binding_json, witness_sig, received_at FROM custodian_bindings
                     WHERE account_did = ?1 ORDER BY share_generation DESC LIMIT 1",
                    params![&binding.account_did],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                )
                .optional()?;
            let prev = if let Some((prev_json, prev_witness_sig, prev_received_at)) = latest_row {
                let prev_binding: RecoveryCustodianBinding =
                    serde_json::from_str(&prev_json).map_err(|_| WitnessError::internal())?;
                if prev_binding == binding {
                    tx.commit()?;
                    return Ok((binding, prev_witness_sig, prev_received_at));
                }
                Some(prev_binding)
            } else {
                None
            };

            // Only the newest epoch's key may name a custodian, so replacing a key withdraws its say.
            // This follows the retry branch above, so repeating a recorded binding still succeeds.
            let latest_epoch: i64 = tx.query_row(
                "SELECT MAX(epoch_number) FROM epoch_heads WHERE did = ?1",
                params![&binding.account_did],
                |row| row.get(0),
            )?;
            if epoch_number < latest_epoch {
                return Err(WitnessError::conflict(
                    "StaleEpoch",
                    format!("epoch {epoch_number} was superseded by epoch {latest_epoch}"),
                ));
            }

            RecoveryCustodianBinding::validate_transition(prev.as_ref(), &binding)
                .map_err(map_protocol_err)?;

            let witness_sig = state_for_write.sign_custodian(&binding);
            tx.execute(
                "INSERT INTO custodian_bindings
                    (account_did, share_generation, custodian_did, prev_custodian_did, epoch_number,
                     signer_device_id, signature, binding_json, witness_sig, received_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                params![
                    &binding.account_did,
                    share_generation,
                    &binding.custodian_did,
                    binding.prev_custodian_did.as_deref(),
                    epoch_number,
                    &binding.signer_device_id,
                    binding.signature.as_slice(),
                    &binding_json,
                    witness_sig.as_slice(),
                    &received_at,
                ],
            )?;
            tx.commit()?;
            Ok((binding, witness_sig.to_vec(), received_at))
        })
        .await?;

    Ok(Json(json!({
        "binding": binding,
        "witnessDid": state.service_did,
        "witnessKeyId": state.key_id,
        "witnessSignature": AtBytes(witness_sig),
        "receivedAt": final_received_at,
    })))
}

async fn get_custodian_binding(
    State(state): State<Arc<WitnessState>>,
    RawQuery(q): RawQuery,
) -> Result<Json<Value>> {
    let params_map = parse_query_params(q.as_deref());
    let did = params_map
        .get("did")
        .or_else(|| params_map.get("accountDid"))
        .ok_or_else(|| WitnessError::invalid("missing did query parameter"))?;
    validate_did(did, "did")?;

    let did_owned = did.clone();
    let row: Option<(String, Vec<u8>, String)> = state
        .db
        .read(move |conn| {
            conn.query_row(
                "SELECT binding_json, witness_sig, received_at FROM custodian_bindings
                 WHERE account_did = ?1 ORDER BY share_generation DESC LIMIT 1",
                params![&did_owned],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()
            .map_err(WitnessError::from)
        })
        .await?;
    let Some((binding_json, witness_sig, received_at)) = row else {
        return Err(WitnessError::not_found(
            "CustodianBindingNotFound",
            "custodian binding not found",
        ));
    };
    let binding: RecoveryCustodianBinding =
        serde_json::from_str(&binding_json).map_err(|_| WitnessError::internal())?;
    Ok(Json(json!({
        "binding": binding,
        "witnessDid": state.service_did,
        "witnessKeyId": state.key_id,
        "witnessSignature": AtBytes(witness_sig),
        "receivedAt": received_at,
    })))
}

#[cfg(test)]
mod caller_auth_tests;

#[cfg(test)]
mod tests {
    use super::caller_auth_tests::{Fixture, VICTIM_DID};
    use super::*;
    use curve25519_dalek::{
        edwards::EdwardsPoint,
        montgomery::MontgomeryPoint,
        scalar::{Scalar, clamp_integer},
    };
    use ed25519_dalek::SigningKey;
    use labyrinth_protocol::{
        MemberBinding, compute_epoch_head, compute_members_hash,
        limits::HAWK_ENC_PUBKEY_LEN,
        transcripts::{EPOCH_ATTEST_PREFIX, EPOCH_PREV_SIG_PREFIX, EPOCH_SELF_SIG_PREFIX},
    };
    use labyrinth_service_auth::test_support::TestCaller;
    use rusqlite::Connection;
    use sha2::{Digest as _, Sha512};

    const SERVICE_DID: &str = "did:web:witness.catbird.blue";
    const ALICE_DID: &str = "did:plc:alicealicealicealicealic";

    fn test_xeddsa_sign(secret: &[u8; 32], msg: &[u8], z: &[u8; 64]) -> ([u8; 32], [u8; 64]) {
        let clamped = clamp_integer(*secret);
        let mut a = Scalar::from_bytes_mod_order(clamped);
        let e = EdwardsPoint::mul_base(&a);
        let (a_point, a_scalar) = if (e.compress().as_bytes()[31] >> 7) == 1 {
            a = -a;
            (-e, a)
        } else {
            (e, a)
        };
        let a_bytes = a_point.compress().to_bytes();

        let mut hash1_prefix = [0xffu8; 32];
        hash1_prefix[0] = 0xfe;
        let mut h1 = Sha512::new();
        h1.update(hash1_prefix);
        h1.update(a_scalar.as_bytes());
        h1.update(msg);
        h1.update(z);
        let wide_r: [u8; 64] = h1.finalize().into();
        let r = Scalar::from_bytes_mod_order_wide(&wide_r);
        let r_bytes = EdwardsPoint::mul_base(&r).compress().to_bytes();

        let mut hc = Sha512::new();
        hc.update(r_bytes);
        hc.update(a_bytes);
        hc.update(msg);
        let wide_h: [u8; 64] = hc.finalize().into();
        let h = Scalar::from_bytes_mod_order_wide(&wide_h);
        let s = r + h * a_scalar;

        let mut sig = [0u8; 64];
        sig[..32].copy_from_slice(&r_bytes);
        sig[32..].copy_from_slice(s.as_bytes());
        let mont_pub = MontgomeryPoint::mul_base_clamped(*secret).to_bytes();
        (mont_pub, sig)
    }

    pub(super) fn make_epoch_wire(
        did: &str,
        seq: u64,
        transport_sk: &SigningKey,
        prev_head: Option<[u8; 32]>,
        prev_sig_priv: Option<&[u8; 32]>,
        seed: u8,
    ) -> (EpochPublicWire, [u8; 32], [u8; 32]) {
        let auth_pub = [seed; 32];
        let enc_pub = vec![seed.wrapping_add(1); HAWK_ENC_PUBKEY_LEN];
        let sig_priv = [seed.wrapping_add(2); 32];
        let (sig_pub, _) = test_xeddsa_sign(&sig_priv, b"probe", &[0u8; 64]);
        let members_hash = compute_members_hash(&[MemberBinding {
            device_key_pub: [seed.wrapping_add(3); 32],
            epoch_storage_key_pub: enc_pub.clone(),
            is_virtual: false,
        }])
        .unwrap();
        let head = compute_epoch_head(
            seq,
            &auth_pub,
            &enc_pub,
            &sig_pub,
            &members_hash,
            prev_head.as_ref(),
            did,
        );
        let self_msg = [EPOCH_SELF_SIG_PREFIX, head.as_slice()].concat();
        let (_, self_sig) = test_xeddsa_sign(&sig_priv, &self_msg, &[seed; 64]);
        let prev_sig = prev_sig_priv.map(|psk| {
            let prev_msg = [EPOCH_PREV_SIG_PREFIX, head.as_slice()].concat();
            AtBytes(test_xeddsa_sign(psk, &prev_msg, &[seed; 64]).1.to_vec())
        });
        let attest_msg = [format!("{EPOCH_ATTEST_PREFIX}{did}:").as_bytes(), &head].concat();
        let attest_sig = transport_sk.sign(&attest_msg).to_bytes();
        let wire = EpochPublicWire {
            epoch_number: seq,
            auth_pubkey: AtBytes(auth_pub.to_vec()),
            encryption_pubkey: AtBytes(enc_pub),
            signing_pubkey: AtBytes(sig_pub.to_vec()),
            members_hash: AtBytes(members_hash.to_vec()),
            previous_epoch_head: prev_head.map(|h| AtBytes(h.to_vec())),
            epoch_head: AtBytes(head.to_vec()),
            self_sig: AtBytes(self_sig.to_vec()),
            prev_sig,
            attestation: TransportAttestationWire {
                transport_pubkey: AtBytes(transport_sk.verifying_key().to_bytes().to_vec()),
                sig: AtBytes(attest_sig.to_vec()),
            },
        };
        (wire, head, sig_priv)
    }

    #[tokio::test]
    async fn witness_http_monotonic_chain_fork_purge_and_custodian_binding() {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        let alice = TestCaller::new(ALICE_DID);
        let bearer = |nsid| alice.bearer(SERVICE_DID, nsid);
        let server = WitnessServer::start_ephemeral(
            SERVICE_DID,
            Some(tmp.path()),
            TestCaller::key_resolver(&[&alice]),
        )
        .await
        .unwrap();
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let base = server.base_url().to_owned();

        // 1. /.well-known/did.json
        let did_doc: Value = client
            .get(format!("{base}/.well-known/did.json"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(did_doc["id"], SERVICE_DID);
        assert_eq!(did_doc["verificationMethod"][0]["type"], "Multikey");

        // 2. Monotonic epoch head chain (0 -> 1 -> 2)
        let t_sk = SigningKey::from_bytes(&[0x44u8; 32]);
        let (e0, h0, s0) = make_epoch_wire(ALICE_DID, 0, &t_sk, None, None, 10);
        let (e1, h1, s1) = make_epoch_wire(ALICE_DID, 1, &t_sk, Some(h0), Some(&s0), 20);
        let (e2, _h2, _s2) = make_epoch_wire(ALICE_DID, 2, &t_sk, Some(h1), Some(&s1), 30);

        for ep in [&e0, &e1, &e2] {
            let res = client
                .post(format!(
                    "{base}/xrpc/blue.catbird.partridge.publishEpochHead"
                ))
                .header("authorization", bearer(PUBLISH_EPOCH_HEAD))
                .json(&json!({ "did": ALICE_DID, "epoch": ep }))
                .send()
                .await
                .unwrap();
            assert_eq!(res.status(), StatusCode::OK);
            let body: Value = res.json().await.unwrap();
            let ws_bytes: AtBytes =
                serde_json::from_value(body["witnessSignature"].clone()).unwrap();
            let header = ep.to_protocol_header().unwrap();
            verify_witness_epoch_signature(
                &server.verifying_key(),
                server.service_did(),
                ALICE_DID,
                &header,
                &ws_bytes.0,
            )
            .unwrap();
        }

        // Idempotent re-publish succeeds.
        let idem = client
            .post(format!(
                "{base}/xrpc/blue.catbird.partridge.publishEpochHead"
            ))
            .header("authorization", bearer(PUBLISH_EPOCH_HEAD))
            .json(&json!({ "did": ALICE_DID, "epoch": &e1 }))
            .send()
            .await
            .unwrap();
        assert_eq!(idem.status(), StatusCode::OK);

        // Fork at epoch 1 is rejected with 409 Conflict.
        let (fork1, _, _) = make_epoch_wire(ALICE_DID, 1, &t_sk, Some(h0), Some(&s0), 99);
        let fork_res = client
            .post(format!(
                "{base}/xrpc/blue.catbird.partridge.publishEpochHead"
            ))
            .header("authorization", bearer(PUBLISH_EPOCH_HEAD))
            .json(&json!({ "did": ALICE_DID, "epoch": &fork1 }))
            .send()
            .await
            .unwrap();
        assert_eq!(fork_res.status(), StatusCode::CONFLICT);

        // Gap epoch (4 skipping 3) is rejected with 409 Conflict.
        let (gap4, _, _) = make_epoch_wire(ALICE_DID, 4, &t_sk, Some(h1), Some(&s1), 55);
        let gap_res = client
            .post(format!(
                "{base}/xrpc/blue.catbird.partridge.publishEpochHead"
            ))
            .header("authorization", bearer(PUBLISH_EPOCH_HEAD))
            .json(&json!({ "did": ALICE_DID, "epoch": &gap4 }))
            .send()
            .await
            .unwrap();
        assert_eq!(gap_res.status(), StatusCode::CONFLICT);

        // getEpochHead returns full chain + floorSeq + witnessSignature.
        let head_res: Value = client
            .get(format!(
                "{base}/xrpc/blue.catbird.partridge.getEpochHead?did={ALICE_DID}"
            ))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(head_res["epoch"]["epochNumber"], 2);
        assert_eq!(head_res["chain"].as_array().unwrap().len(), 3);
        assert_eq!(head_res["floorSeq"], 0);
        let ws_get: AtBytes = serde_json::from_value(head_res["witnessSignature"].clone()).unwrap();
        verify_witness_epoch_signature(
            &server.verifying_key(),
            server.service_did(),
            ALICE_DID,
            &e2.to_protocol_header().unwrap(),
            &ws_get.0,
        )
        .unwrap();

        // 3. Custodian binding: publish, verify, migrate, reject rollback & bad signature
        let mut b1 = RecoveryCustodianBinding {
            account_did: ALICE_DID.to_owned(),
            custodian_did: "did:web:rec1.catbird.test".to_owned(),
            share_generation: 1,
            prev_custodian_did: None,
            epoch_number: 2,
            signer_device_id: "dev-1".to_owned(),
            signature: Vec::new(),
        };
        b1.sign(&t_sk).unwrap();
        let pub_b1 = client
            .post(format!(
                "{base}/xrpc/blue.catbird.partridge.publishCustodianBinding"
            ))
            .header("authorization", bearer(PUBLISH_CUSTODIAN_BINDING))
            .json(&json!({ "binding": b1 }))
            .send()
            .await
            .unwrap();
        assert_eq!(pub_b1.status(), StatusCode::OK);
        let pub_b1_json: Value = pub_b1.json().await.unwrap();
        let b1_ws: AtBytes =
            serde_json::from_value(pub_b1_json["witnessSignature"].clone()).unwrap();
        verify_witness_custodian_signature(
            &server.verifying_key(),
            server.service_did(),
            &b1,
            &b1_ws.0,
        )
        .unwrap();

        // Invalid signature (signed by wrong key) must fail closed.
        let rogue_sk = SigningKey::from_bytes(&[0x77u8; 32]);
        let mut bad_sig_binding = RecoveryCustodianBinding {
            account_did: ALICE_DID.to_owned(),
            custodian_did: "did:web:evil.catbird.test".to_owned(),
            share_generation: 2,
            prev_custodian_did: Some("did:web:rec1.catbird.test".to_owned()),
            epoch_number: 2,
            signer_device_id: "dev-1".to_owned(),
            signature: Vec::new(),
        };
        bad_sig_binding.sign(&rogue_sk).unwrap();
        let bad_sig_res = client
            .post(format!(
                "{base}/xrpc/blue.catbird.partridge.publishCustodianBinding"
            ))
            .header("authorization", bearer(PUBLISH_CUSTODIAN_BINDING))
            .json(&json!({ "binding": bad_sig_binding }))
            .send()
            .await
            .unwrap();
        assert_eq!(bad_sig_res.status(), StatusCode::BAD_REQUEST);

        // Valid migration rec1 -> rec2 at generation 2 succeeds.
        let mut b2 = RecoveryCustodianBinding {
            account_did: ALICE_DID.to_owned(),
            custodian_did: "did:web:rec2.catbird.test".to_owned(),
            share_generation: 2,
            prev_custodian_did: Some("did:web:rec1.catbird.test".to_owned()),
            epoch_number: 2,
            signer_device_id: "dev-1".to_owned(),
            signature: Vec::new(),
        };
        b2.sign(&t_sk).unwrap();
        let pub_b2 = client
            .post(format!(
                "{base}/xrpc/blue.catbird.partridge.publishCustodianBinding"
            ))
            .header("authorization", bearer(PUBLISH_CUSTODIAN_BINDING))
            .json(&json!({ "binding": b2 }))
            .send()
            .await
            .unwrap();
        assert_eq!(pub_b2.status(), StatusCode::OK);

        // Rollback to share_generation 1 fails closed.
        let mut rollback_b = b1.clone();
        rollback_b.custodian_did = "did:web:rec1-again.catbird.test".to_owned();
        rollback_b.sign(&t_sk).unwrap();
        let rollback_res = client
            .post(format!(
                "{base}/xrpc/blue.catbird.partridge.publishCustodianBinding"
            ))
            .header("authorization", bearer(PUBLISH_CUSTODIAN_BINDING))
            .json(&json!({ "binding": rollback_b }))
            .send()
            .await
            .unwrap();
        assert_eq!(rollback_res.status(), StatusCode::CONFLICT);

        // getCustodianBinding returns b2 + witness signature.
        let got_b: Value = client
            .get(format!(
                "{base}/xrpc/blue.catbird.partridge.getCustodianBinding?did={ALICE_DID}"
            ))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let parsed_b: RecoveryCustodianBinding =
            serde_json::from_value(got_b["binding"].clone()).unwrap();
        assert_eq!(parsed_b, b2);
        let got_ws: AtBytes = serde_json::from_value(got_b["witnessSignature"].clone()).unwrap();
        verify_witness_custodian_signature(
            &server.verifying_key(),
            server.service_did(),
            &parsed_b,
            &got_ws.0,
        )
        .unwrap();

        // 4. purgeMailbox raises floor to 2 (restartEpochNumber = 3) and rejects rollback to <= 2.
        let purge_res: Value = client
            .post(format!("{base}/xrpc/blue.catbird.partridge.purgeMailbox"))
            .header("authorization", bearer(PURGE_MAILBOX))
            .json(&json!({ "did": ALICE_DID }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(purge_res["restartEpochNumber"], 3);

        let rollback_epoch = client
            .post(format!(
                "{base}/xrpc/blue.catbird.partridge.publishEpochHead"
            ))
            .header("authorization", bearer(PUBLISH_EPOCH_HEAD))
            .json(&json!({ "did": ALICE_DID, "epoch": &e0 }))
            .send()
            .await
            .unwrap();
        assert_eq!(rollback_epoch.status(), StatusCode::CONFLICT);

        let (e3, _, _) = make_epoch_wire(ALICE_DID, 3, &t_sk, None, None, 77);
        let restart_res = client
            .post(format!(
                "{base}/xrpc/blue.catbird.partridge.publishEpochHead"
            ))
            .header("authorization", bearer(PUBLISH_EPOCH_HEAD))
            .json(&json!({ "did": ALICE_DID, "epoch": &e3 }))
            .send()
            .await
            .unwrap();
        assert_eq!(restart_res.status(), StatusCode::OK);

        server.shutdown().await;
    }

    fn victim_binding(generation: u64, epoch_number: u64) -> RecoveryCustodianBinding {
        RecoveryCustodianBinding {
            account_did: VICTIM_DID.to_owned(),
            custodian_did: format!("did:web:rec{generation}.catbird.blue"),
            share_generation: generation,
            prev_custodian_did: None,
            epoch_number,
            signer_device_id: "dev-1".to_owned(),
            signature: Vec::new(),
        }
    }

    /// Publishes with the victim's own token.
    async fn publish(fixture: &Fixture, nsid: &str, body: Value) -> (u16, Value) {
        let headers = fixture.token(&fixture.victim, nsid);
        fixture.send(nsid, body, &headers).await
    }

    #[tokio::test]
    async fn custodian_binding_generation_above_i64_rejected() {
        let device = SigningKey::from_bytes(&[0x44; 32]);
        let fixture = Fixture::with_victim_epoch(&device).await;
        let mut first = victim_binding(1, 0);
        first.sign(&device).unwrap();
        let (status, body) = publish(
            &fixture,
            PUBLISH_CUSTODIAN_BINDING,
            json!({ "binding": first }),
        )
        .await;
        assert_eq!(status, 200, "{body}");
        let before = fixture.snapshot();

        // Signed by hand, because `sign` is allowed to refuse a binding this large.
        let mut huge = victim_binding(1 << 63, 0);
        huge.prev_custodian_did = Some(first.custodian_did.clone());
        huge.signature = device
            .sign(&huge.canonical_signable_bytes())
            .to_bytes()
            .to_vec();
        let (status, body) = publish(
            &fixture,
            PUBLISH_CUSTODIAN_BINDING,
            json!({ "binding": huge }),
        )
        .await;
        assert_eq!(status, 409, "{body}");
        assert_eq!(body["error"], "InvalidEpochChain");
        assert_eq!(fixture.snapshot(), before);
    }

    #[tokio::test]
    async fn custodian_binding_from_superseded_epoch_rejected() {
        let old_device = SigningKey::from_bytes(&[0x44; 32]);
        let new_device = SigningKey::from_bytes(&[0x55; 32]);
        let fixture = Fixture::with_victim_epoch(&old_device).await;
        let mut first = victim_binding(1, 0);
        first.sign(&old_device).unwrap();
        let first = json!({ "binding": first });
        let (status, accepted) = publish(&fixture, PUBLISH_CUSTODIAN_BINDING, first.clone()).await;
        assert_eq!(status, 200, "{accepted}");

        let (_, head, signing_key) = make_epoch_wire(VICTIM_DID, 0, &old_device, None, None, 10);
        let (epoch, _, _) = make_epoch_wire(
            VICTIM_DID,
            1,
            &new_device,
            Some(head),
            Some(&signing_key),
            20,
        );
        let (status, body) = publish(&fixture, PUBLISH_EPOCH_HEAD, json!({ "epoch": epoch })).await;
        assert_eq!(status, 200, "{body}");
        let before = fixture.snapshot();

        let mut second = victim_binding(2, 0);
        second.prev_custodian_did = Some("did:web:rec1.catbird.blue".to_owned());
        second.sign(&old_device).unwrap();
        let (status, body) = publish(
            &fixture,
            PUBLISH_CUSTODIAN_BINDING,
            json!({ "binding": second }),
        )
        .await;
        assert_eq!(
            (status, &body["error"]),
            (409, &json!("StaleEpoch")),
            "{body}"
        );
        assert_eq!(fixture.snapshot(), before);

        // A retry of the binding that is already recorded changes nothing and still succeeds.
        let retry = publish(&fixture, PUBLISH_CUSTODIAN_BINDING, first).await;
        assert_eq!(retry, (200, accepted));

        // The current epoch's key is accepted.
        second.epoch_number = 1;
        second.sign(&new_device).unwrap();
        let (status, body) = publish(
            &fixture,
            PUBLISH_CUSTODIAN_BINDING,
            json!({ "binding": second }),
        )
        .await;
        assert_eq!(status, 200, "{body}");
    }

    #[tokio::test]
    async fn witness_pool_configures_wal_full_sync_busy_timeout_and_query_only() {
        let alice = TestCaller::new(ALICE_DID);
        let mem = WitnessState::open(WitnessConfig {
            service_did: SERVICE_DID.to_owned(),
            service_endpoint: None,
            db_path: None,
            signing_seed: Zeroizing::new([0x11; 32]),
            scrub_legacy_keys: false,
            key_resolver: TestCaller::key_resolver(&[&alice]),
        })
        .unwrap();
        assert_eq!(mem.db.reader_count(), 0);

        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("witness.db");
        let file = WitnessState::open(WitnessConfig {
            service_did: SERVICE_DID.to_owned(),
            service_endpoint: None,
            db_path: Some(db_path),
            signing_seed: Zeroizing::new([0x22; 32]),
            scrub_legacy_keys: false,
            key_resolver: TestCaller::key_resolver(&[&alice]),
        })
        .unwrap();
        assert!(file.db.reader_count() >= 4);

        {
            let writer = file.db.writer_lock();
            let mode: String = writer
                .pragma_query_value(None, "journal_mode", |r| r.get(0))
                .unwrap();
            let sync: i64 = writer
                .pragma_query_value(None, "synchronous", |r| r.get(0))
                .unwrap();
            let timeout: i64 = writer
                .pragma_query_value(None, "busy_timeout", |r| r.get(0))
                .unwrap();
            assert_eq!(mode.to_ascii_lowercase(), "wal");
            assert_eq!(sync, 2, "writer must preserve PRAGMA synchronous = FULL");
            assert_eq!(timeout, 5000);
        }

        let (reader_mode, reader_timeout, query_only, write_err) = file
            .db
            .read(|c| {
                let mode: String = c.pragma_query_value(None, "journal_mode", |r| r.get(0))?;
                let timeout: i64 = c.pragma_query_value(None, "busy_timeout", |r| r.get(0))?;
                let qo: i64 = c.pragma_query_value(None, "query_only", |r| r.get(0))?;
                let err = c
                    .execute(
                        "INSERT INTO epoch_head_floors (did, max_epoch_number) VALUES ('did:plc:ro', 1)",
                        [],
                    )
                    .is_err();
                Ok((mode, timeout, qo, err))
            })
            .await
            .unwrap();
        assert_eq!(reader_mode.to_ascii_lowercase(), "wal");
        assert_eq!(reader_timeout, 5000);
        assert_eq!(query_only, 1);
        assert!(write_err, "reader connection must reject writes");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn witness_parallel_reads_complete_while_write_transaction_is_held_open() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("witness_parallel.db");
        let alice = TestCaller::new(ALICE_DID);
        let bearer = |nsid| alice.bearer(SERVICE_DID, nsid);
        let server = WitnessServer::start_ephemeral(
            SERVICE_DID,
            Some(&db_path),
            TestCaller::key_resolver(&[&alice]),
        )
        .await
        .unwrap();
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let base = server.base_url().to_owned();

        let t_sk = SigningKey::from_bytes(&[0x44u8; 32]);
        let (e0, h0, s0) = make_epoch_wire(ALICE_DID, 0, &t_sk, None, None, 10);
        let (e1, _, _) = make_epoch_wire(ALICE_DID, 1, &t_sk, Some(h0), Some(&s0), 20);
        for ep in [&e0, &e1] {
            let res = client
                .post(format!("{base}/xrpc/{PUBLISH_EPOCH_HEAD}"))
                .header("authorization", bearer(PUBLISH_EPOCH_HEAD))
                .json(&json!({ "did": ALICE_DID, "epoch": ep }))
                .send()
                .await
                .unwrap();
            assert_eq!(res.status(), StatusCode::OK);
        }

        let mut b1 = RecoveryCustodianBinding {
            account_did: ALICE_DID.to_owned(),
            custodian_did: "did:web:rec1.catbird.test".to_owned(),
            share_generation: 1,
            prev_custodian_did: None,
            epoch_number: 1,
            signer_device_id: "dev-1".to_owned(),
            signature: Vec::new(),
        };
        b1.sign(&t_sk).unwrap();
        let res = client
            .post(format!("{base}/xrpc/{PUBLISH_CUSTODIAN_BINDING}"))
            .header("authorization", bearer(PUBLISH_CUSTODIAN_BINDING))
            .json(&json!({ "binding": b1 }))
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        // Hold writer in an active BEGIN IMMEDIATE transaction on a dedicated thread.
        let (locked_tx, locked_rx) = std::sync::mpsc::channel::<()>();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let state_for_writer = Arc::clone(server.state());
        let writer_thread = std::thread::spawn(move || {
            let writer_guard = state_for_writer.db.writer_lock();
            writer_guard.execute_batch("BEGIN IMMEDIATE;").unwrap();
            locked_tx.send(()).unwrap();
            release_rx.recv().unwrap();
            writer_guard.execute_batch("ROLLBACK;").unwrap();
        });
        locked_rx.recv().unwrap();

        let mut handles = Vec::new();
        for idx in 0..8 {
            let client = client.clone();
            let base = base.clone();
            handles.push(tokio::spawn(async move {
                let url = if idx % 2 == 0 {
                    format!("{base}/xrpc/blue.catbird.partridge.getEpochHead?did={ALICE_DID}")
                } else {
                    format!(
                        "{base}/xrpc/blue.catbird.partridge.getCustodianBinding?did={ALICE_DID}"
                    )
                };
                let resp = client.get(url).send().await.unwrap();
                assert_eq!(resp.status(), StatusCode::OK, "read {idx} failed");
            }));
        }

        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            for h in handles {
                h.await.unwrap();
            }
        })
        .await
        .expect("witness WAL reads must not block behind an active write transaction");

        release_tx.send(()).unwrap();
        writer_thread.join().unwrap();
        server.shutdown().await;
    }

    #[tokio::test]
    async fn serve_on_preserves_did_web_https_endpoint_and_supports_https_override() {
        let alice = TestCaller::new(ALICE_DID);
        let client = reqwest::Client::builder().no_proxy().build().unwrap();

        // Default derived did:web HTTPS endpoint preserved when bound to 127.0.0.1.
        let state = WitnessState::open(WitnessConfig {
            service_did: SERVICE_DID.to_owned(),
            service_endpoint: None,
            db_path: None,
            signing_seed: Zeroizing::new([0x11; 32]),
            scrub_legacy_keys: false,
            key_resolver: TestCaller::key_resolver(&[&alice]),
        })
        .unwrap();
        let server = WitnessServer::serve_on("127.0.0.1:0", state).await.unwrap();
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
            "https://witness.catbird.blue"
        );
        server.shutdown().await;

        // Explicit HTTPS override updates /.well-known/did.json.
        let override_url = "https://edge.catbird.blue/witness";
        let state_override = WitnessState::open(WitnessConfig {
            service_did: SERVICE_DID.to_owned(),
            service_endpoint: Some(override_url.to_owned()),
            db_path: None,
            signing_seed: Zeroizing::new([0x22; 32]),
            scrub_legacy_keys: false,
            key_resolver: TestCaller::key_resolver(&[&alice]),
        })
        .unwrap();
        let server_override = WitnessServer::serve_on("127.0.0.1:0", state_override)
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
        let err = WitnessState::open(WitnessConfig {
            service_did: SERVICE_DID.to_owned(),
            service_endpoint: Some("http://127.0.0.1:8081".to_owned()),
            db_path: None,
            signing_seed: Zeroizing::new([0x33; 32]),
            scrub_legacy_keys: false,
            key_resolver: TestCaller::key_resolver(&[&alice]),
        });
        assert!(matches!(err, Err(WitnessError::Config(_))));

        // Ephemeral helper still advertises its loopback http:// URL.
        let eph =
            WitnessServer::start_ephemeral(SERVICE_DID, None, TestCaller::key_resolver(&[&alice]))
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
        let db_path = dir.path().join("witness.db");
        let seed_bytes: [u8; 32] = *b"WITNESS-SECRET-SEED-DO-NOT-STORE";
        let alice = TestCaller::new(ALICE_DID);
        let state = WitnessState::open(WitnessConfig {
            service_did: SERVICE_DID.to_owned(),
            service_endpoint: None,
            db_path: Some(db_path.clone()),
            signing_seed: Zeroizing::new(seed_bytes),
            scrub_legacy_keys: false,
            key_resolver: TestCaller::key_resolver(&[&alice]),
        })
        .unwrap();
        {
            let conn = state.db.writer_lock();
            let has_config_table: bool = conn
                .query_row(
                    "SELECT EXISTS (SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'witness_config')",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert!(!has_config_table);
        }
        drop(state);

        let raw = std::fs::read(&db_path).unwrap();
        assert!(
            !raw.windows(seed_bytes.len()).any(|w| w == seed_bytes),
            "signing seed bytes must never appear in SQLite database file"
        );
    }

    #[cfg(unix)]
    #[test]
    fn unix_0600_enforced_for_key_file_and_sqlite_db() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let raw_key_path = dir.path().join("witness.key");
        let seed = [0xab_u8; 32];
        std::fs::write(&raw_key_path, seed).unwrap();

        // 0644 key file must be rejected.
        std::fs::set_permissions(&raw_key_path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(
            load_signing_key_file(&raw_key_path),
            Err(WitnessError::Config(_))
        ));

        // 0600 key file (raw 32 bytes) succeeds.
        std::fs::set_permissions(&raw_key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let loaded = load_signing_key_file(&raw_key_path).unwrap();
        assert_eq!(*loaded, seed);

        // 0600 key file (64-char hex with trailing newline) succeeds.
        let hex_key_path = dir.path().join("witness.hex");
        std::fs::write(&hex_key_path, format!("{}\n", hex::encode(seed))).unwrap();
        std::fs::set_permissions(&hex_key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let loaded_hex = load_signing_key_file(&hex_key_path).unwrap();
        assert_eq!(*loaded_hex, seed);

        // 0644 SQLite database file must be rejected.
        let db_path = dir.path().join("witness.db");
        let conn = Connection::open(&db_path).unwrap();
        drop(conn);
        std::fs::set_permissions(&db_path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let alice = TestCaller::new(ALICE_DID);
        let err = WitnessState::open(WitnessConfig {
            service_did: SERVICE_DID.to_owned(),
            service_endpoint: None,
            db_path: Some(db_path.clone()),
            signing_seed: Zeroizing::new(seed),
            scrub_legacy_keys: false,
            key_resolver: TestCaller::key_resolver(&[&alice]),
        });
        assert!(matches!(err, Err(WitnessError::Config(_))));

        // Tightening DB file to 0600 allows startup.
        std::fs::set_permissions(&db_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        WitnessState::open(WitnessConfig {
            service_did: SERVICE_DID.to_owned(),
            service_endpoint: None,
            db_path: Some(db_path),
            signing_seed: Zeroizing::new(seed),
            scrub_legacy_keys: false,
            key_resolver: TestCaller::key_resolver(&[&alice]),
        })
        .unwrap();
    }

    #[test]
    fn legacy_witness_config_fails_closed_until_scrubbed() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("legacy-witness.db");
        let legacy_seed: [u8; 32] = *b"LEGACY-WITNESS-PLAINTEXT-KEY-001";

        prepare_sqlite_file(&db_path).unwrap();
        {
            let conn = Connection::open(&db_path).unwrap();
            conn.execute_batch(
                "CREATE TABLE witness_config (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    signing_seed BLOB NOT NULL
                );
                CREATE TABLE epoch_head_floors (
                    did TEXT PRIMARY KEY,
                    max_epoch_number INTEGER NOT NULL
                );",
            )
            .unwrap();
            conn.execute(
                "INSERT INTO witness_config (id, signing_seed) VALUES (1, ?1)",
                params![legacy_seed.as_slice()],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO epoch_head_floors (did, max_epoch_number) VALUES (?1, 7)",
                params![ALICE_DID],
            )
            .unwrap();
        }

        let alice = TestCaller::new(ALICE_DID);
        // Default open fails closed.
        let err = WitnessState::open(WitnessConfig {
            service_did: SERVICE_DID.to_owned(),
            service_endpoint: None,
            db_path: Some(db_path.clone()),
            signing_seed: Zeroizing::new([0x55; 32]),
            scrub_legacy_keys: false,
            key_resolver: TestCaller::key_resolver(&[&alice]),
        });
        assert!(matches!(err, Err(WitnessError::Config(_))));

        // Opening with scrub_legacy_keys = true removes the table and vacuums key bytes while preserving state.
        let state = WitnessState::open(WitnessConfig {
            service_did: SERVICE_DID.to_owned(),
            service_endpoint: None,
            db_path: Some(db_path.clone()),
            signing_seed: Zeroizing::new([0x55; 32]),
            scrub_legacy_keys: true,
            key_resolver: TestCaller::key_resolver(&[&alice]),
        })
        .unwrap();
        {
            let conn = state.db.writer_lock();
            let has_legacy: bool = conn
                .query_row(
                    "SELECT EXISTS (SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'witness_config')",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert!(!has_legacy);
            let floor: i64 = conn
                .query_row(
                    "SELECT max_epoch_number FROM epoch_head_floors WHERE did = ?1",
                    params![ALICE_DID],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(floor, 7);
        }
        drop(state);

        let raw = std::fs::read(&db_path).unwrap();
        assert!(
            !raw.windows(legacy_seed.len()).any(|w| w == legacy_seed),
            "legacy plaintext key bytes must be scrubbed from disk after vacuum"
        );
    }
}
