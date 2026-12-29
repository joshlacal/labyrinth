//! Standalone `labyrinth-recovery` HTTP server binary (`#labyrinth_recovery`).

#![forbid(unsafe_code)]

use std::path::PathBuf;

use labyrinth_recovery::{
    DEFAULT_BACKUP_RETENTION_SECS, DEFAULT_LOCKOUT_SECS, DEFAULT_MAX_TOMBSTONES_PER_DID,
    DEFAULT_MAX_TOMBSTONES_TOTAL, DEFAULT_RATE_LIMITER_MAX_ENTRIES,
    DEFAULT_TOMBSTONE_RETENTION_SECS, MAX_BAD_ATTEMPTS, RecoveryConfig, RecoveryCrypto,
    RecoveryError, RecoveryServer, RecoveryState, load_key_file, parse_trusted_proxies,
};
use labyrinth_service_auth::network_key_resolver;

fn parse_bool_env(name: &str) -> bool {
    std::env::var(name)
        .ok()
        .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
}

fn parse_env_usize(name: &str, default: usize) -> Result<usize, Box<dyn std::error::Error>> {
    match std::env::var(name) {
        Ok(raw) => Ok(raw
            .trim()
            .parse::<usize>()
            .map_err(|e| format!("invalid {name}='{raw}': {e}"))?),
        Err(std::env::VarError::NotPresent) => Ok(default),
        Err(err) => Err(err.into()),
    }
}

fn parse_env_u64(name: &str, default: u64) -> Result<u64, Box<dyn std::error::Error>> {
    match std::env::var(name) {
        Ok(raw) => Ok(raw
            .trim()
            .parse::<u64>()
            .map_err(|e| format!("invalid {name}='{raw}': {e}"))?),
        Err(std::env::VarError::NotPresent) => Ok(default),
        Err(err) => Err(err.into()),
    }
}

/// Resolve on SIGTERM, which service managers and `docker stop` send, or on Ctrl-C.
async fn shutdown_signal() -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut terminate = signal(SignalKind::terminate())?;
        tokio::select! {
            _ = terminate.recv() => Ok(()),
            interrupted = tokio::signal::ctrl_c() => interrupted,
        }
    }
    #[cfg(not(unix))]
    tokio::signal::ctrl_c().await
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let bind_addr =
        std::env::var("LABYRINTH_RECOVERY_BIND").unwrap_or_else(|_| "127.0.0.1:8082".to_owned());
    let service_did = std::env::var("LABYRINTH_RECOVERY_DID")
        .unwrap_or_else(|_| "did:web:recovery.catbird.blue".to_owned());
    let service_endpoint = std::env::var("LABYRINTH_RECOVERY_PUBLIC_ENDPOINT").ok();
    let db_path = std::env::var("LABYRINTH_RECOVERY_DB")
        .ok()
        .filter(|path| !path.trim().is_empty())
        .map(PathBuf::from)
        .ok_or_else(|| {
            RecoveryError::Config(
                "missing LABYRINTH_RECOVERY_DB (set :memory: for a throwaway run)".into(),
            )
        })?;
    let tombstone_path = PathBuf::from(
        std::env::var("LABYRINTH_RECOVERY_TOMBSTONE_FILE")
            .unwrap_or_else(|_| "./labyrinth-recovery-tombstones.log".to_owned()),
    );
    let scrub_legacy_keys = parse_bool_env("LABYRINTH_RECOVERY_SCRUB_LEGACY_KEYS");
    let trusted_proxies = match std::env::var("LABYRINTH_RECOVERY_TRUSTED_PROXIES") {
        Ok(raw) => parse_trusted_proxies(&raw)?,
        Err(std::env::VarError::NotPresent) => Vec::new(),
        Err(err) => return Err(err.into()),
    };
    let rate_limiter_max_entries = parse_env_usize(
        "LABYRINTH_RECOVERY_RATE_LIMITER_MAX_ENTRIES",
        DEFAULT_RATE_LIMITER_MAX_ENTRIES,
    )?;
    let max_tombstones_per_did = parse_env_usize(
        "LABYRINTH_RECOVERY_MAX_TOMBSTONES_PER_DID",
        DEFAULT_MAX_TOMBSTONES_PER_DID,
    )?;
    let max_tombstones_total = parse_env_usize(
        "LABYRINTH_RECOVERY_MAX_TOMBSTONES_TOTAL",
        DEFAULT_MAX_TOMBSTONES_TOTAL,
    )?;
    let backup_retention_secs = parse_env_u64(
        "LABYRINTH_RECOVERY_BACKUP_RETENTION_SECS",
        DEFAULT_BACKUP_RETENTION_SECS,
    )?;
    let tombstone_retention_secs = parse_env_u64(
        "LABYRINTH_RECOVERY_TOMBSTONE_RETENTION_SECS",
        DEFAULT_TOMBSTONE_RETENTION_SECS,
    )?;

    let (kek_id, kek_bytes) = RecoveryCrypto::load_env_kek()?;
    let ed_key_file = std::env::var("LABYRINTH_RECOVERY_SIGNING_KEY_FILE")
        .map_err(|_| RecoveryError::Config("missing LABYRINTH_RECOVERY_SIGNING_KEY_FILE".into()))?;
    let kem_key_file = std::env::var("LABYRINTH_RECOVERY_KEM_KEY_FILE")
        .map_err(|_| RecoveryError::Config("missing LABYRINTH_RECOVERY_KEM_KEY_FILE".into()))?;
    let ed_signing_seed = load_key_file(&PathBuf::from(ed_key_file), "signing key file")?;
    let kem_secret = load_key_file(&PathBuf::from(kem_key_file), "KEM key file")?;

    let state = RecoveryState::open(RecoveryConfig {
        service_did,
        service_endpoint,
        db_path: Some(db_path),
        tombstone_path,
        ed_signing_seed,
        kem_secret,
        scrub_legacy_keys,
        kek_id,
        kek_bytes,
        max_bad_attempts: MAX_BAD_ATTEMPTS,
        lockout_secs: DEFAULT_LOCKOUT_SECS,
        rate_limiter_max_entries,
        trusted_proxies,
        max_tombstones_per_did,
        max_tombstones_total,
        backup_retention_secs,
        tombstone_retention_secs,
        key_resolver: network_key_resolver()?,
    })?;

    let server = RecoveryServer::serve_on(&bind_addr, state).await?;
    tracing::info!(
        did = %server.service_did(),
        addr = %server.addr(),
        "labyrinth-recovery listening"
    );
    shutdown_signal().await?;
    server.shutdown().await;
    Ok(())
}
