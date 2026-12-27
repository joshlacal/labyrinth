//! Standalone `labyrinth-recovery` HTTP server binary (`#labyrinth_recovery`).

#![forbid(unsafe_code)]

use std::path::PathBuf;

use labyrinth_recovery::{
    DEFAULT_LOCKOUT_SECS, DEFAULT_MAX_TOMBSTONES_PER_DID, DEFAULT_MAX_TOMBSTONES_TOTAL,
    DEFAULT_RATE_LIMITER_MAX_ENTRIES, MAX_BAD_ATTEMPTS, RecoveryConfig, RecoveryCrypto,
    RecoveryServer, RecoveryState, parse_trusted_proxies,
};
use labyrinth_service_auth::network_key_resolver;
use zeroize::Zeroizing;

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
    let db_path = std::env::var("LABYRINTH_RECOVERY_DB")
        .ok()
        .map(PathBuf::from);
    let tombstone_path = PathBuf::from(
        std::env::var("LABYRINTH_RECOVERY_TOMBSTONE_FILE")
            .unwrap_or_else(|_| "./labyrinth-recovery-tombstones.log".to_owned()),
    );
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

    let kek = RecoveryCrypto::from_env()?;
    let kek_id = kek.key_id().to_owned();
    drop(kek);
    let kek_file = std::env::var("LABYRINTH_RECOVERY_SHARE_KEK_FILE")?;
    let kek_bytes = Zeroizing::new(std::fs::read(kek_file)?);

    let state = RecoveryState::open(RecoveryConfig {
        service_did,
        db_path,
        tombstone_path,
        kek_id,
        kek_bytes,
        max_bad_attempts: MAX_BAD_ATTEMPTS,
        lockout_secs: DEFAULT_LOCKOUT_SECS,
        rate_limiter_max_entries,
        trusted_proxies,
        max_tombstones_per_did,
        max_tombstones_total,
        key_resolver: network_key_resolver()?,
    })?;

    let server = RecoveryServer::serve_on(&bind_addr, state).await?;
    tracing::info!(
        did = %server.service_did(),
        addr = %server.addr(),
        "labyrinth-recovery listening"
    );
    tokio::signal::ctrl_c().await?;
    server.shutdown().await;
    Ok(())
}
