//! Standalone `labyrinth-recovery` HTTP server binary (`#labyrinth_recovery`).

#![forbid(unsafe_code)]

use std::path::PathBuf;

use labyrinth_recovery::{
    DEFAULT_LOCKOUT_SECS, MAX_BAD_ATTEMPTS, RecoveryConfig, RecoveryCrypto, RecoveryError,
    RecoveryServer, RecoveryState, load_key_file,
};
use labyrinth_service_auth::network_key_resolver;

fn parse_bool_env(name: &str) -> bool {
    std::env::var(name)
        .ok()
        .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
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
        .map(PathBuf::from);
    let tombstone_path = PathBuf::from(
        std::env::var("LABYRINTH_RECOVERY_TOMBSTONE_FILE")
            .unwrap_or_else(|_| "./labyrinth-recovery-tombstones.log".to_owned()),
    );
    let scrub_legacy_keys = parse_bool_env("LABYRINTH_RECOVERY_SCRUB_LEGACY_KEYS");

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
        db_path,
        tombstone_path,
        ed_signing_seed,
        kem_secret,
        scrub_legacy_keys,
        kek_id,
        kek_bytes,
        max_bad_attempts: MAX_BAD_ATTEMPTS,
        lockout_secs: DEFAULT_LOCKOUT_SECS,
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
