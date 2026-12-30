//! Standalone `labyrinth-witness` HTTP server binary (`#labyrinth_witness`).

#![forbid(unsafe_code)]

use std::path::PathBuf;

use labyrinth_service_auth::network_key_resolver;
use labyrinth_service_common::{init_tracing, parse_bool_env, shutdown_signal};
use labyrinth_witness::{
    WitnessConfig, WitnessError, WitnessServer, WitnessState, load_signing_key_file,
    parse_signing_key_hex,
};
use zeroize::Zeroizing;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    init_tracing();

    let bind_addr =
        std::env::var("LABYRINTH_WITNESS_BIND").unwrap_or_else(|_| "127.0.0.1:8081".to_owned());
    let service_did = std::env::var("LABYRINTH_WITNESS_DID")
        .unwrap_or_else(|_| "did:web:witness.catbird.blue".to_owned());
    let service_endpoint = std::env::var("LABYRINTH_WITNESS_PUBLIC_ENDPOINT").ok();
    let db_path = std::env::var("LABYRINTH_WITNESS_DB")
        .ok()
        .filter(|path| !path.trim().is_empty())
        .map(PathBuf::from)
        .ok_or_else(|| {
            WitnessError::Config(
                "missing LABYRINTH_WITNESS_DB (set :memory: for a throwaway run)".into(),
            )
        })?;
    let scrub_legacy_keys = parse_bool_env("LABYRINTH_WITNESS_SCRUB_LEGACY_KEYS");

    let key_file = std::env::var("LABYRINTH_WITNESS_SIGNING_KEY_FILE").ok();
    let key_hex = std::env::var("LABYRINTH_WITNESS_SIGNING_KEY_HEX")
        .ok()
        .map(Zeroizing::new);
    let signing_seed = match (key_file, key_hex) {
        (Some(_), Some(_)) => {
            return Err(WitnessError::Config(
                "set only one of LABYRINTH_WITNESS_SIGNING_KEY_FILE or LABYRINTH_WITNESS_SIGNING_KEY_HEX".into(),
            )
            .into());
        }
        (Some(path), None) => load_signing_key_file(&PathBuf::from(path))?,
        (None, Some(hex_str)) => parse_signing_key_hex(&hex_str)?,
        (None, None) => {
            return Err(WitnessError::Config(
                "missing LABYRINTH_WITNESS_SIGNING_KEY_FILE (or LABYRINTH_WITNESS_SIGNING_KEY_HEX)"
                    .into(),
            )
            .into());
        }
    };

    let state = WitnessState::open(WitnessConfig {
        service_did,
        service_endpoint,
        db_path: Some(db_path),
        signing_seed,
        scrub_legacy_keys,
        key_resolver: network_key_resolver()?,
    })?;
    let server = WitnessServer::serve_on(&bind_addr, state).await?;
    tracing::info!(
        did = %server.service_did(),
        addr = %server.addr(),
        "labyrinth-witness listening"
    );
    shutdown_signal().await?;
    server.shutdown().await;
    Ok(())
}
