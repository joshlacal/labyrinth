//! Standalone `labyrinth-witness` HTTP server binary (`#labyrinth_witness`).

#![forbid(unsafe_code)]

use std::path::PathBuf;

use labyrinth_service_auth::network_key_resolver;
use labyrinth_witness::{WitnessServer, WitnessState};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let bind_addr =
        std::env::var("LABYRINTH_WITNESS_BIND").unwrap_or_else(|_| "127.0.0.1:8081".to_owned());
    let service_did = std::env::var("LABYRINTH_WITNESS_DID")
        .unwrap_or_else(|_| "did:web:witness.catbird.blue".to_owned());
    let db_path = std::env::var("LABYRINTH_WITNESS_DB")
        .ok()
        .map(PathBuf::from);
    let seed = std::env::var("LABYRINTH_WITNESS_SIGNING_KEY_HEX")
        .ok()
        .map(|hex_str| {
            let bytes = hex::decode(hex_str.trim())
                .expect("LABYRINTH_WITNESS_SIGNING_KEY_HEX must be valid hex");
            let arr: [u8; 32] = bytes
                .try_into()
                .expect("LABYRINTH_WITNESS_SIGNING_KEY_HEX must be 32 bytes");
            arr
        });

    let state = WitnessState::open(
        &service_did,
        db_path.as_deref(),
        seed,
        network_key_resolver()?,
    )?;
    let server = WitnessServer::serve_on(&bind_addr, state).await?;
    tracing::info!(
        did = %server.service_did(),
        addr = %server.addr(),
        "labyrinth-witness listening"
    );
    tokio::signal::ctrl_c().await?;
    server.shutdown().await;
    Ok(())
}
