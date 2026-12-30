//! The standalone binary as a service manager runs it.
#![cfg(unix)]

use std::path::Path;
use std::process::{Command, Stdio};

use labyrinth_service_common::test_support::{
    assert_healthy_until_sigterm_and_same_did_after_restart, assert_refuses_to_start_without_db,
    assert_unhealthy_when_table_dropped, write_private_key_file,
};

fn service(dir: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_labyrinth-witness"));
    command
        .env_clear()
        .env("NO_COLOR", "1")
        .env("LABYRINTH_WITNESS_BIND", "127.0.0.1:0")
        .env("LABYRINTH_WITNESS_DID", "did:web:service.example.com")
        .env(
            "LABYRINTH_WITNESS_SIGNING_KEY_FILE",
            write_private_key_file(dir, "signing.key", 0x11),
        )
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    command
}

fn start_command(dir: &Path) -> Command {
    let mut command = service(dir);
    command.env("LABYRINTH_WITNESS_DB", dir.join("service.db"));
    command
}

#[tokio::test]
async fn healthy_until_sigterm_and_same_did_document_after_restart() {
    assert_healthy_until_sigterm_and_same_did_after_restart(start_command).await;
}

#[test]
fn refuses_to_start_without_a_database_setting() {
    assert_refuses_to_start_without_db("LABYRINTH_WITNESS_DB", service);
}

#[tokio::test]
async fn unhealthy_when_stored_data_cannot_be_read() {
    assert_unhealthy_when_table_dropped("service.db", "epoch_heads", start_command).await;
}
