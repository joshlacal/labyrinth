//! The standalone binary as a service manager runs it.
#![cfg(unix)]

use std::io::{BufRead, BufReader};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};

struct Process(Child);

impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn service(dir: &Path) -> Command {
    let key = |name: &str, byte: u8| {
        let path = dir.join(name);
        std::fs::write(&path, [byte; 32]).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        path
    };
    let mut command = Command::new(env!("CARGO_BIN_EXE_labyrinth-recovery"));
    command
        .env_clear()
        .env("NO_COLOR", "1")
        .env("LABYRINTH_RECOVERY_BIND", "127.0.0.1:0")
        .env("LABYRINTH_RECOVERY_DID", "did:web:service.example.com")
        .env(
            "LABYRINTH_RECOVERY_SIGNING_KEY_FILE",
            key("signing.key", 0x11),
        )
        .env("LABYRINTH_RECOVERY_KEM_KEY_FILE", key("kem.key", 0x22))
        .env("LABYRINTH_RECOVERY_SHARE_KEK_FILE", key("share.kek", 0x33))
        .env("LABYRINTH_RECOVERY_SHARE_KEK_ID", "test-kek")
        .env(
            "LABYRINTH_RECOVERY_TOMBSTONE_FILE",
            dir.join("journal/tombstones.log"),
        )
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    command
}

/// Start the binary and wait for the line that names its listening address.
fn start(dir: &Path) -> (Process, String) {
    let mut process = Process(
        service(dir)
            .env("LABYRINTH_RECOVERY_DB", dir.join("service.db"))
            .spawn()
            .unwrap(),
    );
    let addr = BufReader::new(process.0.stdout.take().unwrap())
        .lines()
        .map(|line| line.unwrap())
        .find_map(|line| Some(line.split("addr=").nth(1)?.trim().to_owned()))
        .expect("the service exited before it listened");
    (process, addr)
}

#[tokio::test]
async fn healthy_until_sigterm_and_same_did_document_after_restart() {
    let dir = tempfile::tempdir().unwrap();
    let mut documents = Vec::new();
    for _ in 0..2 {
        let (mut process, addr) = start(dir.path());

        let health = reqwest::get(format!("http://{addr}/health")).await.unwrap();
        assert_eq!(health.status(), 200);
        assert_eq!(
            health.json::<serde_json::Value>().await.unwrap(),
            serde_json::json!({ "status": "ok" })
        );
        let document: serde_json::Value =
            reqwest::get(format!("http://{addr}/.well-known/did.json"))
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
        documents.push(document);

        let killed = Command::new("kill")
            .args(["-TERM", &process.0.id().to_string()])
            .status()
            .unwrap();
        assert!(killed.success());
        assert!(
            process.0.wait().unwrap().success(),
            "SIGTERM must end the process cleanly"
        );
    }
    assert_eq!(documents[0], documents[1]);
}

#[test]
fn refuses_to_start_without_a_database_setting() {
    let dir = tempfile::tempdir().unwrap();
    for blank in [None, Some("")] {
        let mut command = service(dir.path());
        if let Some(blank) = blank {
            command.env("LABYRINTH_RECOVERY_DB", blank);
        }
        let output = command.output().unwrap();
        assert!(!output.status.success());
        let message = String::from_utf8_lossy(&output.stderr);
        assert!(message.contains("LABYRINTH_RECOVERY_DB"), "{message}");
    }
}

#[tokio::test]
async fn unhealthy_when_stored_data_cannot_be_read() {
    let dir = tempfile::tempdir().unwrap();
    let (_process, addr) = start(dir.path());
    rusqlite::Connection::open(dir.path().join("service.db"))
        .unwrap()
        .execute_batch("DROP TABLE recovery_shares")
        .unwrap();
    let health = reqwest::get(format!("http://{addr}/health")).await.unwrap();
    assert_eq!(health.status(), 503);
}
