//! Subprocess integration test harness for standalone Labyrinth service binaries.
//!
//! Gated behind the optional `test-support` Cargo feature so normal runtime builds never pull in
//! `reqwest` or `tempfile`.

#[cfg(unix)]
mod unix_harness {
    use std::io::{BufRead, BufReader};
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command};

    /// RAII guard that kills and reaps a spawned child process on drop.
    pub struct Process(pub Child);

    impl Process {
        pub fn send_sigterm_and_wait(&mut self) {
            let killed = Command::new("kill")
                .args(["-TERM", &self.0.id().to_string()])
                .status()
                .unwrap();
            assert!(killed.success());
            assert!(
                self.0.wait().unwrap().success(),
                "SIGTERM must end the process cleanly"
            );
        }
    }

    impl Drop for Process {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    /// Write a 32-byte key file filled with `byte` and set Unix permissions to `0o600`.
    pub fn write_private_key_file(dir: &Path, name: &str, byte: u8) -> PathBuf {
        let path = dir.join(name);
        std::fs::write(&path, [byte; 32]).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        path
    }

    /// Spawn `command` and wait for the stdout line that names its listening `addr=`.
    pub fn start_and_wait_for_addr(command: &mut Command) -> (Process, String) {
        let mut process = Process(command.spawn().unwrap());
        let addr = BufReader::new(process.0.stdout.take().unwrap())
            .lines()
            .map(|line| line.unwrap())
            .find_map(|line| Some(line.split("addr=").nth(1)?.trim().to_owned()))
            .expect("the service exited before it listened");
        (process, addr)
    }

    /// Assert that a service starts healthy, serves `/.well-known/did.json`, shuts down cleanly on
    /// SIGTERM, and serves the exact same DID document after restart.
    pub async fn assert_healthy_until_sigterm_and_same_did_after_restart(
        mut make_start_command: impl FnMut(&Path) -> Command,
    ) {
        let dir = tempfile::tempdir().unwrap();
        let mut documents = Vec::new();
        for _ in 0..2 {
            let (mut process, addr) = start_and_wait_for_addr(&mut make_start_command(dir.path()));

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

            process.send_sigterm_and_wait();
        }
        assert_eq!(documents[0], documents[1]);
    }

    /// Assert that a service refuses to start when `db_env_var` is unset or blank.
    pub fn assert_refuses_to_start_without_db(
        db_env_var: &str,
        mut make_base_command: impl FnMut(&Path) -> Command,
    ) {
        let dir = tempfile::tempdir().unwrap();
        for blank in [None, Some("")] {
            let mut command = make_base_command(dir.path());
            if let Some(blank) = blank {
                command.env(db_env_var, blank);
            }
            let output = command.output().unwrap();
            assert!(!output.status.success());
            let message = String::from_utf8_lossy(&output.stderr);
            assert!(message.contains(db_env_var), "{message}");
        }
    }

    /// Assert that `/health` returns HTTP 503 after `table_name` is dropped from `db_filename`.
    pub async fn assert_unhealthy_when_table_dropped(
        db_filename: &str,
        table_name: &str,
        mut make_start_command: impl FnMut(&Path) -> Command,
    ) {
        let dir = tempfile::tempdir().unwrap();
        let (_process, addr) = start_and_wait_for_addr(&mut make_start_command(dir.path()));
        rusqlite::Connection::open(dir.path().join(db_filename))
            .unwrap()
            .execute_batch(&format!("DROP TABLE {table_name}"))
            .unwrap();
        let health = reqwest::get(format!("http://{addr}/health")).await.unwrap();
        assert_eq!(health.status(), 503);
    }
}

#[cfg(unix)]
pub use unix_harness::*;
