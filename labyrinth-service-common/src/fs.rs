use std::fs::OpenOptions;
use std::io::ErrorKind;
use std::path::Path;

use zeroize::Zeroizing;

use crate::{Result, ServiceCommonError};

/// Verify `path` is a regular file with no Unix group/other permissions (`mode & 0o077 == 0`).
pub fn validate_private_file_permissions(path: &Path, label: &str) -> Result<()> {
    let metadata = std::fs::metadata(path)
        .map_err(|e| ServiceCommonError::Config(format!("read {label} metadata: {e}")))?;
    if !metadata.is_file() {
        return Err(ServiceCommonError::Config(format!(
            "{label} path is not a regular file"
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err(ServiceCommonError::Config(format!(
                "{label} permits group/other access"
            )));
        }
    }
    Ok(())
}

/// Create a SQLite database file with Unix `0o600` permissions if absent, or validate that an
/// existing file has private permissions (`0o077` bits clear).
pub fn prepare_sqlite_file(path: &Path) -> Result<()> {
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
        Err(err) => Err(ServiceCommonError::Io(err)),
    }
}

/// Decode a 32-byte key from a 64-character hex string into zeroizing memory.
pub fn parse_key_hex(hex_str: &str, label: &str) -> Result<Zeroizing<[u8; 32]>> {
    let decoded = Zeroizing::new(
        hex::decode(hex_str.trim())
            .map_err(|_| ServiceCommonError::Config(format!("{label} must be valid hex")))?,
    );
    if decoded.len() != 32 {
        return Err(ServiceCommonError::Config(format!(
            "{label} must be 32 bytes"
        )));
    }
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&decoded);
    Ok(out)
}

/// Load a 32-byte private key from an operator-managed `0600` file (raw 32 bytes or 64-char hex).
pub fn load_key_file(path: &Path, label: &str) -> Result<Zeroizing<[u8; 32]>> {
    validate_private_file_permissions(path, label)?;
    let raw = Zeroizing::new(
        std::fs::read(path)
            .map_err(|e| ServiceCommonError::Config(format!("read {label}: {e}")))?,
    );
    if raw.len() == 32 {
        let mut out = Zeroizing::new([0u8; 32]);
        out.copy_from_slice(&raw);
        return Ok(out);
    }
    let as_str = std::str::from_utf8(&raw).map_err(|_| {
        ServiceCommonError::Config(format!("{label} must contain 32 raw bytes or 64 hex chars"))
    })?;
    let decoded = Zeroizing::new(hex::decode(as_str.trim()).map_err(|_| {
        ServiceCommonError::Config(format!("{label} must be 32 raw bytes or valid hex"))
    })?);
    if decoded.len() != 32 {
        return Err(ServiceCommonError::Config(format!(
            "{label} must be 32 bytes"
        )));
    }
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&decoded);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_key_hex_accepts_64_hex_chars_and_rejects_bad_input() {
        let key = [0x42u8; 32];
        let parsed = parse_key_hex(&format!("  {}\n", hex::encode(key)), "signing key").unwrap();
        assert_eq!(*parsed, key);

        assert!(parse_key_hex("not-hex!", "signing key").is_err());
        assert!(parse_key_hex("deadbeef", "signing key").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn load_key_file_enforces_0600_and_supports_raw_or_hex() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let raw_path = dir.path().join("raw.key");
        let seed = [0x11u8; 32];
        std::fs::write(&raw_path, seed).unwrap();
        std::fs::set_permissions(&raw_path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(load_key_file(&raw_path, "signing key file").is_err());

        std::fs::set_permissions(&raw_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(*load_key_file(&raw_path, "signing key file").unwrap(), seed);

        let hex_path = dir.path().join("hex.key");
        std::fs::write(&hex_path, format!("{}\n", hex::encode(seed))).unwrap();
        std::fs::set_permissions(&hex_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(*load_key_file(&hex_path, "signing key file").unwrap(), seed);
    }

    #[cfg(unix)]
    #[test]
    fn prepare_sqlite_file_creates_0600_and_rejects_group_readable() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("sub/service.db");
        prepare_sqlite_file(&db_path).unwrap();
        let mode = std::fs::metadata(&db_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        // Re-validating existing 0600 file succeeds.
        prepare_sqlite_file(&db_path).unwrap();

        // Group-readable file is rejected.
        std::fs::set_permissions(&db_path, std::fs::Permissions::from_mode(0o640)).unwrap();
        assert!(prepare_sqlite_file(&db_path).is_err());
    }
}
