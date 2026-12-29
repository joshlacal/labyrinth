//! Shared daemon scaffolding for standalone Labyrinth HTTP services
//! (`labyrinth-witness` and `labyrinth-recovery`).

#![forbid(unsafe_code)]

mod at_bytes;
mod db;
mod fs;
mod http;
mod runtime;
#[cfg(feature = "test-support")]
pub mod test_support;

pub use at_bytes::AtBytes;
pub use db::{DbPool, SQLITE_BUSY_TIMEOUT, open_reader_connection};
pub use fs::{
    load_key_file, parse_key_hex, prepare_sqlite_file, validate_private_file_permissions,
};
pub use http::{
    HttpServer, fixed, health_check, hex_val, is_bare_did, now_rfc3339, parse_query_params,
    percent_decode, require_own_account, resolve_service_endpoint, validate_did,
    validate_https_endpoint,
};
pub use runtime::{init_tracing, parse_bool_env, parse_env_usize, shutdown_signal};

/// Errors produced by shared Labyrinth service scaffolding.
#[derive(Debug, thiserror::Error)]
pub enum ServiceCommonError {
    #[error("configuration error: {0}")]
    Config(String),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("invalid request: {0}")]
    InvalidRequest(String),
    #[error("forbidden: {0}")]
    Forbidden(String),
    #[error("internal server error")]
    Internal,
}

pub type Result<T, E = ServiceCommonError> = core::result::Result<T, E>;
