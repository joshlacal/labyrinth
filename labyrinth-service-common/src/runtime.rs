use crate::{Result, ServiceCommonError};

/// Initialize `tracing_subscriber` with `RUST_LOG` (defaulting to `info`).
pub fn init_tracing() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();
}

/// Parse a boolean environment variable (`1`, `true`, or `yes`, case-insensitive).
pub fn parse_bool_env(name: &str) -> bool {
    std::env::var(name)
        .ok()
        .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
}

/// Parse a `usize` environment variable, returning `default` if unset.
pub fn parse_env_usize(name: &str, default: usize) -> Result<usize> {
    match std::env::var(name) {
        Ok(raw) => raw
            .trim()
            .parse::<usize>()
            .map_err(|e| ServiceCommonError::Config(format!("invalid {name}='{raw}': {e}"))),
        Err(std::env::VarError::NotPresent) => Ok(default),
        Err(err) => Err(ServiceCommonError::Config(format!("invalid {name}: {err}"))),
    }
}

/// Resolve on SIGTERM, which service managers and `docker stop` send, or on Ctrl-C.
pub async fn shutdown_signal() -> std::io::Result<()> {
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
