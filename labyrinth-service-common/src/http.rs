use std::collections::HashMap;
use std::net::SocketAddr;

use axum::{
    Json, Router,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use chrono::{SecondsFormat, Utc};
use serde_json::json;
use tokio::sync::oneshot;

use crate::{DbPool, Result, ServiceCommonError};

/// Copy `bytes` into a fixed-size `[u8; N]` array or return `InvalidRequest`.
pub fn fixed<const N: usize>(bytes: &[u8], field: &str) -> Result<[u8; N]> {
    bytes
        .try_into()
        .map_err(|_| ServiceCommonError::InvalidRequest(format!("{field} must be {N} bytes")))
}

/// Returns `true` if `did` is a bare `did:plc:` or `did:web:` identifier without fragments.
pub fn is_bare_did(did: &str) -> bool {
    (did.starts_with("did:plc:") || did.starts_with("did:web:"))
        && !did.contains('#')
        && did.len() <= 256
}

/// Validate that `did` is a bare DID or return `InvalidRequest`.
pub fn validate_did(did: &str, label: &str) -> Result<()> {
    if !is_bare_did(did) {
        return Err(ServiceCommonError::InvalidRequest(format!(
            "{label} must be a bare DID"
        )));
    }
    Ok(())
}

/// Validate an explicit `https://` public service endpoint URL.
pub fn validate_https_endpoint(url: &str) -> Result<String> {
    let trimmed = url.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(ServiceCommonError::Config(
            "public service endpoint must be a valid https:// URL without whitespace".into(),
        ));
    }
    let Some(rest) = trimmed.strip_prefix("https://") else {
        return Err(ServiceCommonError::Config(
            "public service endpoint must use the https:// scheme".into(),
        ));
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return Err(ServiceCommonError::Config(
            "public service endpoint must include a valid host".into(),
        ));
    }
    if let Some((host, port)) = authority.rsplit_once(':')
        && !authority.ends_with(']')
        && (host.is_empty() || port.parse::<u16>().is_err())
    {
        return Err(ServiceCommonError::Config(
            "public service endpoint has an invalid host or port".into(),
        ));
    }
    Ok(trimmed.to_owned())
}

/// Resolve and validate the public `https://` service endpoint from an explicit override or
/// `did:web:` origin.
pub fn resolve_service_endpoint(service_did: &str, explicit: Option<&str>) -> Result<String> {
    if let Some(override_url) = explicit {
        return validate_https_endpoint(override_url);
    }
    let derived = service_did
        .strip_prefix("did:web:")
        .map(|h| {
            format!(
                "https://{}",
                h.replace(':', "/").replace("%3A", ":").replace("%3a", ":")
            )
        })
        .ok_or_else(|| {
            ServiceCommonError::Config(
                "non-did:web service_did requires an explicit https:// service_endpoint".into(),
            )
        })?;
    validate_https_endpoint(&derived)
}

/// Current UTC timestamp formatted as RFC 3339 with millisecond precision and trailing `Z`.
pub fn now_rfc3339() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true)
}

/// A request may repeat its account DID, but only the verified caller's own.
pub fn require_own_account(caller: &str, stated: Option<&str>) -> Result<()> {
    match stated {
        Some(stated) if stated != caller => Err(ServiceCommonError::Forbidden(
            "the stated account is not the authenticated caller".into(),
        )),
        _ => Ok(()),
    }
}

/// Parse URL query parameters with percent-decoding (`+` decoded as space).
pub fn parse_query_params(raw: Option<&str>) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let Some(q) = raw else { return map };
    for pair in q.split('&').filter(|s| !s.is_empty()) {
        if let Some((k, v)) = pair.split_once('=') {
            map.insert(percent_decode(k), percent_decode(v));
        } else {
            map.insert(percent_decode(pair), String::new());
        }
    }
    map
}

/// Percent-decode a query component (`%XX` hex escapes and `+` as space).
pub fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        if bytes[i] == b'+' {
            out.push(b' ');
        } else {
            out.push(bytes[i]);
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Convert an ASCII hex digit byte to its numeric value `0..=15`.
pub fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Shared `/health` probe: 200 `{ "status": "ok" }` while `probe_sql` succeeds, 503 otherwise.
///
/// The probe reads a table, because SQLite answers a bare `SELECT 1` without touching the file.
pub async fn health_check<E>(db: &DbPool<E>, probe_sql: &'static str) -> Response
where
    E: From<ServiceCommonError> + core::fmt::Display + Send + 'static,
{
    let probe: core::result::Result<bool, E> = db
        .read(move |conn| {
            conn.query_row(probe_sql, [], |row| row.get::<_, bool>(0))
                .map_err(|err| E::from(ServiceCommonError::from(err)))
        })
        .await;
    match probe {
        Ok(_) => Json(json!({ "status": "ok" })).into_response(),
        Err(error) => {
            tracing::error!(%error, "health check failed");
            (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(json!({ "status": "unavailable" })),
            )
                .into_response()
        }
    }
}

/// Running Axum HTTP server with graceful shutdown and `Drop` abort behavior.
pub struct HttpServer {
    addr: SocketAddr,
    base_url: String,
    shutdown_tx: Option<oneshot::Sender<()>>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl HttpServer {
    /// Bind `bind_addr`, construct the router (receiving the resolved `http://{addr}` base URL),
    /// and serve until [`Self::shutdown`] or drop.
    pub async fn serve_on(
        bind_addr: &str,
        build_router: impl FnOnce(&str) -> Router,
    ) -> std::io::Result<Self> {
        let listener = tokio::net::TcpListener::bind(bind_addr).await?;
        let addr = listener.local_addr()?;
        let base_url = format!("http://{addr}");
        let app = build_router(&base_url);
        let (tx, rx) = oneshot::channel::<()>();
        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, app)
                .with_graceful_shutdown(async {
                    let _ = rx.await;
                })
                .await;
        });
        Ok(Self {
            addr,
            base_url,
            shutdown_tx: Some(tx),
            task: Some(task),
        })
    }

    /// Bind `bind_addr` and serve with [`SocketAddr`] `ConnectInfo` enabled on the router.
    pub async fn serve_on_with_connect_info(
        bind_addr: &str,
        build_router: impl FnOnce(&str) -> Router,
    ) -> std::io::Result<Self> {
        let listener = tokio::net::TcpListener::bind(bind_addr).await?;
        let addr = listener.local_addr()?;
        let base_url = format!("http://{addr}");
        let app = build_router(&base_url);
        let (tx, rx) = oneshot::channel::<()>();
        let task = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .with_graceful_shutdown(async {
                let _ = rx.await;
            })
            .await;
        });
        Ok(Self {
            addr,
            base_url,
            shutdown_tx: Some(tx),
            task: Some(task),
        })
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    pub async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
    }
}

impl Drop for HttpServer {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn did_validation_accepts_bare_plc_and_web() {
        assert!(is_bare_did("did:plc:alicealicealicealicealic"));
        assert!(is_bare_did("did:web:witness.catbird.blue"));
        assert!(!is_bare_did("did:web:witness.catbird.blue#frag"));
        assert!(!is_bare_did("did:key:z123"));
        assert!(validate_did("did:web:witness.catbird.blue", "did").is_ok());
        assert!(validate_did("bad", "did").is_err());
    }

    #[test]
    fn https_endpoint_and_did_web_resolution() {
        assert_eq!(
            resolve_service_endpoint("did:web:witness.catbird.blue", None).unwrap(),
            "https://witness.catbird.blue"
        );
        assert_eq!(
            resolve_service_endpoint("did:web:example.com%3A8443:sub", None).unwrap(),
            "https://example.com:8443/sub"
        );
        assert!(resolve_service_endpoint("did:plc:abc", None).is_err());
        assert!(validate_https_endpoint("http://example.com").is_err());
        assert!(validate_https_endpoint("https://user@example.com").is_err());
        assert!(validate_https_endpoint("https://example.com:notaport").is_err());
        assert_eq!(
            validate_https_endpoint("https://example.com:8443/path").unwrap(),
            "https://example.com:8443/path"
        );
    }

    #[test]
    fn query_param_and_percent_decoding() {
        let params = parse_query_params(Some("did=did%3Aplc%3Aabc&note=hello+world&flag"));
        assert_eq!(params.get("did").unwrap(), "did:plc:abc");
        assert_eq!(params.get("note").unwrap(), "hello world");
        assert_eq!(params.get("flag").unwrap(), "");
    }

    #[test]
    fn require_own_account_enforces_match() {
        assert!(require_own_account("did:plc:a", None).is_ok());
        assert!(require_own_account("did:plc:a", Some("did:plc:a")).is_ok());
        assert!(require_own_account("did:plc:a", Some("did:plc:b")).is_err());
    }
}
