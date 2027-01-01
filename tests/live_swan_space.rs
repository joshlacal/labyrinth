//! Swan's local OAuth bridge exposes a private mailbox as a missing Space.
//! Run only with the disposable test environment documented in the build guide.

#![cfg(not(target_arch = "wasm32"))]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use futures::executor::block_on;
use labyrinth::Error;
use labyrinth::store::MailboxStore;
use labyrinth::store::space::{SpaceError, SpaceRpc, endpoint};
use serde_json::Value;

#[path = "support/live_space.rs"]
mod live_space;

// Only wrap the two existing cross-account calls. Observe the original status
// and error name before the store maps them to its public error type.
struct SwanPeer {
    inner: Arc<dyn SpaceRpc>,
    calls: Arc<AtomicUsize>,
}

impl SwanPeer {
    fn observed(
        &self,
        method: &str,
        reply: Result<Vec<u8>, SpaceError>,
    ) -> Result<Vec<u8>, SpaceError> {
        let index = self.calls.fetch_add(1, Ordering::Relaxed);
        assert_eq!(
            [endpoint::LIST_RECORDS, endpoint::APPLY_WRITES].get(index),
            Some(&method)
        );
        assert!(
            reply.as_ref().is_err_and(
                |err| err.status == 404 && err.error.as_deref() == Some("SpaceNotFound")
            ),
            "expected HTTP 404 SpaceNotFound from {method}"
        );
        reply
    }
}

#[async_trait::async_trait]
impl SpaceRpc for SwanPeer {
    async fn query(&self, nsid: &str, params: &[(&str, String)]) -> Result<Vec<u8>, SpaceError> {
        self.observed(nsid, self.inner.query(nsid, params).await)
    }

    async fn query_bounded(
        &self,
        nsid: &str,
        params: &[(&str, String)],
        max_bytes: usize,
    ) -> Result<Vec<u8>, SpaceError> {
        self.observed(
            nsid,
            self.inner.query_bounded(nsid, params, max_bytes).await,
        )
    }

    async fn procedure(&self, nsid: &str, payload: &[u8]) -> Result<Vec<u8>, SpaceError> {
        self.observed(nsid, self.inner.procedure(nsid, payload).await)
    }

    async fn procedure_bounded(
        &self,
        nsid: &str,
        payload: &[u8],
        max_bytes: usize,
    ) -> Result<Vec<u8>, SpaceError> {
        self.observed(
            nsid,
            self.inner.procedure_bounded(nsid, payload, max_bytes).await,
        )
    }
}

fn require_local_fixture(session: &Value) {
    assert_eq!(session["fixture"].as_str(), Some("swan-disposable"));
    let url = session["pds"]
        .as_str()
        .and_then(|s| s.parse::<ureq::http::Uri>().ok())
        .expect("expected a local test bridge URI");
    assert_eq!(url.scheme_str(), Some("http"));
    assert_eq!(url.host(), Some("127.0.0.1"));
    assert!(url.port_u16().is_some_and(|port| port != 0));
}

#[test]
#[ignore = "requires a disposable Swan bridge and LABYRINTH_SWAN_SPACE_PDS session file"]
fn lifecycle_on_a_local_swan_space() {
    let session = live_space::session("LABYRINTH_SWAN_SPACE_PDS")
        .expect("LABYRINTH_SWAN_SPACE_PDS must name the disposable bridge session file");
    require_local_fixture(&session);
    let calls = Arc::new(AtomicUsize::new(0));
    live_space::lifecycle(
        &session,
        |inner| {
            Arc::new(SwanPeer {
                inner,
                calls: calls.clone(),
            })
        },
        |owner, as_bob, dev| {
            let devices = || {
                let mut rows = block_on(owner.list_devices()).unwrap();
                rows.sort_by(|a, b| a.device_key_pubkey.0.cmp(&b.device_key_pubkey.0));
                rows
            };
            let before = devices();
            assert!(!before.is_empty());
            assert_eq!(
                block_on(as_bob.list_devices()).unwrap_err(),
                Error::NotFound("space")
            );
            assert!(devices() == before, "owner devices changed after peer read");
            assert_eq!(
                block_on(as_bob.create_device(dev)).unwrap_err(),
                Error::NotFound("space")
            );
            assert!(
                devices() == before,
                "owner devices changed after peer write"
            );
            assert_eq!(calls.load(Ordering::Relaxed), 2);
        },
    );
}
