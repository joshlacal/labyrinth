//! Integration test verifying that HTTP 429 + `Retry-After` from a live
//! `labyrinth-recovery` server maps cleanly to
//! `labyrinth::Error::RecoveryShareRateLimited { retry_after_secs }` with the
//! exact retry delay.

use std::sync::{Arc, Mutex};

use axum::http::{StatusCode, header::RETRY_AFTER};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use labyrinth::Error;
use labyrinth::recovery_share::{
    RecoveryShare, ShareStore, fetch_verifier, map_custodian_http_status,
};
use labyrinth::virtual_device::Mechanism;
use labyrinth_protocol::RecoveryTransitKeypair;
use labyrinth_recovery::{DEFAULT_LOCKOUT_SECS, MAX_BAD_ATTEMPTS, RecoveryServer};
use labyrinth_service_auth::test_support::TestCaller;
use serde_json::{Value, json};

const SERVICE_DID: &str = "did:web:recovery.catbird.blue";
const ALICE_DID: &str = "did:plc:alicealicealicealicealic";

const PUT_RECOVERY_SHARE: &str = "blue.catbird.partridge.putRecoveryShare";
const GET_RECOVERY_SHARE: &str = "blue.catbird.partridge.getRecoveryShare";
const DELETE_RECOVERY_SHARE: &str = "blue.catbird.partridge.deleteRecoveryShare";

fn at_bytes(bytes: &[u8]) -> Value {
    json!({ "$bytes": STANDARD.encode(bytes) })
}

fn decode_at_bytes(val: &Value) -> Vec<u8> {
    let b64 = val["$bytes"].as_str().expect("$bytes string");
    STANDARD_NO_PAD
        .decode(b64.trim_end_matches('='))
        .expect("valid base64")
}

struct HttpShareStore {
    client: reqwest::Client,
    base_url: String,
    did: String,
    caller: TestCaller,
    last_retry_after: Arc<Mutex<Option<u64>>>,
}

#[async_trait::async_trait]
impl ShareStore for HttpShareStore {
    async fn put_share(
        &self,
        vdevice_id: &[u8; 16],
        share: &RecoveryShare,
        fetch_verifier: &[u8; 32],
        _mechanism: Mechanism,
    ) -> labyrinth::Result<()> {
        let res = self
            .client
            .post(format!("{}/xrpc/{PUT_RECOVERY_SHARE}", self.base_url))
            .header(
                "authorization",
                self.caller.bearer(SERVICE_DID, PUT_RECOVERY_SHARE),
            )
            .json(&json!({
                "did": self.did,
                "vdeviceId": at_bytes(vdevice_id),
                "share": at_bytes(share.as_bytes()),
                "fetchVerifier": at_bytes(fetch_verifier),
                "mechanism": "code",
            }))
            .send()
            .await
            .map_err(|e| Error::Backend(e.to_string()))?;
        if res.status() == StatusCode::OK {
            return Ok(());
        }
        let status = res.status().as_u16();
        let retry_after = res
            .headers()
            .get(RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let body = res.text().await.unwrap_or_default();
        Err(map_custodian_http_status(
            status,
            retry_after.as_deref(),
            &body,
        ))
    }

    async fn get_share(
        &self,
        vdevice_id: &[u8; 16],
        fetch_token: &[u8; 32],
    ) -> labyrinth::Result<Option<RecoveryShare>> {
        let transit_kp = RecoveryTransitKeypair::generate().expect("transit keypair");
        let res = self
            .client
            .post(format!("{}/xrpc/{GET_RECOVERY_SHARE}", self.base_url))
            .header(
                "authorization",
                self.caller.bearer(SERVICE_DID, GET_RECOVERY_SHARE),
            )
            .json(&json!({
                "did": self.did,
                "vdeviceId": at_bytes(vdevice_id),
                "fetchToken": at_bytes(fetch_token),
                "recipientPublicKey": at_bytes(&transit_kp.public_key_bytes()),
                "purpose": "restore",
            }))
            .send()
            .await
            .map_err(|e| Error::Backend(e.to_string()))?;

        let status = res.status();
        if status == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if status == StatusCode::OK {
            let body: Value = res
                .json()
                .await
                .map_err(|e| Error::Backend(e.to_string()))?;
            let enc = decode_at_bytes(&body["enc"]);
            let sealed = decode_at_bytes(&body["sealedShare"]);
            let unsealed = transit_kp
                .open(&self.did, vdevice_id, &enc, &sealed)
                .map_err(|_| Error::Decrypt)?;
            return Ok(Some(RecoveryShare::from_bytes(*unsealed)));
        }

        let retry_after = res
            .headers()
            .get(RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        if let Some(secs) = retry_after.as_deref().and_then(|s| s.parse::<u64>().ok()) {
            *self.last_retry_after.lock().unwrap() = Some(secs);
        }
        let body = res.text().await.unwrap_or_default();
        Err(map_custodian_http_status(
            status.as_u16(),
            retry_after.as_deref(),
            &body,
        ))
    }

    async fn delete_share(&self, vdevice_id: &[u8; 16]) -> labyrinth::Result<()> {
        let res = self
            .client
            .post(format!("{}/xrpc/{DELETE_RECOVERY_SHARE}", self.base_url))
            .header(
                "authorization",
                self.caller.bearer(SERVICE_DID, DELETE_RECOVERY_SHARE),
            )
            .json(&json!({
                "did": self.did,
                "vdeviceId": at_bytes(vdevice_id),
            }))
            .send()
            .await
            .map_err(|e| Error::Backend(e.to_string()))?;
        if res.status() == StatusCode::OK {
            Ok(())
        } else {
            Err(Error::Backend(format!("delete failed: {}", res.status())))
        }
    }
}

#[tokio::test]
async fn custodian_http_429_retry_after_maps_to_typed_rate_limit_error() {
    let alice = TestCaller::new(ALICE_DID);
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("recovery.db");
    let tombstone_path = dir.path().join("tombstones.log");

    let server = RecoveryServer::start_ephemeral(
        SERVICE_DID,
        Some(&db_path),
        &tombstone_path,
        TestCaller::key_resolver(&[&alice]),
    )
    .await
    .unwrap();

    let last_retry_after = Arc::new(Mutex::new(None));
    let store = HttpShareStore {
        client: reqwest::Client::builder().no_proxy().build().unwrap(),
        base_url: server.base_url().to_owned(),
        did: ALICE_DID.to_owned(),
        caller: alice,
        last_retry_after: last_retry_after.clone(),
    };

    let vid = [0x42u8; 16];
    let share = RecoveryShare::from_bytes([0x77u8; 32]);
    let good_token = [0x11u8; 32];
    let bad_token = [0x22u8; 32];
    let verifier = fetch_verifier(ALICE_DID, &vid, &good_token);

    store
        .put_share(&vid, &share, &verifier, Mechanism::Code)
        .await
        .unwrap();
    assert_eq!(
        store.get_share(&vid, &good_token).await.unwrap(),
        Some(share)
    );

    // Exhaust the custodian's MAX_BAD_ATTEMPTS (5) threshold.
    for _ in 0..MAX_BAD_ATTEMPTS {
        assert_eq!(store.get_share(&vid, &bad_token).await.unwrap(), None);
    }

    // The next request (even with the valid fetch token) hits HTTP 429 with
    // Retry-After and maps to Error::RecoveryShareRateLimited with the exact delay.
    let err = store.get_share(&vid, &good_token).await.unwrap_err();
    let expected_secs = last_retry_after
        .lock()
        .unwrap()
        .expect("server returned numeric Retry-After header");
    assert!(
        (1..=DEFAULT_LOCKOUT_SECS).contains(&expected_secs),
        "unexpected Retry-After: {expected_secs}"
    );
    assert_eq!(
        err,
        Error::RecoveryShareRateLimited {
            retry_after_secs: expected_secs,
        }
    );

    server.shutdown().await;
}
