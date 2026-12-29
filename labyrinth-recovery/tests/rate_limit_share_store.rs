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
    RecoveryShare, ShareQuota, ShareStore, fetch_verifier, map_custodian_http_status,
};
use labyrinth::virtual_device::Mechanism;
use labyrinth_protocol::RecoveryTransitKeypair;
use labyrinth_recovery::{
    DEFAULT_LOCKOUT_SECS, DEFAULT_RATE_LIMITER_MAX_ENTRIES, MAX_BAD_ATTEMPTS, MAX_SHARES_PER_DID,
    QUOTA_EXCEEDED_STATUS, RecoveryConfig, RecoveryServer, RecoveryState,
};
use labyrinth_service_auth::test_support::TestCaller;
use serde_json::{Value, json};
use zeroize::Zeroizing;

const SERVICE_DID: &str = "did:web:recovery.catbird.blue";
const ALICE_DID: &str = "did:plc:alicealicealicealicealic";

const PUT_RECOVERY_SHARE: &str = "blue.catbird.partridge.putRecoveryShare";
const GET_RECOVERY_SHARE: &str = "blue.catbird.partridge.getRecoveryShare";
const DELETE_RECOVERY_SHARE: &str = "blue.catbird.partridge.deleteRecoveryShare";
const LIST_RECOVERY_SHARES: &str = "blue.catbird.partridge.listRecoveryShares";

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

    async fn share_quota(&self) -> labyrinth::Result<Option<ShareQuota>> {
        let res = self
            .client
            .get(format!("{}/xrpc/{LIST_RECOVERY_SHARES}", self.base_url))
            .header(
                "authorization",
                self.caller.bearer(SERVICE_DID, LIST_RECOVERY_SHARES),
            )
            .send()
            .await
            .map_err(|e| Error::Backend(e.to_string()))?;
        if res.status() != StatusCode::OK {
            let status = res.status().as_u16();
            let retry_after = res
                .headers()
                .get(RETRY_AFTER)
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            let body = res.text().await.unwrap_or_default();
            return Err(map_custodian_http_status(
                status,
                retry_after.as_deref(),
                &body,
            ));
        }
        let body: Value = res
            .json()
            .await
            .map_err(|e| Error::Backend(e.to_string()))?;
        let Some(quota) = body.get("quota") else {
            return Ok(None);
        };
        let remaining_live_shares = quota["remainingLiveShares"]
            .as_u64()
            .ok_or_else(|| Error::Backend("missing remainingLiveShares".into()))?
            as usize;
        let remaining_tombstones = quota["remainingTombstones"]
            .as_u64()
            .ok_or_else(|| Error::Backend("missing remainingTombstones".into()))?
            as usize;
        Ok(Some(ShareQuota {
            remaining_live_shares,
            remaining_tombstones,
        }))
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

#[tokio::test]
async fn custodian_live_share_quota_maps_to_typed_error_without_retry_after() {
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

    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let store = HttpShareStore {
        client: client.clone(),
        base_url: server.base_url().to_owned(),
        did: ALICE_DID.to_owned(),
        caller: alice,
        last_retry_after: Arc::new(Mutex::new(None)),
    };

    let share = RecoveryShare::from_bytes([0x55u8; 32]);
    let token = [0x33u8; 32];

    for i in 0..MAX_SHARES_PER_DID {
        let mut vid = [0u8; 16];
        vid[0] = i as u8;
        let verifier = fetch_verifier(ALICE_DID, &vid, &token);
        store
            .put_share(&vid, &share, &verifier, Mechanism::Code)
            .await
            .unwrap();
    }

    let quota = store.share_quota().await.unwrap().expect("quota present");
    assert_eq!(quota.remaining_live_shares, 0);

    // The 33rd share hits non-429 quota status with no Retry-After header and
    // maps to Error::RecoveryShareLimitReached (never RecoveryShareRateLimited).
    let overflow_vid = [0xffu8; 16];
    let overflow_verifier = fetch_verifier(ALICE_DID, &overflow_vid, &token);
    let raw_res = client
        .post(format!("{}/xrpc/{PUT_RECOVERY_SHARE}", server.base_url()))
        .header(
            "authorization",
            store.caller.bearer(SERVICE_DID, PUT_RECOVERY_SHARE),
        )
        .json(&json!({
            "did": ALICE_DID,
            "vdeviceId": at_bytes(&overflow_vid),
            "share": at_bytes(share.as_bytes()),
            "fetchVerifier": at_bytes(&overflow_verifier),
            "mechanism": "code",
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(raw_res.status(), QUOTA_EXCEEDED_STATUS);
    assert!(raw_res.headers().get(RETRY_AFTER).is_none());
    let raw_body = raw_res.text().await.unwrap();
    assert_eq!(
        map_custodian_http_status(QUOTA_EXCEEDED_STATUS.as_u16(), None, &raw_body),
        Error::RecoveryShareLimitReached
    );

    let err = store
        .put_share(&overflow_vid, &share, &overflow_verifier, Mechanism::Code)
        .await
        .unwrap_err();
    assert_eq!(err, Error::RecoveryShareLimitReached);

    // Deleting an existing share remains exempt from quota caps.
    store.delete_share(&[0u8; 16]).await.unwrap();
    let quota_after_delete = store.share_quota().await.unwrap().expect("quota present");
    assert_eq!(quota_after_delete.remaining_live_shares, 1);

    server.shutdown().await;
}

#[tokio::test]
async fn custodian_tombstone_quota_and_compaction_end_to_end() {
    let alice = TestCaller::new(ALICE_DID);
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("recovery.db");
    let tombstone_path = dir.path().join("tombstones.log");

    let state = RecoveryState::open(RecoveryConfig {
        service_did: SERVICE_DID.to_owned(),
        service_endpoint: None,
        db_path: Some(db_path),
        tombstone_path,
        ed_signing_seed: Zeroizing::new([0x11; 32]),
        kem_secret: Zeroizing::new([0x22; 32]),
        scrub_legacy_keys: false,
        kek_id: "test-kek".to_owned(),
        kek_bytes: Zeroizing::new(vec![0x5a; 32]),
        max_bad_attempts: MAX_BAD_ATTEMPTS,
        lockout_secs: DEFAULT_LOCKOUT_SECS,
        rate_limiter_max_entries: DEFAULT_RATE_LIMITER_MAX_ENTRIES,
        trusted_proxies: Vec::new(),
        max_tombstones_per_did: 2,
        max_tombstones_total: 10,
        backup_retention_secs: 60,
        tombstone_retention_secs: 120,
        key_resolver: TestCaller::key_resolver(&[&alice]),
    })
    .unwrap();
    let server = RecoveryServer::serve_on("127.0.0.1:0", state)
        .await
        .unwrap();

    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let store = HttpShareStore {
        client: client.clone(),
        base_url: server.base_url().to_owned(),
        did: ALICE_DID.to_owned(),
        caller: alice,
        last_retry_after: Arc::new(Mutex::new(None)),
    };

    let share = RecoveryShare::from_bytes([0x66u8; 32]);
    let token = [0x44u8; 32];

    for i in 1..=2u8 {
        let vid = [i; 16];
        let verifier = fetch_verifier(ALICE_DID, &vid, &token);
        store
            .put_share(&vid, &share, &verifier, Mechanism::Code)
            .await
            .unwrap();
        store.delete_share(&vid).await.unwrap();
    }

    let quota = store.share_quota().await.unwrap().expect("quota present");
    assert_eq!(quota.remaining_tombstones, 0);

    // Put fails with non-429 quota status, no Retry-After, and maps to RecoveryTombstoneLimitReached.
    let vid_3 = [3u8; 16];
    let verifier_3 = fetch_verifier(ALICE_DID, &vid_3, &token);
    let raw_res = client
        .post(format!("{}/xrpc/{PUT_RECOVERY_SHARE}", server.base_url()))
        .header(
            "authorization",
            store.caller.bearer(SERVICE_DID, PUT_RECOVERY_SHARE),
        )
        .json(&json!({
            "did": ALICE_DID,
            "vdeviceId": at_bytes(&vid_3),
            "share": at_bytes(share.as_bytes()),
            "fetchVerifier": at_bytes(&verifier_3),
            "mechanism": "code",
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(raw_res.status(), QUOTA_EXCEEDED_STATUS);
    assert!(raw_res.headers().get(RETRY_AFTER).is_none());
    let raw_body = raw_res.text().await.unwrap();
    assert_eq!(
        map_custodian_http_status(QUOTA_EXCEEDED_STATUS.as_u16(), None, &raw_body),
        Error::RecoveryTombstoneLimitReached
    );

    let err = store
        .put_share(&vid_3, &share, &verifier_3, Mechanism::Code)
        .await
        .unwrap_err();
    assert_eq!(err, Error::RecoveryTombstoneLimitReached);

    // Compacting once the tombstones age past the retention window restores admission.
    let future = chrono::Utc::now() + chrono::TimeDelta::seconds(130);
    let pruned = server.state().compact_tombstones_at(future).unwrap();
    assert_eq!(pruned, 2);

    let quota_after = store.share_quota().await.unwrap().expect("quota present");
    assert_eq!(quota_after.remaining_tombstones, 2);

    store
        .put_share(&vid_3, &share, &verifier_3, Mechanism::Code)
        .await
        .unwrap();

    server.shutdown().await;
}
