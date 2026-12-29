//! Requests that try to act for another account must change nothing.

use super::*;
use axum::body::Body;
use axum::http::{Method, Request};
use labyrinth_protocol::RecoveryTransitKeypair;
use labyrinth_service_auth::test_support::{TestCaller, forged_requests};
use tower::ServiceExt as _;

const SERVICE_DID: &str = "did:web:recovery.catbird.blue";
pub(super) const VICTIM_DID: &str = "did:plc:victimvictimvictimvictim";
const ATTACKER_DID: &str = "did:plc:attackerattackerattacker";
const PUT: &str = "blue.catbird.partridge.putRecoveryShare";
const GET: &str = "blue.catbird.partridge.getRecoveryShare";
const DELETE: &str = "blue.catbird.partridge.deleteRecoveryShare";
const LIST: &str = "blue.catbird.partridge.listRecoveryShares";
pub(super) const STORED_VID: [u8; 16] = [0x12; 16];
const FETCH_TOKEN: [u8; 32] = [0x44; 32];

pub(super) struct Fixture {
    pub(super) state: Arc<RecoveryState>,
    pub(super) victim: TestCaller,
    attacker: TestCaller,
    _dir: tempfile::TempDir,
}

/// Everything an attacker could have changed.
#[derive(Debug, PartialEq)]
pub(super) struct Snapshot {
    shares: Vec<(String, Vec<u8>, i64)>,
    tombstones: usize,
    rate_limited: usize,
}

impl Fixture {
    /// A server where the victim has one stored share.
    pub(super) async fn new() -> Self {
        Self::with_database(None, tempfile::tempdir().unwrap()).await
    }

    pub(super) async fn with_database(db_path: Option<&Path>, dir: tempfile::TempDir) -> Self {
        let fixture = Self::open(db_path, dir);
        let headers = fixture.token(&fixture.victim, PUT);
        let (status, body) = fixture
            .send(PUT, Some(VICTIM_DID), STORED_VID, &headers)
            .await;
        assert_eq!(status, 200, "{body}");
        fixture
    }

    /// Restarts the server on the same files.
    pub(super) fn reopen(self, db_path: &Path) -> Self {
        let Self { state, _dir, .. } = self;
        drop(state);
        Self::open(Some(db_path), _dir)
    }

    fn open(db_path: Option<&Path>, dir: tempfile::TempDir) -> Self {
        let victim = TestCaller::new(VICTIM_DID);
        let attacker = TestCaller::new(ATTACKER_DID);
        let state = RecoveryState::open(RecoveryConfig {
            service_did: SERVICE_DID.to_owned(),
            service_endpoint: None,
            db_path: db_path.map(Path::to_path_buf),
            tombstone_path: dir.path().join("tombstones.log"),
            ed_signing_seed: Zeroizing::new([0x22; 32]),
            kem_secret: Zeroizing::new([0x33; 32]),
            scrub_legacy_keys: false,
            kek_id: "test-kek".to_owned(),
            kek_bytes: Zeroizing::new(vec![0x5a; 32]),
            max_bad_attempts: MAX_BAD_ATTEMPTS,
            lockout_secs: DEFAULT_LOCKOUT_SECS,
            rate_limiter_max_entries: DEFAULT_RATE_LIMITER_MAX_ENTRIES,
            trusted_proxies: Vec::new(),
            max_tombstones_per_did: DEFAULT_MAX_TOMBSTONES_PER_DID,
            max_tombstones_total: DEFAULT_MAX_TOMBSTONES_TOTAL,
            backup_retention_secs: DEFAULT_BACKUP_RETENTION_SECS,
            tombstone_retention_secs: DEFAULT_TOMBSTONE_RETENTION_SECS,
            key_resolver: TestCaller::key_resolver(&[&victim, &attacker]),
        })
        .unwrap();
        Self {
            state,
            victim,
            attacker,
            _dir: dir,
        }
    }

    /// The victim's own view of the stored share.
    pub(super) async fn listed_share(&self) -> Value {
        let headers = self.token(&self.victim, LIST);
        let (status, body) = self.send(LIST, None, STORED_VID, &headers).await;
        assert_eq!(status, 200, "{body}");
        body["shares"][0].clone()
    }

    /// Fetches the stored share as the victim, stating `purpose`.
    pub(super) async fn fetch_for(&self, purpose: &str) {
        let headers = self.token(&self.victim, GET);
        let (status, body) = self
            .send_with(GET, None, STORED_VID, &headers, |body| {
                body["purpose"] = json!(purpose);
            })
            .await;
        assert_eq!(status, 200, "{body}");
    }

    pub(super) fn token(&self, caller: &TestCaller, nsid: &str) -> Vec<(&'static str, String)> {
        vec![("authorization", caller.bearer(SERVICE_DID, nsid))]
    }

    pub(super) async fn send(
        &self,
        nsid: &str,
        did: Option<&str>,
        vid: [u8; 16],
        headers: &[(&'static str, String)],
    ) -> (u16, Value) {
        self.send_with(nsid, did, vid, headers, |_| {}).await
    }

    async fn send_with(
        &self,
        nsid: &str,
        did: Option<&str>,
        vid: [u8; 16],
        headers: &[(&'static str, String)],
        edit: impl FnOnce(&mut Value),
    ) -> (u16, Value) {
        let mut uri = format!("/xrpc/{nsid}");
        let mut method = Method::POST;
        let mut body = json!({ "vdeviceId": AtBytes(vid.to_vec()) });
        if let Some(did) = did {
            body["did"] = json!(did);
        }
        match nsid {
            PUT => {
                body["share"] = json!(AtBytes(vec![0x99; 32]));
                body["fetchVerifier"] = json!(AtBytes(
                    fetch_verifier(VICTIM_DID, &vid, &FETCH_TOKEN).to_vec()
                ));
                body["mechanism"] = json!("code");
            }
            GET => {
                let recipient = RecoveryTransitKeypair::generate().unwrap();
                body["fetchToken"] = json!(AtBytes(FETCH_TOKEN.to_vec()));
                body["recipientPublicKey"] = json!(AtBytes(recipient.public_key_bytes().to_vec()));
            }
            DELETE => {}
            LIST => {
                method = Method::GET;
                body = Value::Null;
                if let Some(did) = did {
                    uri.push_str(&format!("?did={did}"));
                }
            }
            other => panic!("unknown route {other}"),
        }
        edit(&mut body);
        let mut request = Request::builder().method(method).uri(uri);
        for (name, value) in headers {
            request = request.header(*name, value);
        }
        let request = request.body(Body::from(body.to_string())).unwrap();
        let response = router(Arc::clone(&self.state))
            .oneshot(request)
            .await
            .unwrap();
        let status = response.status().as_u16();
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap();
        (status, serde_json::from_slice(&bytes).unwrap())
    }

    pub(super) fn snapshot(&self) -> Snapshot {
        let conn = self.state.db.writer_lock();
        let mut stmt = conn
            .prepare("SELECT did, vdevice_id, fetch_count FROM recovery_shares ORDER BY 1, 2")
            .unwrap();
        let shares = stmt
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        let limiter = self.state.limiter.lock().unwrap();
        Snapshot {
            shares,
            tombstones: self.state.tombstones.lock().unwrap().entries.len(),
            rate_limited: limiter.by_did.len() + limiter.by_ip.len(),
        }
    }

    /// Sends every forged request to `nsid` and reports all the ones that got through.
    async fn assert_forgeries_refused(&self, nsid: &str, vid: [u8; 16]) {
        let mut failures = Vec::new();
        for forged in forged_requests(&self.victim, &self.attacker, SERVICE_DID, nsid) {
            let before = self.snapshot();
            let did = forged.states_victim_did.then_some(VICTIM_DID);
            let (status, body) = self.send(nsid, did, vid, &forged.headers).await;
            if status != forged.expected_status {
                failures.push(format!(
                    "{}: expected {}, got {status} {body}",
                    forged.name, forged.expected_status
                ));
            }
            if self.snapshot() != before {
                failures.push(format!("{}: changed stored state", forged.name));
            }
        }
        assert!(failures.is_empty(), "{nsid}:\n{}", failures.join("\n"));
    }
}

#[tokio::test]
async fn delete_without_a_token_leaves_the_named_accounts_share() {
    let fixture = Fixture::new().await;
    let before = fixture.snapshot();
    let (status, body) = fixture
        .send(DELETE, Some(VICTIM_DID), STORED_VID, &[])
        .await;
    assert_eq!(status, 401, "{body}");
    assert_eq!(body["error"], "MissingJwt");
    assert_eq!(fixture.snapshot(), before);
}

#[tokio::test]
async fn delete_refuses_every_forged_caller() {
    let fixture = Fixture::new().await;
    fixture.assert_forgeries_refused(DELETE, STORED_VID).await;
}

#[tokio::test]
async fn put_refuses_every_forged_caller() {
    let fixture = Fixture::new().await;
    fixture.assert_forgeries_refused(PUT, [0x34; 16]).await;
}

#[tokio::test]
async fn get_refuses_every_forged_caller() {
    let fixture = Fixture::new().await;
    fixture.assert_forgeries_refused(GET, STORED_VID).await;
}

#[tokio::test]
async fn list_refuses_every_forged_caller() {
    let fixture = Fixture::new().await;
    fixture.assert_forgeries_refused(LIST, STORED_VID).await;
}

#[tokio::test]
async fn unauthenticated_probes_cannot_lock_an_account_out() {
    let fixture = Fixture::new().await;
    for _ in 0..=MAX_BAD_ATTEMPTS {
        // No share has this id, so an authenticated caller would be charged a bad attempt.
        let (status, _) = fixture.send(GET, Some(VICTIM_DID), [0x77; 16], &[]).await;
        assert_eq!(status, 401);
    }
    assert_eq!(fixture.snapshot().rate_limited, 0);
}

#[tokio::test]
async fn a_token_works_once() {
    let fixture = Fixture::new().await;
    let token = fixture.token(&fixture.victim, LIST);
    let (first, _) = fixture.send(LIST, None, STORED_VID, &token).await;
    let (second, body) = fixture.send(LIST, None, STORED_VID, &token).await;
    assert_eq!((first, second), (200, 401), "{body}");
}

#[tokio::test]
async fn the_token_decides_the_account_and_did_headers_are_ignored() {
    let fixture = Fixture::new().await;
    let mut headers = fixture.token(&fixture.attacker, LIST);
    headers.push(("x-catbird-did", VICTIM_DID.to_owned()));
    headers.push(("x-caller-did", VICTIM_DID.to_owned()));
    let (status, body) = fixture.send(LIST, None, STORED_VID, &headers).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["shares"], json!([]));
}

#[tokio::test]
async fn a_token_may_name_the_service_did_alone_or_with_its_own_service_id() {
    let fixture = Fixture::new().await;
    let Json(document) = well_known_did(State(Arc::clone(&fixture.state))).await;
    assert_eq!(document["service"][0]["id"], "#labyrinth_recovery");

    for (audience, expected) in [
        ("did:web:recovery.catbird.blue", 200),
        ("did:web:recovery.catbird.blue#labyrinth_recovery", 200),
        ("did:web:recovery.catbird.blue#labyrinth_witness", 401),
        ("did:web:recovery.catbird.blue#labyrinth_recovery_kem", 401),
        ("did:web:witness.catbird.blue#labyrinth_witness", 401),
        ("did:web:witness.catbird.blue#labyrinth_recovery", 401),
    ] {
        let token = vec![("authorization", fixture.victim.bearer(audience, LIST))];
        let (status, body) = fixture.send(LIST, None, STORED_VID, &token).await;
        assert_eq!(status, expected, "{audience}: {body}");
        if expected == 401 {
            assert_eq!(body["error"], "BadJwtAudience", "{audience}");
        }
    }
}
