//! Requests that try to act for another account must change nothing.

use super::tests::make_epoch_wire;
use super::*;
use axum::body::Body;
use axum::http::Request;
use labyrinth_service_auth::test_support::{TestCaller, forged_requests};
use tower::ServiceExt as _;

const SERVICE_DID: &str = "did:web:witness.catbird.blue";
pub(super) const VICTIM_DID: &str = "did:plc:victimvictimvictimvictim";
const ATTACKER_DID: &str = "did:plc:attackerattackerattacker";
const PUBLISH_HEAD: &str = "blue.catbird.partridge.publishEpochHead";
const PURGE: &str = "blue.catbird.partridge.purgeMailbox";
const PUBLISH_BINDING: &str = "blue.catbird.partridge.publishCustodianBinding";

pub(super) struct Fixture {
    state: Arc<WitnessState>,
    pub(super) victim: TestCaller,
    attacker: TestCaller,
}

impl Fixture {
    fn new() -> Self {
        let victim = TestCaller::new(VICTIM_DID);
        let attacker = TestCaller::new(ATTACKER_DID);
        let keys = TestCaller::key_resolver(&[&victim, &attacker]);
        let state = WitnessState::open(WitnessConfig {
            service_did: SERVICE_DID.to_owned(),
            service_endpoint: None,
            db_path: None,
            signing_seed: Zeroizing::new([0x33; 32]),
            scrub_legacy_keys: false,
            key_resolver: keys,
        })
        .unwrap();
        Self {
            state,
            victim,
            attacker,
        }
    }

    /// A witness that already holds the victim's genesis epoch, attested by `device`.
    pub(super) async fn with_victim_epoch(device: &SigningKey) -> Self {
        let fixture = Self::new();
        let headers = fixture.token(&fixture.victim, PUBLISH_HEAD);
        let (status, body) = fixture
            .send(PUBLISH_HEAD, genesis_body(device), &headers)
            .await;
        assert_eq!(status, 200, "{body}");
        fixture
    }

    pub(super) fn token(&self, caller: &TestCaller, nsid: &str) -> Vec<(&'static str, String)> {
        vec![("authorization", caller.bearer(SERVICE_DID, nsid))]
    }

    pub(super) async fn send(
        &self,
        nsid: &str,
        body: Value,
        headers: &[(&'static str, String)],
    ) -> (u16, Value) {
        let mut request = Request::post(format!("/xrpc/{nsid}"));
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

    /// Row counts for epoch heads, purge floors and custodian bindings.
    pub(super) fn snapshot(&self) -> [i64; 3] {
        let conn = self.state.db.lock().unwrap();
        ["epoch_heads", "epoch_head_floors", "custodian_bindings"].map(|table| {
            conn.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |row| {
                row.get(0)
            })
            .unwrap()
        })
    }

    /// Sends `body` with every forged caller and reports all the ones that got through.
    /// `did` is dropped from the body when the forgery names the victim only in a header.
    async fn assert_forgeries_refused(&self, nsid: &str, body: Value) {
        let mut failures = Vec::new();
        for forged in forged_requests(&self.victim, &self.attacker, SERVICE_DID, nsid) {
            let before = self.snapshot();
            let mut body = body.clone();
            if !forged.states_victim_did {
                body.as_object_mut().unwrap().remove("did");
            }
            let (status, reply) = self.send(nsid, body, &forged.headers).await;
            if status != forged.expected_status {
                failures.push(format!(
                    "{}: expected {}, got {status} {reply}",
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

/// A well-formed first epoch for the victim. Its signatures verify for whoever holds `device`,
/// which is why account authentication has to cover the first publish too.
fn genesis_body(device: &SigningKey) -> Value {
    let (epoch, _, _) = make_epoch_wire(VICTIM_DID, 0, device, None, None, 10);
    json!({ "did": VICTIM_DID, "epoch": epoch })
}

fn binding_body(device: &SigningKey) -> Value {
    let mut binding = RecoveryCustodianBinding {
        account_did: VICTIM_DID.to_owned(),
        custodian_did: "did:web:rec1.catbird.blue".to_owned(),
        share_generation: 1,
        prev_custodian_did: None,
        epoch_number: 0,
        signer_device_id: "dev-1".to_owned(),
        signature: Vec::new(),
    };
    binding.sign(device).unwrap();
    json!({ "binding": binding })
}

#[tokio::test]
async fn purge_without_a_token_leaves_the_named_accounts_history() {
    let fixture = Fixture::with_victim_epoch(&SigningKey::from_bytes(&[0x44; 32])).await;
    let before = fixture.snapshot();
    let (status, body) = fixture.send(PURGE, json!({ "did": VICTIM_DID }), &[]).await;
    assert_eq!(status, 401, "{body}");
    assert_eq!(body["error"], "MissingJwt");
    assert_eq!(fixture.snapshot(), before);
}

#[tokio::test]
async fn purge_refuses_every_forged_caller() {
    let fixture = Fixture::with_victim_epoch(&SigningKey::from_bytes(&[0x44; 32])).await;
    fixture
        .assert_forgeries_refused(PURGE, json!({ "did": VICTIM_DID }))
        .await;
}

#[tokio::test]
async fn a_stranger_cannot_claim_the_first_epoch_of_an_account() {
    let stranger_device = SigningKey::from_bytes(&[0x66; 32]);
    Fixture::new()
        .assert_forgeries_refused(PUBLISH_HEAD, genesis_body(&stranger_device))
        .await;
}

#[tokio::test]
async fn custodian_binding_needs_the_account_token_as_well_as_the_device_signature() {
    let device = SigningKey::from_bytes(&[0x44; 32]);
    let fixture = Fixture::with_victim_epoch(&device).await;
    fixture
        .assert_forgeries_refused(PUBLISH_BINDING, binding_body(&device))
        .await;

    // The account token does not replace the device signature either.
    let other_device = SigningKey::from_bytes(&[0x66; 32]);
    let headers = fixture.token(&fixture.victim, PUBLISH_BINDING);
    let (status, _) = fixture
        .send(PUBLISH_BINDING, binding_body(&other_device), &headers)
        .await;
    assert_eq!(status, 400);
    let headers = fixture.token(&fixture.victim, PUBLISH_BINDING);
    let (status, body) = fixture
        .send(PUBLISH_BINDING, binding_body(&device), &headers)
        .await;
    assert_eq!(status, 200, "{body}");
}

#[tokio::test]
async fn a_token_works_once() {
    let fixture = Fixture::with_victim_epoch(&SigningKey::from_bytes(&[0x44; 32])).await;
    let token = fixture.token(&fixture.victim, PURGE);
    let (first, _) = fixture.send(PURGE, json!({}), &token).await;
    let (second, body) = fixture.send(PURGE, json!({}), &token).await;
    assert_eq!((first, second), (200, 401), "{body}");
}

#[tokio::test]
async fn a_token_may_name_the_service_did_alone_or_with_its_own_service_id() {
    let fixture = Fixture::with_victim_epoch(&SigningKey::from_bytes(&[0x44; 32])).await;
    let Json(document) = well_known_did(State(Arc::clone(&fixture.state))).await;
    assert_eq!(document["service"][0]["id"], "#labyrinth_witness");

    for (audience, expected) in [
        ("did:web:witness.catbird.blue", 200),
        ("did:web:witness.catbird.blue#labyrinth_witness", 200),
        ("did:web:witness.catbird.blue#labyrinth_recovery", 401),
        ("did:web:witness.catbird.blue#labyrinth-witness-1", 401),
        ("did:web:recovery.catbird.blue#labyrinth_recovery", 401),
        ("did:web:recovery.catbird.blue#labyrinth_witness", 401),
    ] {
        let token = vec![("authorization", fixture.victim.bearer(audience, PURGE))];
        let (status, body) = fixture.send(PURGE, json!({}), &token).await;
        assert_eq!(status, expected, "{audience}: {body}");
        if expected == 401 {
            assert_eq!(body["error"], "BadJwtAudience", "{audience}");
        }
    }
}
