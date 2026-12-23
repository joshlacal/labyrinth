use std::net::IpAddr;

use http::{HeaderMap, HeaderName, HeaderValue};
use petrel_atproto::identity::{DnsError, DnsResolver};
use petrel_crypto::{ServiceAuthError, ServiceJWTMintOptions};

use crate::key_resolver::key_resolver_with_dns;
use crate::test_support::{TestCaller, forged_requests};
use crate::{CallerAuth, MAXIMUM_TOKEN_LIFETIME};

const SERVICE_DID: &str = "did:web:recovery.catbird.blue";
const SERVICE_ID: &str = "labyrinth_recovery";
const NSID: &str = "blue.catbird.partridge.deleteRecoveryShare";
const ALICE_DID: &str = "did:plc:alicealicealicealicealic";
const MALLORY_DID: &str = "did:plc:mallorymallorymallorymal";

fn header_map(headers: &[(&'static str, String)]) -> HeaderMap {
    let mut map = HeaderMap::new();
    for (name, value) in headers {
        map.append(
            HeaderName::from_static(name),
            HeaderValue::from_str(value).unwrap(),
        );
    }
    map
}

fn auth_for(callers: &[&TestCaller]) -> CallerAuth {
    CallerAuth::new(SERVICE_DID, SERVICE_ID, TestCaller::key_resolver(callers))
}

async fn code(auth: &CallerAuth, authorization: String) -> Result<String, &'static str> {
    let headers = header_map(&[("authorization", authorization)]);
    auth.verify(&headers, NSID)
        .await
        .map_err(|error| error.code())
}

#[tokio::test]
async fn returns_the_issuer_of_a_valid_token_once() {
    let alice = TestCaller::new(ALICE_DID);
    let auth = auth_for(&[&alice]);
    let token = alice.bearer(SERVICE_DID, NSID);
    assert_eq!(code(&auth, token.clone()).await, Ok(ALICE_DID.to_owned()));
    assert_eq!(code(&auth, token).await, Err("BadJwt"));
}

#[tokio::test]
async fn never_identifies_the_victim_from_a_forged_request() {
    let alice = TestCaller::new(ALICE_DID);
    let mallory = TestCaller::new(MALLORY_DID);
    let auth = auth_for(&[&alice, &mallory]);
    for forged in forged_requests(&alice, &mallory, SERVICE_DID, NSID) {
        let result = auth.verify(&header_map(&forged.headers), NSID).await;
        if forged.expected_status == 401 {
            assert!(result.is_err(), "{}", forged.name);
        } else {
            assert_eq!(result.as_deref(), Ok(MALLORY_DID), "{}", forged.name);
        }
    }
}

#[tokio::test]
async fn accepts_the_maximum_lifetime_and_nothing_longer() {
    let alice = TestCaller::new(ALICE_DID);
    let auth = auth_for(&[&alice]);
    let mut options = ServiceJWTMintOptions::new(ALICE_DID, SERVICE_DID, Some(NSID));
    options.lifetime = MAXIMUM_TOKEN_LIFETIME;
    assert!(code(&auth, alice.mint(&options)).await.is_ok());
    options.lifetime += std::time::Duration::from_secs(1);
    assert_eq!(code(&auth, alice.mint(&options)).await, Err("BadJwt"));
}

#[tokio::test]
async fn an_account_whose_key_cannot_be_resolved_is_refused() {
    let alice = TestCaller::new(ALICE_DID);
    let token = alice.bearer(SERVICE_DID, NSID);
    assert_eq!(code(&auth_for(&[]), token).await, Err("BadJwtSignature"));
}

#[tokio::test]
async fn error_text_reveals_nothing_from_the_token() {
    let alice = TestCaller::new(ALICE_DID);
    let headers = header_map(&[(
        "authorization",
        alice.bearer("did:web:other.catbird.blue", NSID),
    )]);
    let error = auth_for(&[&alice])
        .verify(&headers, NSID)
        .await
        .unwrap_err();
    assert_eq!(error.code(), "BadJwtAudience");
    let text = format!("{error} {error:?}");
    assert!(!text.contains("other.catbird.blue") && !text.contains("alice"));
}

/// Answers every name with one address, like an attacker's DNS server.
#[derive(Clone)]
struct FixedDns(IpAddr);

impl DnsResolver for FixedDns {
    async fn txt(&self, _name: &str) -> Result<Vec<String>, DnsError> {
        Ok(Vec::new())
    }

    async fn lookup_ip(&self, _host: &str) -> Result<Vec<IpAddr>, DnsError> {
        Ok(vec![self.0])
    }
}

#[tokio::test]
async fn did_web_lookups_refuse_internal_addresses() {
    for address in [
        "127.0.0.1",
        "10.0.0.8",
        "169.254.169.254",
        "::1",
        "fe80::1",
        "fd00::1",
    ] {
        let resolver = key_resolver_with_dns(FixedDns(address.parse().unwrap())).unwrap();
        let error = resolver
            .signing_key("did:web:attacker.catbird.blue", false)
            .await
            .unwrap_err();
        let ServiceAuthError::KeyResolutionFailed { reason, .. } = error else {
            panic!("{address}: {error:?}");
        };
        assert!(reason.contains("network policy"), "{address}: {reason}");
    }
}
