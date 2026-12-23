//! Test accounts, real service tokens and forged requests for the service test suites.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use petrel_crypto::{
    PrivateKey, ServiceAuthKeyResolver, ServiceJWT, ServiceJWTMintOptions, ServiceJWTSigningKey,
    StaticServiceAuthKeyResolver,
};

/// An account with its own `#atproto` signing key.
pub struct TestCaller {
    did: String,
    key: PrivateKey,
}

impl TestCaller {
    pub fn new(did: &str) -> Self {
        Self {
            did: did.to_owned(),
            key: PrivateKey::generate_k256().expect("generate test key"),
        }
    }

    pub fn did(&self) -> &str {
        &self.did
    }

    /// A fresh `Authorization` value, as this account's PDS would issue it.
    pub fn bearer(&self, audience: &str, nsid: &str) -> String {
        self.mint(&ServiceJWTMintOptions::new(&self.did, audience, Some(nsid)))
    }

    /// Signs arbitrary claims with this account's key.
    pub fn mint(&self, options: &ServiceJWTMintOptions<'_>) -> String {
        let token = ServiceJWT::mint_sync(options, ServiceJWTSigningKey::PrivateKey(&self.key))
            .expect("mint test token");
        format!("Bearer {token}")
    }

    /// A resolver that knows exactly `callers`.
    pub fn key_resolver(callers: &[&Self]) -> Arc<dyn ServiceAuthKeyResolver> {
        let keys: HashMap<_, _> = callers
            .iter()
            .map(|caller| (caller.did.clone(), caller.key.public_key().clone()))
            .collect();
        Arc::new(StaticServiceAuthKeyResolver::new(keys))
    }
}

/// A request that tries to act for a victim without the victim's authority.
pub struct ForgedRequest {
    pub name: &'static str,
    pub headers: Vec<(&'static str, String)>,
    /// Whether the request also names the victim in its body or query.
    pub states_victim_did: bool,
    pub expected_status: u16,
}

/// Every way of naming `victim` that a service must refuse on route `nsid`.
pub fn forged_requests(
    victim: &TestCaller,
    attacker: &TestCaller,
    service_did: &str,
    nsid: &str,
) -> Vec<ForgedRequest> {
    let refuse = |name, headers| ForgedRequest {
        name,
        headers,
        states_victim_did: true,
        expected_status: 401,
    };
    let auth = |value: String| vec![("authorization", value)];
    let claims = ServiceJWTMintOptions::new(victim.did(), service_did, Some(nsid));
    let encode = |json: String| URL_SAFE_NO_PAD.encode(json);
    let device_claim = encode(format!(r#"{{"did":"{}"}}"#, victim.did()));
    let mut unsigned = victim.bearer(service_did, nsid);
    unsigned.truncate(unsigned.rfind('.').expect("compact token") + 1);
    let alg_none = {
        let payload = unsigned.split('.').nth(1).expect("token payload");
        let header = encode(r#"{"alg":"none","typ":"JWT"}"#.to_owned());
        format!("Bearer {header}.{payload}.")
    };

    vec![
        refuse("no token, victim did stated in the request", vec![]),
        ForgedRequest {
            states_victim_did: false,
            ..refuse(
                "victim did only in x-catbird-did",
                vec![("x-catbird-did", victim.did().to_owned())],
            )
        },
        ForgedRequest {
            states_victim_did: false,
            ..refuse(
                "victim did only in x-caller-did",
                vec![("x-caller-did", victim.did().to_owned())],
            )
        },
        refuse(
            "unverified device claim headers",
            vec![
                ("catbird-partridge-write", device_claim.clone()),
                ("catbird-partridge-read", device_claim),
            ],
        ),
        refuse("token with its signature removed", auth(unsigned)),
        refuse("token with alg none", auth(alg_none)),
        refuse(
            "token signed by the wrong key",
            auth(attacker.mint(&claims)),
        ),
        refuse(
            "token for another service",
            auth(victim.bearer("did:web:other.catbird.blue", nsid)),
        ),
        refuse(
            "token for another method",
            auth(victim.bearer(service_did, "blue.catbird.partridge.somethingElse")),
        ),
        refuse(
            "token bound to no method",
            auth(victim.mint(&ServiceJWTMintOptions {
                lexicon_method: None,
                ..claims.clone()
            })),
        ),
        refuse(
            "expired token",
            auth(victim.mint(&ServiceJWTMintOptions {
                now: SystemTime::now() - Duration::from_secs(600),
                ..claims.clone()
            })),
        ),
        refuse(
            "token that lives too long",
            auth(victim.mint(&ServiceJWTMintOptions {
                lifetime: Duration::from_secs(600),
                ..claims.clone()
            })),
        ),
        refuse(
            "two Authorization headers",
            vec![
                ("authorization", victim.bearer(service_did, nsid)),
                ("authorization", attacker.bearer(service_did, nsid)),
            ],
        ),
        ForgedRequest {
            expected_status: 403,
            ..refuse(
                "attacker's own valid token, victim did stated in the request",
                auth(attacker.bearer(service_did, nsid)),
            )
        },
    ]
}
