//! Caller authentication shared by the standalone `labyrinth-recovery` and `labyrinth-witness`
//! services.
//!
//! The caller of an account-scoped route is the issuer of a valid AT Protocol service token:
//! signed by the `#atproto` key in the issuer's DID document, addressed to this service, bound to
//! the route's NSID, short-lived and used once. Nothing else in a request identifies the caller.
//!
//! Used tokens are remembered in this process only, so each service must run as one instance.

#![forbid(unsafe_code)]

mod key_resolver;
#[cfg(any(test, feature = "test-support"))]
pub mod test_support;
#[cfg(test)]
mod tests;

use std::sync::Arc;
use std::time::Duration;

use http::{HeaderMap, header::AUTHORIZATION};
use petrel_crypto::{
    InMemoryServiceAuthReplayStore, ServiceAuthAudience, ServiceAuthError, ServiceAuthMethodPolicy,
    ServiceAuthRequiredClaims, ServiceAuthVerifier, ServiceAuthVerifierConfig,
};

pub use key_resolver::{KeyResolverError, network_key_resolver};
pub use petrel_crypto::ServiceAuthKeyResolver;

/// Longest-lived token accepted.
pub const MAXIMUM_TOKEN_LIFETIME: Duration = Duration::from_secs(120);

/// Why a caller was refused. Holds only the public XRPC error name, so logging or returning it
/// cannot reveal anything from the token.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("a valid account service token is required ({code})")]
pub struct CallerAuthError {
    code: &'static str,
}

impl CallerAuthError {
    /// The XRPC error name to return with HTTP 401.
    pub fn code(&self) -> &'static str {
        self.code
    }
}

impl From<ServiceAuthError> for CallerAuthError {
    fn from(error: ServiceAuthError) -> Self {
        Self {
            code: error.xrpc_error_name(),
        }
    }
}

/// Authenticates the callers of one service.
pub struct CallerAuth {
    verifier: ServiceAuthVerifier,
}

impl CallerAuth {
    /// Accepts tokens addressed to `service_did` or `service_did#service_id` and nothing else,
    /// signed by keys from `key_resolver`. `service_id` is the service's id in its DID document,
    /// which is the form a narrow OAuth `rpc` permission names.
    pub fn new(
        service_did: &str,
        service_id: &str,
        key_resolver: Arc<dyn ServiceAuthKeyResolver>,
    ) -> Self {
        let accept_bare_did = true;
        let mut config = ServiceAuthVerifierConfig::new(ServiceAuthAudience::service(
            service_did,
            service_id,
            accept_bare_did,
        ));
        config.required_claims = ServiceAuthRequiredClaims::SPECIFICATION;
        config.maximum_lifetime = MAXIMUM_TOKEN_LIFETIME;
        Self {
            verifier: ServiceAuthVerifier::from_config(
                config,
                key_resolver,
                Some(Arc::new(InMemoryServiceAuthReplayStore::new())),
            ),
        }
    }

    /// Returns the DID of the account calling `nsid`, and marks its token as used.
    pub async fn verify(&self, headers: &HeaderMap, nsid: &str) -> Result<String, CallerAuthError> {
        let mut values = headers.get_all(AUTHORIZATION).iter();
        let header = match (values.next(), values.next()) {
            (None, _) => None,
            (Some(value), None) => Some(
                value
                    .to_str()
                    .map_err(|_| ServiceAuthError::UnsupportedAuthorizationScheme)?,
            ),
            (Some(_), Some(_)) => {
                return Err(ServiceAuthError::UnsupportedAuthorizationScheme.into());
            }
        };
        let method = ServiceAuthMethodPolicy::Exactly(nsid.to_owned());
        let verified = self
            .verifier
            .verify_authorization_header(header, &method)
            .await?;
        Ok(verified.issuer)
    }
}
