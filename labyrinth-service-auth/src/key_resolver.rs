//! Signing-key lookup over the network.

use std::sync::Arc;
use std::time::{Duration, SystemTime};

use petrel_atproto::{
    identity::{CachePolicy, DnsResolver, HickoryResolver, IdentityOptions, IdentityResolver},
    net::ReqwestTransport,
};
use petrel_crypto::{CachingServiceAuthKeyResolver, ServiceAuthKeyResolver};

/// How long a key stays trusted after its DID document was fetched. A key the account has since
/// replaced keeps working for at most this long.
const KEY_TTL: Duration = Duration::from_secs(5 * 60);
/// Tokens with bad signatures can force at most one refetch of a cached key per interval.
const MINIMUM_REFRESH_INTERVAL: Duration = Duration::from_secs(30);
const KEY_CACHE_CAPACITY: usize = 10_000;

/// The network key resolver could not be started.
#[derive(Debug, thiserror::Error)]
#[error("cannot start the DID key resolver: {0}")]
pub struct KeyResolverError(String);

/// Resolves `did:plc` and `did:web` signing keys for a deployed service.
///
/// An unauthenticated caller chooses the DID, and so for `did:web` the host, that gets fetched.
/// Petrel's transport refuses private, loopback and link-local addresses after DNS resolution,
/// and its identity resolver does not follow redirects for DID documents and limits each fetch
/// to 5 seconds and 256 KiB. A failed lookup is an error, so the request is denied.
pub fn network_key_resolver() -> Result<Arc<dyn ServiceAuthKeyResolver>, KeyResolverError> {
    let dns = HickoryResolver::system().map_err(|error| KeyResolverError(error.to_string()))?;
    key_resolver_with_dns(dns)
}

pub(crate) fn key_resolver_with_dns<D: DnsResolver + Clone + 'static>(
    dns: D,
) -> Result<Arc<dyn ServiceAuthKeyResolver>, KeyResolverError> {
    let transport = ReqwestTransport::with_dns(dns.clone())
        .map_err(|error| KeyResolverError(error.to_string()))?;
    let options = IdentityOptions {
        // The identity cache would answer with a document up to a day old when a fetch fails.
        // Keys are cached below instead, where an expired entry is never used.
        cache_policy: CachePolicy::disabled(),
        ..IdentityOptions::default()
    };
    Ok(Arc::new(CachingServiceAuthKeyResolver::with_config(
        IdentityResolver::new(Arc::new(transport), dns, options),
        KEY_TTL,
        MINIMUM_REFRESH_INTERVAL,
        KEY_CACHE_CAPACITY,
        Arc::new(SystemTime::now),
    )))
}
