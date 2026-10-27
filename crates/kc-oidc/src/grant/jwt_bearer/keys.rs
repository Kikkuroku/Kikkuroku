use async_trait::async_trait;
use kc_crypto::JwkSet;
use kc_model::IdentityProvider;

use crate::error::{OAuthResult, Reason};
use crate::vocabulary::grant_assertion;

/// Fetches the keys identity providers sign their assertions with.
#[async_trait]
pub trait ProviderKeys: Send + Sync {
    /// The JWK Set of `provider`, possibly from a cache.
    async fn resolve(&self, provider: &IdentityProvider) -> OAuthResult<JwkSet>;

    /// The set after the provider may have rotated its keys; implementations may rate-limit
    /// refetching.
    async fn refresh(&self, provider: &IdentityProvider) -> OAuthResult<JwkSet> {
        self.resolve(provider).await
    }
}

/// For deployments that do not reach identity providers: no assertion verifies.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoProviderKeys;

#[async_trait]
impl ProviderKeys for NoProviderKeys {
    async fn resolve(&self, _: &IdentityProvider) -> OAuthResult<JwkSet> {
        Err(Reason::InvalidGrantAssertion(grant_assertion::KEYS_UNAVAILABLE).into())
    }
}
