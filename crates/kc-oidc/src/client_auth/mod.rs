mod assertion;
mod certificate;
mod credentials;
mod lifetime;

use std::fmt;

use async_trait::async_trait;
use kc_crypto::x509::{CertificateChain, TrustAnchors};
use kc_crypto::{JwkSet, verify_secret};
use kc_model::{Client, ClientAuthentication, ClientSecret, RealmContext, Timestamp};
use kc_storage::TenantTransaction;
use url::Url;

pub(crate) use self::assertion::{client_key, picked_client_key};
use self::certificate::SelfSigned;
pub use self::credentials::ClientCredentials;
use crate::error::{OAuthResult, Reason};
use crate::single_use::UsedUp;

/// Fetches a client's JWK Set from its `jwks_uri`.
#[async_trait]
pub trait JwksResolver: Send + Sync {
    /// The set, possibly from a cache.
    async fn resolve(&self, url: &Url) -> OAuthResult<JwkSet>;

    /// The set after the client may have rotated its keys; implementations may rate-limit
    /// refetching.
    async fn refresh(&self, url: &Url) -> OAuthResult<JwkSet> {
        self.resolve(url).await
    }
}

/// For deployments without outbound HTTP: clients must register their keys inline.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoRemoteJwks;

#[async_trait]
impl JwksResolver for NoRemoteJwks {
    async fn resolve(&self, _: &Url) -> OAuthResult<JwkSet> {
        Err(Reason::RemoteKeysUnsupported.into())
    }
}

/// What client authentication needs besides the credentials.
#[derive(Clone, Copy)]
pub struct AuthContext<'a> {
    pub tx: &'a dyn TenantTransaction,
    pub realm: RealmContext,
    /// Values accepted as the `aud` of client assertions: the issuer and the endpoint URL.
    pub audiences: &'a [&'a str],
    pub jwks: &'a dyn JwksResolver,
    pub now: Timestamp,
    /// The request's TLS client certificate chain.
    pub certificate: Option<&'a CertificateChain>,
    /// What `tls_client_auth` certificates must chain to; without them the TLS layer is
    /// trusted to have checked the chain.
    pub trust: Option<&'a TrustAnchors>,
}

impl fmt::Debug for AuthContext<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthContext")
            .field("realm", &self.realm)
            .field("audiences", &self.audiences)
            .field("now", &self.now)
            .finish_non_exhaustive()
    }
}

/// Checks presented credentials against one way of authenticating.
#[async_trait]
pub trait CredentialCheck: Send + Sync {
    /// What the valid credentials used up.
    async fn check(
        &self,
        client: &Client,
        presented: &ClientCredentials,
        ctx: &AuthContext<'_>,
    ) -> OAuthResult<UsedUp>;
}

/// The enabled client the credentials belong to, if they are valid for it.
pub async fn authenticate_client(
    presented: &ClientCredentials,
    ctx: &AuthContext<'_>,
) -> OAuthResult<Client> {
    authenticated(presented, ctx)
        .await
        .map(|(client, _)| client)
}

/// [`authenticate_client`], with what the credentials used up: the caller keeps it used up
/// when it rolls the request's transaction back.
pub async fn authenticated(
    presented: &ClientCredentials,
    ctx: &AuthContext<'_>,
) -> OAuthResult<(Client, UsedUp)> {
    let client = ctx
        .tx
        .clients()
        .get_by_client_id(ctx.realm, presented.client_id())
        .await?
        .filter(|client| client.enabled)
        .ok_or(Reason::UnknownClient)?;
    let used = check_for(&client.authentication)
        .check(&client, presented, ctx)
        .await?;
    Ok((client, used))
}

fn check_for(authentication: &ClientAuthentication) -> Box<dyn CredentialCheck + '_> {
    match authentication {
        ClientAuthentication::None => Box::new(PublicClient),
        ClientAuthentication::ClientSecret(secret) => Box::new(secret.clone()),
        ClientAuthentication::PrivateKeyJwt(jwks) => Box::new(jwks.clone()),
        ClientAuthentication::TlsClientAuth(identity) => Box::new(identity.clone()),
        ClientAuthentication::SelfSignedTlsClientAuth(jwks) => Box::new(SelfSigned(jwks)),
    }
}

struct PublicClient;

#[async_trait]
impl CredentialCheck for PublicClient {
    async fn check(
        &self,
        _: &Client,
        presented: &ClientCredentials,
        _: &AuthContext<'_>,
    ) -> OAuthResult<UsedUp> {
        match presented {
            ClientCredentials::Identifier(_) => Ok(UsedUp::default()),
            _ => Err(Reason::PublicClientCredentials.into()),
        }
    }
}

#[async_trait]
impl CredentialCheck for ClientSecret {
    async fn check(
        &self,
        _: &Client,
        presented: &ClientCredentials,
        ctx: &AuthContext<'_>,
    ) -> OAuthResult<UsedUp> {
        let ClientCredentials::Secret { secret, .. } = presented else {
            return Err(Reason::ClientSecretRequired.into());
        };
        self.valid_at(ctx.now)
            .any(|stored| verify_secret(&stored.hash, secret.expose()))
            .then(UsedUp::default)
            .ok_or_else(|| Reason::InvalidClientCredentials.into())
    }
}
