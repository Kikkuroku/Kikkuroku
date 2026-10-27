mod authorization_code;
mod client_credentials;
mod device;
mod jwt_bearer;
pub(crate) mod pipeline;
mod refresh_token;
mod rotation;
mod token_exchange;

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;

use async_trait::async_trait;
use kc_model::{Client, GrantType, Realm};
use kc_storage::TenantTransaction;

pub use self::authorization_code::{AuthorizationCode, AuthorizationCodeGrant};
pub use self::client_credentials::ClientCredentialsGrant;
pub use self::device::{
    DeviceAuthorization, DeviceCodeGrant, DeviceStatus, PendingDevice, authorize_device,
    decide_device, pending_device,
};
pub use self::jwt_bearer::{JwtBearerGrant, NoProviderKeys, ProviderKeys};
pub use self::refresh_token::RefreshTokenGrant;
pub use self::rotation::present_refresh_token;
pub use self::token_exchange::TokenExchangeGrant;
use crate::claims::MapperRegistry;
use crate::client_policy::{PolicyEvent, enforce};
use crate::dpop::Confirmation;
use crate::error::{OAuthResult, Reason};
use crate::issue::{Issuer, TokenResponse};
use crate::params::Params;
use crate::vocabulary::{dpop, param};

/// What every grant works with: the tenant transaction, the realm, the authenticated client.
#[derive(Clone, Copy)]
pub struct GrantContext<'a> {
    pub tx: &'a dyn TenantTransaction,
    pub realm: &'a Realm,
    pub client: &'a Client,
    pub issuer: Issuer<'a>,
    pub registry: &'a MapperRegistry,
    /// The DPoP key the request proved possession of.
    pub dpop: Option<&'a Confirmation>,
}

impl fmt::Debug for GrantContext<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GrantContext")
            .field("realm", &self.realm.name)
            .field("client", &self.client.client_id)
            .finish_non_exhaustive()
    }
}

/// One way of obtaining tokens at the token endpoint.
#[async_trait]
pub trait Grant: Send + Sync {
    fn grant_type(&self) -> GrantType;

    async fn exchange(&self, ctx: &GrantContext<'_>, params: &Params)
    -> OAuthResult<TokenResponse>;
}

/// Dispatches token requests to the grants it knows.
#[derive(Clone, Default)]
pub struct TokenEndpoint {
    grants: BTreeMap<GrantType, Arc<dyn Grant>>,
}

impl TokenEndpoint {
    /// Authorization code, refresh token, client credentials, token exchange, device code, and
    /// the JWT bearer grant without keys of identity providers.
    pub fn standard() -> Self {
        Self::default()
            .with_grant(Arc::new(AuthorizationCodeGrant))
            .with_grant(Arc::new(RefreshTokenGrant))
            .with_grant(Arc::new(ClientCredentialsGrant))
            .with_grant(Arc::new(TokenExchangeGrant))
            .with_grant(Arc::new(DeviceCodeGrant))
            .with_grant(Arc::new(JwtBearerGrant::default()))
    }

    /// The endpoint with `grant`, replacing a grant of the same type.
    #[must_use]
    pub fn with_grant(self, grant: Arc<dyn Grant>) -> Self {
        Self {
            grants: self
                .grants
                .into_iter()
                .chain([(grant.grant_type(), grant)])
                .collect(),
        }
    }

    pub fn grant_types(&self) -> impl Iterator<Item = GrantType> + '_ {
        self.grants.keys().copied()
    }

    pub async fn exchange(
        &self,
        ctx: &GrantContext<'_>,
        params: &Params,
    ) -> OAuthResult<TokenResponse> {
        let grant = GrantType::parse(params.require(param::GRANT_TYPE)?)
            .and_then(|grant_type| self.grants.get(&grant_type))
            .ok_or(Reason::UnsupportedGrantType)?;
        let allowed = ctx
            .client
            .oidc()
            .is_some_and(|settings| settings.grant_types.contains(&grant.grant_type()));
        if !allowed {
            return Err(Reason::GrantTypeNotAllowed.into());
        }
        let dpop_required = ctx
            .client
            .oidc()
            .is_some_and(|settings| settings.require_dpop);
        if dpop_required && ctx.dpop.is_none() {
            return Err(Reason::InvalidDpopProof(dpop::MISSING).into());
        }
        let event = PolicyEvent::Token {
            client: ctx.client,
            grant: grant.grant_type(),
            dpop: ctx.dpop.is_some(),
        };
        enforce(ctx.tx, ctx.realm, event).await?;
        grant.exchange(ctx, params).await
    }
}

impl fmt::Debug for TokenEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenEndpoint")
            .field("grants", &self.grants.keys().collect::<Vec<_>>())
            .finish()
    }
}
