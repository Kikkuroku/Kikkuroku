mod accounts;
mod authorization_code;
pub mod ciba;
mod client_credentials;
mod device;
mod jwt_bearer;
pub(crate) mod pipeline;
mod refresh_token;
pub(crate) mod refreshable;
mod rotation;
mod set_up;
mod token_exchange;
mod uma_ticket;

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;

use async_trait::async_trait;
use kc_model::{Client, GrantType, Realm};
use kc_storage::TenantTransaction;
use serde::Serialize;

pub use self::accounts::{AccountStatus, UNCHECKED, Unchecked};
pub use self::authorization_code::{AuthorizationCode, AuthorizationCodeGrant};
pub use self::ciba::CibaGrant;
pub use self::client_credentials::ClientCredentialsGrant;
pub use self::device::{
    DeviceAuthorization, DeviceCodeGrant, DeviceStatus, PendingDevice, authorize_device,
    decide_device, pending_device,
};
pub use self::jwt_bearer::{JwtBearerGrant, NoProviderKeys, ProviderKeys};
pub use self::pipeline::{load_subject, mappers};
pub use self::refresh_token::RefreshTokenGrant;
pub use self::rotation::present_refresh_token;
pub use self::token_exchange::TokenExchangeGrant;
pub use self::uma_ticket::UmaTicketGrant;
use crate::binding::Confirmation;
use crate::claims::MapperRegistry;
use crate::client_policy::{PolicyEvent, enforce};
use crate::dpop::DpopKey;
use crate::error::{OAuthResult, Reason};
use crate::issue::{Issuer, TokenResponse};
use crate::params::Params;
use crate::token::GrantedPermission;
use crate::vocabulary::{dpop, param};
use kc_crypto::x509::CertificateThumbprint;
use kc_model::CertificateBinding;

/// What every grant works with: the tenant transaction, the realm, the authenticated client.
#[derive(Clone, Copy)]
pub struct GrantContext<'a> {
    pub tx: &'a dyn TenantTransaction,
    pub realm: &'a Realm,
    pub client: &'a Client,
    pub issuer: Issuer<'a>,
    pub registry: &'a MapperRegistry,
    /// The DPoP key the request proved possession of.
    pub dpop: Option<&'a DpopKey>,
    /// The thumbprint of the request's TLS client certificate.
    pub certificate: Option<&'a CertificateThumbprint>,
    /// Asked whether a user's account still stands before they get tokens.
    pub accounts: &'a dyn AccountStatus,
}

impl GrantContext<'_> {
    /// What the request's tokens are bound to: the DPoP key it proved, and its TLS client
    /// certificate when the client asks for certificate-bound tokens.
    pub fn confirmation(&self) -> Option<Confirmation> {
        let certificate = self.certificate.filter(|_| {
            self.client.oidc().is_some_and(|settings| {
                settings.certificate_binding == CertificateBinding::Required
            })
        });
        Confirmation::of(self.dpop, certificate)
    }

    /// The client policy event of the client giving up a token bound to `bound`.
    pub(crate) fn revocation(&self, bound: Option<&Confirmation>) -> PolicyEvent<'_> {
        PolicyEvent::Revocation {
            client: self.client,
            dpop: self.dpop.is_some() && bound.is_none_or(|bound| bound.key_held_by(self.dpop)),
            certificate: self.certificate.is_some()
                && bound.is_none_or(|bound| bound.certificate_held_by(self.certificate)),
        }
    }

    /// Refuses the request unless it holds what `bound` binds to.
    pub(crate) fn holds(&self, bound: &Confirmation) -> OAuthResult<()> {
        if !bound.key_held_by(self.dpop) {
            Err(Reason::InvalidDpopProof(dpop::KEY_MISMATCH).into())
        } else if !bound.certificate_held_by(self.certificate) {
            Err(Reason::CertificateBindingMismatch.into())
        } else {
            Ok(())
        }
    }
}

impl fmt::Debug for GrantContext<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GrantContext")
            .field("realm", &self.realm.name)
            .field("client", &self.client.client_id)
            .finish_non_exhaustive()
    }
}

/// What the token endpoint answers: tokens, or what a grant answers in their place.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum TokenAnswer {
    Tokens(TokenResponse),
    /// Whether anything asked for was granted (`uma-ticket` with `response_mode=decision`).
    Decision(DecisionAnswer),
    /// The granted permissions (`uma-ticket` with `response_mode=permissions`).
    Permissions(Vec<GrantedPermission>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct DecisionAnswer {
    pub result: bool,
}

/// One way of obtaining tokens at the token endpoint.
#[async_trait]
pub trait Grant: Send + Sync {
    fn grant_type(&self) -> GrantType;

    async fn exchange(&self, ctx: &GrantContext<'_>, params: &Params)
    -> OAuthResult<TokenResponse>;

    /// The answer to the request: its tokens, unless the grant answers otherwise.
    async fn answer(&self, ctx: &GrantContext<'_>, params: &Params) -> OAuthResult<TokenAnswer> {
        self.exchange(ctx, params).await.map(TokenAnswer::Tokens)
    }
}

/// Dispatches token requests to the grants it knows.
#[derive(Clone, Default)]
pub struct TokenEndpoint {
    grants: BTreeMap<GrantType, Arc<dyn Grant>>,
}

impl TokenEndpoint {
    /// Authorization code, refresh token, client credentials, token exchange, device code, CIBA,
    /// `uma-ticket`, and the JWT bearer grant without keys of identity providers.
    pub fn standard() -> Self {
        Self::default()
            .with_grant(Arc::new(AuthorizationCodeGrant))
            .with_grant(Arc::new(RefreshTokenGrant))
            .with_grant(Arc::new(ClientCredentialsGrant))
            .with_grant(Arc::new(TokenExchangeGrant))
            .with_grant(Arc::new(DeviceCodeGrant))
            .with_grant(Arc::new(CibaGrant))
            .with_grant(Arc::new(JwtBearerGrant::default()))
            .with_grant(Arc::new(UmaTicketGrant))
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
        self.admitted(ctx, params)
            .await?
            .exchange(ctx, params)
            .await
    }

    /// Like [`Self::exchange`], with what the grant answers in place of tokens.
    pub async fn answer(
        &self,
        ctx: &GrantContext<'_>,
        params: &Params,
    ) -> OAuthResult<TokenAnswer> {
        self.admitted(ctx, params).await?.answer(ctx, params).await
    }

    /// The grant of the request, once the client may use it as the request is made.
    async fn admitted(
        &self,
        ctx: &GrantContext<'_>,
        params: &Params,
    ) -> OAuthResult<&Arc<dyn Grant>> {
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
        let certificate_required = ctx
            .client
            .oidc()
            .is_some_and(|settings| settings.certificate_binding == CertificateBinding::Required);
        if certificate_required && ctx.certificate.is_none() {
            return Err(Reason::CertificateBindingMismatch.into());
        }
        let event = PolicyEvent::Token {
            client: ctx.client,
            grant: grant.grant_type(),
            dpop: ctx.dpop.is_some(),
            certificate: ctx.certificate.is_some(),
            resources: !params.values(param::RESOURCE).is_empty(),
        };
        enforce(ctx.tx, ctx.realm, event).await?;
        Ok(grant)
    }
}

impl fmt::Debug for TokenEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenEndpoint")
            .field("grants", &self.grants.keys().collect::<Vec<_>>())
            .finish()
    }
}
