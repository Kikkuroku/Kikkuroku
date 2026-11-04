use async_trait::async_trait;
use kc_model::GrantType;

use super::pipeline::{load_subject, mappers, realm_scopes};
use super::{Grant, GrantContext};
use crate::error::{OAuthResult, Reason};
use crate::issue::{Issuance, TokenResponse};
use crate::organization::OrganizationSelection;
use crate::params::Params;
use crate::restriction::{AudienceRestriction, requested_resources};
use crate::scope::{GrantedScopes, ScopeRequest};
use crate::vocabulary::param;

/// Tokens for a confidential client acting as its service account, kept to the requested
/// resources; no refresh or ID token.
#[derive(Debug, Clone, Copy, Default)]
pub struct ClientCredentialsGrant;

#[async_trait]
impl Grant for ClientCredentialsGrant {
    fn grant_type(&self) -> GrantType {
        GrantType::ClientCredentials
    }

    async fn exchange(
        &self,
        ctx: &GrantContext<'_>,
        params: &Params,
    ) -> OAuthResult<TokenResponse> {
        if ctx.client.is_public() {
            return Err(Reason::PublicClientCredentialsGrant.into());
        }
        let account = ctx
            .tx
            .users()
            .get_service_account(ctx.realm.context(), ctx.client.id)
            .await?
            .filter(|account| account.enabled)
            .ok_or(Reason::NoServiceAccount)?;
        let request = ScopeRequest::parse(params.get(param::SCOPE));
        let scopes = GrantedScopes::grant(ctx.client, realm_scopes(ctx).await?, &request)?;
        let restriction =
            AudienceRestriction::default().narrowed(requested_resources(params)?, ctx.client)?;
        let mappers = mappers(ctx.client, &scopes);
        let subject = load_subject(
            ctx,
            &account,
            None,
            &scopes,
            &mappers,
            None,
            &OrganizationSelection::Unrestricted,
        )
        .await?;
        let confirmation = ctx.confirmation();
        let access = ctx
            .issuer
            .access_token(&Issuance {
                tx: ctx.tx,
                realm: ctx.realm,
                subject: &subject,
                scopes: &scopes,
                client_session: None,
                mappers: &mappers,
                registry: ctx.registry,
                requested_audience: &restriction,
                confirmation: confirmation.as_ref(),
                actor: None,
            })
            .await?;
        Ok(ctx.issuer.response(access, None, None))
    }
}
