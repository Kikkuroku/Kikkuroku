use kc_crypto::x509::CertificateThumbprint;
use kc_model::vocabulary::claim;
use kc_model::vocabulary::scope::OPENID;
use kc_model::vocabulary::separator::SPACE_DELIMITED;
use kc_model::{Client, TokenTarget, UserId};
use serde_json::Value;

use super::EndpointContext;
use super::bearer::{Presented, presented_access_token};
use super::subject::{granted_scopes, mapped_claims};
use crate::claims::Claims;
use crate::error::{OAuthResult, Reason};
use crate::scope::ScopeRequest;
use crate::token::unreserved;

/// The claims of a userinfo response and the client the token was issued to.
#[derive(Debug, Clone, PartialEq)]
pub struct UserInfo {
    pub client: Client,
    pub claims: Claims,
}

/// Claims about the user an access token with the `openid` scope was issued for.
pub async fn userinfo(
    ctx: &EndpointContext<'_>,
    presented: Presented<'_>,
    certificate: Option<&CertificateThumbprint>,
) -> OAuthResult<UserInfo> {
    let active = presented_access_token(ctx, presented, certificate).await?;
    if !active
        .claims
        .scope
        .split(SPACE_DELIMITED)
        .any(|scope| scope == OPENID)
    {
        return Err(Reason::OpenIdScopeRequired.into());
    }
    let scopes = granted_scopes(ctx, &active, &ScopeRequest::parse(Some(OPENID))).await?;
    let claims = mapped_claims(ctx, &active, &scopes, TokenTarget::UserInfo).await?;
    Ok(UserInfo {
        client: active.client,
        claims: user_claims(claims, active.user.id),
    })
}

/// What userinfo says about `user` when mappers contributed `mapped`.
pub(crate) fn user_claims(mapped: Claims, user: UserId) -> Claims {
    unreserved(mapped, &[claim::SUBJECT])
        .into_iter()
        .chain([(claim::SUBJECT.to_owned(), Value::String(user.to_string()))])
        .collect()
}
