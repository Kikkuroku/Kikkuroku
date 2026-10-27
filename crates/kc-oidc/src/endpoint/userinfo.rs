use kc_crypto::x509::CertificateThumbprint;
use kc_model::vocabulary::claim;
use kc_model::vocabulary::scope::OPENID;
use kc_model::vocabulary::separator::SPACE_DELIMITED;
use kc_model::{Client, TokenTarget};
use serde_json::Value;

use super::EndpointContext;
use super::bearer::{Presented, presented_access_token};
use crate::claims::Claims;
use crate::error::{OAuthResult, Reason};
use crate::grant::pipeline::{load_subject, mappers, realm_scopes};
use crate::organization::OrganizationSelection;
use crate::scope::{GrantedScopes, ScopeRequest};
use crate::token::unreserved;
use crate::vocabulary::note;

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
    let grant = ctx.for_client(&active.client);
    let realm_scopes = realm_scopes(&grant).await?;
    let scopes = match &active.session {
        Some((_, client_session)) => {
            GrantedScopes::restore(true, &client_session.scopes, realm_scopes)
        }
        None => GrantedScopes::grant(
            &active.client,
            realm_scopes,
            &ScopeRequest::parse(Some(OPENID)),
        )?,
    };
    let mappers = mappers(&active.client, &scopes);
    let acr = active
        .session
        .as_ref()
        .and_then(|(_, client_session)| client_session.notes.get(note::ACR))
        .map(String::as_str);
    let organizations = active.session.as_ref().map_or(
        OrganizationSelection::Unrestricted,
        |(_, client_session)| OrganizationSelection::of(&client_session.notes),
    );
    let subject = load_subject(
        &grant,
        &active.user,
        active.session.as_ref().map(|(session, _)| session),
        &scopes,
        &mappers,
        acr,
        &organizations,
    )
    .await?;
    let (claims, _) = ctx
        .registry
        .map_claims(mappers.iter().copied(), TokenTarget::UserInfo, &subject)
        .into_parts();
    let claims = unreserved(claims, &[claim::SUBJECT])
        .into_iter()
        .chain([(
            claim::SUBJECT.to_owned(),
            Value::String(active.user.id.to_string()),
        )])
        .collect();
    Ok(UserInfo {
        client: active.client,
        claims,
    })
}
