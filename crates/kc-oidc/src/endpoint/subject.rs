use std::collections::BTreeSet;

use kc_model::{Client, ClientScope, ClientScopeId, TokenTarget};

use super::{ActiveToken, EndpointContext};
use crate::claims::Claims;
use crate::error::OAuthResult;
use crate::grant::pipeline::{load_subject, mappers, realm_scopes};
use crate::scope::{GrantedScopes, ScopeRequest};
use crate::vocabulary::note;

/// The scopes behind `active`: those of its client session that its own `scope` claim
/// carries, with `openid` as `request` asks; for a token without a session, those `request`
/// grants the client.
pub(super) async fn granted_scopes(
    ctx: &EndpointContext<'_>,
    active: &ActiveToken,
    request: &ScopeRequest,
) -> OAuthResult<GrantedScopes> {
    let realm_scopes = realm_scopes(&ctx.for_client(&active.client)).await?;
    let held = active
        .session
        .as_ref()
        .map(|(_, client_session)| &client_session.scopes);
    token_scopes(
        &active.client,
        realm_scopes,
        held,
        &active.claims.scope,
        request,
    )
}

/// The scopes behind a token whose `scope` claim is `carried`: those its client session
/// `held` that the claim carries, with `openid` as `request` asks; for a token without a
/// session, those `request` grants the client.
pub(crate) fn token_scopes(
    client: &Client,
    realm_scopes: Vec<ClientScope>,
    held: Option<&BTreeSet<ClientScopeId>>,
    carried: &str,
    request: &ScopeRequest,
) -> OAuthResult<GrantedScopes> {
    match held {
        Some(ids) => Ok(GrantedScopes::restore(request.openid(), ids, realm_scopes)
            .carried_by(&ScopeRequest::parse(Some(carried)))),
        None => GrantedScopes::grant(client, realm_scopes, request),
    }
}

/// What the mappers of `scopes` and of the token's client put into `target` about the token's
/// subject.
pub(super) async fn mapped_claims(
    ctx: &EndpointContext<'_>,
    active: &ActiveToken,
    scopes: &GrantedScopes,
    target: TokenTarget,
) -> OAuthResult<Claims> {
    let grant = ctx.for_client(&active.client);
    let mappers = mappers(&active.client, scopes);
    let client_session = active
        .session
        .as_ref()
        .map(|(_, client_session)| client_session);
    let acr = client_session
        .and_then(|client_session| client_session.notes.get(note::ACR))
        .map(String::as_str);
    let organizations = active.organizations();
    let subject = load_subject(
        &grant,
        &active.user,
        active.session.as_ref().map(|(session, _)| session),
        scopes,
        &mappers,
        acr,
        &organizations,
    )
    .await?;
    let (claims, _) = ctx
        .registry
        .map_claims(ctx.tx, mappers.iter().copied(), target, &subject)
        .await?
        .into_parts();
    Ok(claims)
}
