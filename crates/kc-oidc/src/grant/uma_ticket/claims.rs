use kc_model::{Client, TokenTarget};
use serde_json::Value;

use super::super::GrantContext;
use super::super::pipeline::{load_subject, mappers, realm_scopes};
use crate::claims::Claims;
use crate::endpoint::ActiveToken;
use crate::error::OAuthResult;
use crate::organization::OrganizationSelection;
use crate::scope::{GrantedScopes, ScopeRequest};
use crate::token::{AccessToken, unreserved};

/// The claims the policies of `server` read for `token`: the token's own when it was issued to
/// `server`. Mappers of another client say nothing to `server`: for its token the claims are
/// what the mappers of `server` and of its default scopes say about the token's user and
/// session, under the claims the realm itself wrote into the token.
pub(super) async fn policy_claims(
    ctx: &GrantContext<'_>,
    server: &Client,
    token: &ActiveToken,
) -> OAuthResult<Claims> {
    let claims = if token.client.id == server.id {
        token.claims.clone()
    } else {
        mapped_by(ctx, server, token).await?
    };
    Ok(match serde_json::to_value(&claims) {
        Ok(Value::Object(claims)) => claims,
        Ok(_) | Err(_) => Claims::new(),
    })
}

/// `token` with the mapped claims and audiences `server` would give its user.
async fn mapped_by(
    ctx: &GrantContext<'_>,
    server: &Client,
    token: &ActiveToken,
) -> OAuthResult<AccessToken> {
    let grant = GrantContext {
        tx: ctx.tx,
        realm: ctx.realm,
        client: server,
        issuer: ctx.issuer,
        registry: ctx.registry,
        dpop: ctx.dpop,
        certificate: ctx.certificate,
    };
    let scopes = GrantedScopes::grant(
        server,
        realm_scopes(&grant).await?,
        &ScopeRequest::parse(None),
    )?;
    let mappers = mappers(server, &scopes);
    let subject = load_subject(
        &grant,
        &token.user,
        token.session.as_ref().map(|(session, _)| session),
        &scopes,
        &mappers,
        None,
        &OrganizationSelection::Unrestricted,
    )
    .await?;
    let (claims, audiences) = ctx
        .registry
        .map_claims(
            ctx.tx,
            mappers.iter().copied(),
            TokenTarget::AccessToken,
            &subject,
        )
        .await?
        .into_parts();
    Ok(AccessToken {
        aud: audiences,
        claims: unreserved(claims, &[]),
        ..token.claims.clone()
    })
}
