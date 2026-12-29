use serde::Serialize;
use serde_json::Value;

use super::EndpointContext;
use super::bearer::{active, unless_invalid};
use super::subject::{granted_scopes, mapped_claims};
use crate::claims::Claims;
use crate::error::{OAuthError, OAuthErrorKind, OAuthResult, Reason};
use crate::grant::refreshable::refreshable;
use crate::scope::ScopeRequest;
use crate::token::{AccessToken, RefreshToken, unreserved, verify};
use crate::vocabulary::{BEARER, dpop, introspection, token_type_hint};
use kc_model::vocabulary::claim;
use kc_model::{Client, TokenTarget, User};

/// An introspection response (RFC 7662).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Introspection {
    Inactive,
    Active(Claims),
}

impl Introspection {
    pub fn into_json(self) -> Value {
        let (active, claims) = match self {
            Self::Inactive => (false, Claims::new()),
            Self::Active(claims) => (true, claims),
        };
        Value::Object(
            claims
                .into_iter()
                .chain([(introspection::ACTIVE.to_owned(), Value::Bool(active))])
                .collect(),
        )
    }
}

/// Whether `token` is active, for a confidential `caller`. Access tokens of any client can be
/// introspected; refresh tokens only by the client they were issued to.
pub async fn introspect(
    ctx: &EndpointContext<'_>,
    caller: &Client,
    token: &str,
    hint: Option<&str>,
) -> OAuthResult<Introspection> {
    if caller.is_public() {
        return Err(Reason::PublicClientIntrospection.into());
    }
    let found = if hint == Some(token_type_hint::REFRESH_TOKEN) {
        match refresh(ctx, caller, token).await? {
            Some(claims) => Some(claims),
            None => access(ctx, token).await?,
        }
    } else {
        match access(ctx, token).await? {
            Some(claims) => Some(claims),
            None => refresh(ctx, caller, token).await?,
        }
    };
    Ok(found.map_or(Introspection::Inactive, Introspection::Active))
}

/// What an active access token says: its own claims besides those of mappers, the user's
/// `sub` and `username`, what the mappers of its scopes put into introspection responses, and
/// its `token_type`.
async fn access(ctx: &EndpointContext<'_>, token: &str) -> OAuthResult<Option<Claims>> {
    let Some(active) = unless_invalid(active(ctx, token).await)? else {
        return Ok(None);
    };
    let mapped = match granted_scopes(
        ctx,
        &active,
        &ScopeRequest::parse(Some(&active.claims.scope)),
    )
    .await
    {
        Ok(scopes) => mapped_claims(ctx, &active, &scopes, TokenTarget::Introspection).await?,
        Err(err) if err.kind() == OAuthErrorKind::InvalidScope => Claims::new(),
        Err(err) => return Err(err),
    };
    token_claims(active.claims, &active.user, mapped).map(Some)
}

/// What introspection says of the access token `token` of `user` when mappers contributed
/// `mapped`.
pub(crate) fn token_claims(token: AccessToken, user: &User, mapped: Claims) -> OAuthResult<Claims> {
    let token_type = if token.cnf.as_ref().is_some_and(|cnf| cnf.jkt.is_some()) {
        dpop::TOKEN_TYPE
    } else {
        BEARER
    };
    let own = to_claims(&AccessToken {
        claims: Claims::new(),
        ..token
    })?;
    let named = [(
        introspection::USERNAME.to_owned(),
        Value::String(user.username.to_string()),
    )];
    let identified = [
        (
            claim::SUBJECT.to_owned(),
            Value::String(user.id.to_string()),
        ),
        (
            introspection::TOKEN_TYPE.to_owned(),
            Value::String(token_type.to_owned()),
        ),
    ];
    Ok(own
        .into_iter()
        .chain(named)
        .chain(unreserved(mapped, &[claim::SUBJECT]))
        .chain(identified)
        .collect())
}

/// What a refresh token of `caller` says while the refresh grant would take it.
async fn refresh(
    ctx: &EndpointContext<'_>,
    caller: &Client,
    token: &str,
) -> OAuthResult<Option<Claims>> {
    let Some(claims) = unless_invalid(verify::<RefreshToken>(token, ctx.issuer.keys))? else {
        return Ok(None);
    };
    let grant = ctx.for_client(caller);
    if !claims.issued_to(&grant) {
        return Ok(None);
    }
    match refreshable(&grant, &claims).await {
        Ok(found) if found.rotation.is_some() => to_claims(&claims).map(Some),
        Ok(_) => Ok(None),
        Err(err) if err.kind() == OAuthErrorKind::InvalidGrant => Ok(None),
        Err(err) => Err(err),
    }
}

pub(crate) fn to_claims(token: &impl Serialize) -> OAuthResult<Claims> {
    match serde_json::to_value(token) {
        Ok(Value::Object(claims)) => Ok(claims),
        _ => Err(OAuthError::from(Reason::Internal)),
    }
}
