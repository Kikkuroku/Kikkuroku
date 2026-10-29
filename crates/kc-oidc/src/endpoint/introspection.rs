use serde::Serialize;
use serde_json::Value;

use super::EndpointContext;
use super::bearer::{active, unless_invalid};
use crate::claims::Claims;
use crate::error::{OAuthError, OAuthResult, Reason};
use crate::token::{RefreshToken, verify};
use crate::vocabulary::{BEARER, dpop, introspection, token_type_hint};
use kc_model::Client;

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

async fn access(ctx: &EndpointContext<'_>, token: &str) -> OAuthResult<Option<Claims>> {
    unless_invalid(active(ctx, token).await)?
        .map(|active| {
            let token_type = if active
                .claims
                .cnf
                .as_ref()
                .is_some_and(|cnf| cnf.jkt.is_some())
            {
                dpop::TOKEN_TYPE
            } else {
                BEARER
            };
            to_claims(&active.claims).map(|claims| {
                claims
                    .into_iter()
                    .chain([(
                        introspection::TOKEN_TYPE.to_owned(),
                        Value::String(token_type.to_owned()),
                    )])
                    .collect()
            })
        })
        .transpose()
}

async fn refresh(
    ctx: &EndpointContext<'_>,
    caller: &Client,
    token: &str,
) -> OAuthResult<Option<Claims>> {
    let Some(claims) = unless_invalid(verify::<RefreshToken>(token, ctx.issuer.keys))? else {
        return Ok(None);
    };
    let now = ctx.issuer.now;
    let realm = ctx.realm.context();
    let usable = claims.iss == ctx.issuer.url
        && claims.client_id == caller.client_id
        && claims.exp > now.timestamp();
    let live = usable
        && ctx
            .tx
            .client_sessions()
            .get(realm, claims.sid, caller.id, now)
            .await?
            .is_some();
    if live {
        to_claims(&claims).map(Some)
    } else {
        Ok(None)
    }
}

fn to_claims(token: &impl Serialize) -> OAuthResult<Claims> {
    match serde_json::to_value(token) {
        Ok(Value::Object(claims)) => Ok(claims),
        _ => Err(OAuthError::from(Reason::Internal)),
    }
}
