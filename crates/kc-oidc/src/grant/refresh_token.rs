use async_trait::async_trait;
use chrono::DateTime;
use kc_core::{client_session_expiry, refresh_worth_writing, user_session_expiry};
use kc_model::{ClientSession, GrantType};

use super::pipeline::{SessionTokens, active_user, realm_scopes};
use super::rotation::{policy_for, present_refresh_token};
use super::{Grant, GrantContext};
use crate::error::{OAuthError, OAuthResult, Reason};
use crate::issue::TokenResponse;
use crate::params::Params;
use crate::restriction::requested_resources;
use crate::scope::{GrantedScopes, ScopeRequest};
use crate::token::{RefreshToken, verify};
use crate::vocabulary::{note, param};
use kc_model::vocabulary::scope::OPENID;
use kc_model::vocabulary::separator::SPACE_DELIMITED;

/// New tokens for a live session from a refresh token of the same client; `scope` and
/// `resource` may only narrow the original grant.
#[derive(Debug, Clone, Copy, Default)]
pub struct RefreshTokenGrant;

#[async_trait]
impl Grant for RefreshTokenGrant {
    fn grant_type(&self) -> GrantType {
        GrantType::RefreshToken
    }

    async fn exchange(
        &self,
        ctx: &GrantContext<'_>,
        params: &Params,
    ) -> OAuthResult<TokenResponse> {
        let invalid = || OAuthError::from(Reason::InvalidRefreshToken);
        let now = ctx.issuer.now;
        let realm = ctx.realm.context();
        let token: RefreshToken = verify(params.require(param::REFRESH_TOKEN)?, ctx.issuer.keys)
            .map_err(|_| invalid())?;
        let issued_at = DateTime::from_timestamp(token.iat, 0).ok_or_else(invalid)?;
        let valid = token.iss == ctx.issuer.url
            && token.client_id == ctx.client.client_id
            && token.exp > now.timestamp();
        if !valid {
            return Err(invalid());
        }
        if let Some(bound) = &token.cnf {
            ctx.holds(bound)?;
        }
        let session = ctx
            .tx
            .user_sessions()
            .get(realm, token.sid, now)
            .await?
            .filter(|session| session.user_id == token.sub)
            .ok_or(Reason::SessionExpired)?;
        let user = active_user(ctx, session.user_id, Some(issued_at)).await?;
        let client_session = ctx
            .tx
            .client_sessions()
            .get(realm, session.id, ctx.client.id, now)
            .await?
            .ok_or(Reason::SessionExpired)?;
        let policy = policy_for(
            ctx.realm.tokens.refresh_tokens,
            ctx.client.is_public(),
            token.cnf.is_some(),
        );
        let Some(rotation) = present_refresh_token(
            &client_session.refresh_tokens,
            &token.fam,
            &token.jti,
            policy,
        ) else {
            let revoked = client_session.refresh_tokens.clone().without(&token.fam);
            ctx.tx
                .client_sessions()
                .put(ClientSession {
                    refresh_tokens: revoked,
                    ..client_session
                })
                .await?;
            return Err(Reason::StaleRefreshToken.into());
        };

        let granted = GrantedScopes::restore(
            token
                .scope
                .split(SPACE_DELIMITED)
                .any(|scope| scope == OPENID),
            &client_session.scopes,
            realm_scopes(ctx).await?,
        );
        let scopes = granted.narrow(&ScopeRequest::parse(params.get(param::SCOPE)))?;
        let restriction = token
            .restriction
            .narrowed(requested_resources(params)?, ctx.client)?;

        let settings = &ctx.realm.sessions;
        let refreshed = session.clone().refreshed(
            now,
            user_session_expiry(
                settings,
                session.kind,
                session.remember_me,
                session.started_at,
                now,
            ),
        );
        let session = if refresh_worth_writing(&session, &refreshed, now) {
            ctx.tx.user_sessions().update(refreshed).await?
        } else {
            refreshed
        };
        let expires_at = client_session_expiry(settings, &session, client_session.started_at, now);
        let acr = client_session.notes.get(note::ACR).cloned();
        SessionTokens {
            user: &user,
            session: &session,
            client_session: ClientSession {
                refresh_tokens: rotation,
                ..client_session.refreshed(now, expires_at)
            },
            scopes: &scopes,
            refresh_scope: token.scope,
            acr: acr.as_deref(),
            nonce: None,
            restriction,
            refresh_restriction: token.restriction,
            family: Some(token.fam),
        }
        .issue(ctx)
        .await
    }
}
