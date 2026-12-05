mod offline;
mod pkce;
mod record;
mod redeemed;

use async_trait::async_trait;
use chrono::TimeDelta;
use kc_model::GrantType;

use self::offline::{offline_allowed, offline_session};
use self::pkce::{check_pkce, pkce_required};
pub use self::record::AuthorizationCode;
use self::record::check_redirect_uri;
use self::redeemed::Redeemed;
use super::pipeline::{SessionTokens, active_user, realm_scopes};
use super::{Grant, GrantContext};
use crate::error::{OAuthResult, Reason};
use crate::issue::{TokenResponse, new_jti};
use crate::params::Params;
use crate::restriction::{AudienceRestriction, requested_resources};
use crate::scope::GrantedScopes;
use crate::vocabulary::{dpop, param};

/// Exchanges a code for tokens of the session it was issued in, within the scopes its own
/// authorization granted; with `offline_access` the tokens belong to an offline session. `resource` may narrow the code's resources for the
/// access token.
#[derive(Debug, Clone, Copy, Default)]
pub struct AuthorizationCodeGrant;

#[async_trait]
impl Grant for AuthorizationCodeGrant {
    fn grant_type(&self) -> GrantType {
        GrantType::AuthorizationCode
    }

    async fn exchange(
        &self,
        ctx: &GrantContext<'_>,
        params: &Params,
    ) -> OAuthResult<TokenResponse> {
        let now = ctx.issuer.now;
        let realm = ctx.realm.context();
        let presented = params.require(param::CODE)?;
        let Some(code) = AuthorizationCode::redeem(ctx.tx, realm, presented, now)
            .await?
            .filter(|code| code.client_id == ctx.client.id)
        else {
            let replayed = Redeemed::revoke(ctx.tx, realm, presented, ctx.client.id, now).await?;
            return Err(if replayed {
                Reason::ReplayedCode
            } else {
                Reason::InvalidCode
            }
            .into());
        };
        check_redirect_uri(&code, params.get(param::REDIRECT_URI))?;
        check_pkce(
            code.code_challenge.as_deref(),
            params.get(param::CODE_VERIFIER),
            pkce_required(ctx.client),
        )?;
        let proven = ctx.dpop.map(|confirmation| confirmation.jkt.as_str());
        if code.dpop_jkt.is_some() && code.dpop_jkt.as_deref() != proven {
            return Err(Reason::InvalidDpopProof(dpop::KEY_MISMATCH).into());
        }
        let granted = AudienceRestriction::of_resources(code.resources);
        let restriction = granted.narrowed(requested_resources(params)?, ctx.client)?;
        let session = ctx
            .tx
            .user_sessions()
            .get(realm, code.user_session_id, now)
            .await?
            .ok_or(Reason::SessionExpired)?;
        let user = active_user(ctx, session.user_id, None).await?;
        let client_session = ctx
            .tx
            .client_sessions()
            .get(realm, session.id, ctx.client.id, now)
            .await?
            .ok_or(Reason::SessionExpired)?;
        let held = GrantedScopes::restore(
            code.openid,
            &client_session.scopes,
            realm_scopes(ctx).await?,
        );
        let scopes = match &code.scopes {
            Some(own) => held.within(own),
            None => held,
        };
        let (session, client_session) = if offline_allowed(ctx, &session, &scopes).await? {
            offline_session(ctx, &session, &client_session).await?
        } else {
            (session, client_session)
        };
        let family = new_jti();
        let lifespan = TimeDelta::from_std(ctx.realm.tokens.authorization_code_lifespan)
            .unwrap_or(TimeDelta::MAX);
        let redeemed = Redeemed {
            user_session_id: session.id,
            client_id: ctx.client.id,
            family: family.clone(),
        };
        redeemed
            .record(ctx.tx, realm, presented, lifespan, now)
            .await?;
        SessionTokens {
            user: &user,
            session: &session,
            client_session,
            refresh_scope: scopes.scope_claim(),
            scopes: &scopes,
            acr: code.acr.as_deref(),
            nonce: code.nonce.as_deref(),
            restriction,
            refresh_restriction: granted,
            family: Some(family),
        }
        .issue(ctx)
        .await
    }
}
