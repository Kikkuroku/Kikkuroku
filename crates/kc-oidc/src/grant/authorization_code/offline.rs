use kc_core::{built_in_role, client_session_expiry, effective_roles, user_session_expiry};
use kc_model::vocabulary::{role, scope};
use kc_model::{ClientSession, SessionKind, UserSession, UserSessionId};

use crate::access::granted_roles;
use crate::error::{OAuthError, OAuthResult};
use crate::grant::GrantContext;
use crate::scope::GrantedScopes;
use crate::vocabulary::OFFLINE_SESSION_DERIVATION;

/// `offline_access` was granted and the user may hold offline tokens. Nobody else gets them
/// for the user: they would outlive the impersonation.
pub(super) async fn offline_allowed(
    ctx: &GrantContext<'_>,
    session: &UserSession,
    scopes: &GrantedScopes,
) -> OAuthResult<bool> {
    if session.impersonated_by.is_some() || !scopes.contains(scope::OFFLINE_ACCESS) {
        return Ok(false);
    }
    let realm = ctx.realm.context();
    let effective = effective_roles(ctx.tx, realm, session.user_id).await?;
    let granted = granted_roles(ctx.tx, realm, ctx.client, scopes, effective).await?;
    Ok(granted.contains(&built_in_role(ctx.realm.id, role::OFFLINE_ACCESS)))
}

/// The offline session derived from `online` (created on first use, refreshed after) and the
/// client's part of it, which keeps the refresh token families it had.
pub(super) async fn offline_session(
    ctx: &GrantContext<'_>,
    online: &UserSession,
    online_client: &ClientSession,
) -> Result<(UserSession, ClientSession), OAuthError> {
    let now = ctx.issuer.now;
    let realm = ctx.realm.context();
    let settings = &ctx.realm.sessions;
    let id = UserSessionId::derived(online.id, OFFLINE_SESSION_DERIVATION);
    let sessions = ctx.tx.user_sessions();
    let session = if let Some(existing) = sessions.get(realm, id, now).await? {
        let expires_at = user_session_expiry(
            settings,
            SessionKind::Offline,
            false,
            existing.started_at,
            now,
        );
        sessions.update(existing.refreshed(now, expires_at)).await?
    } else {
        let expires_at = user_session_expiry(settings, SessionKind::Offline, false, now, now);
        sessions
            .create(UserSession {
                authenticated_at: online.authenticated_at,
                assurance: online.assurance.clone(),
                origin: online.origin,
                ip_address: online.ip_address,
                user_agent: online.user_agent.clone(),
                broker: online.broker.clone(),
                notes: online.notes.clone(),
                ..UserSession::new(
                    id,
                    realm,
                    online.user_id,
                    SessionKind::Offline,
                    now,
                    expires_at,
                )
            })
            .await?
    };
    let refresh_tokens = ctx
        .tx
        .client_sessions()
        .get(realm, session.id, ctx.client.id, now)
        .await?
        .map(|kept| kept.refresh_tokens)
        .unwrap_or_default();
    let client_session = ClientSession {
        redirect_uri: online_client.redirect_uri.clone(),
        scopes: online_client.scopes.clone(),
        notes: online_client.notes.clone(),
        refresh_tokens,
        ..ClientSession::new(
            &session,
            ctx.client.id,
            now,
            client_session_expiry(settings, &session, now, now),
        )
    };
    Ok((session, client_session))
}
