use std::collections::BTreeSet;

use async_trait::async_trait;
use kc_core::{built_in_role, client_session_expiry, effective_roles, user_session_expiry};
use kc_crypto::{hash_secret, random_token, s256_challenge};
use kc_model::vocabulary::{role, scope};
use kc_model::{
    Client, ClientId, ClientSession, GrantType, RealmContext, ResourceIndicator, Secret,
    SessionKind, SingleUseEntry, Timestamp, UserSession, UserSessionId,
};
use kc_storage::TenantTransaction;
use serde::{Deserialize, Serialize};
use url::Url;

use super::pipeline::{SessionTokens, active_user, realm_scopes};
use super::{Grant, GrantContext};
use crate::access::granted_roles;
use crate::error::{OAuthError, OAuthResult, Reason};
use crate::issue::TokenResponse;
use crate::params::Params;
use crate::restriction::{AudienceRestriction, requested_resources};
use crate::scope::GrantedScopes;
use crate::single_use;
use crate::vocabulary::{
    AUTHORIZATION_CODE_BYTES, OFFLINE_SESSION_DERIVATION, dpop, param, pkce,
    single_use as namespace,
};

/// What an authorization code stands for; kept as a single-use entry until it is exchanged.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorizationCode {
    pub client_id: ClientId,
    pub user_session_id: UserSessionId,
    pub redirect_uri: Url,
    /// `openid` was requested.
    pub openid: bool,
    pub nonce: Option<String>,
    /// PKCE `S256` challenge.
    pub code_challenge: Option<String>,
    pub acr: Option<String>,
    /// The DPoP key the token request has to prove possession of.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dpop_jkt: Option<String>,
    /// The resources the authorization request asked for.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub resources: BTreeSet<ResourceIndicator>,
}

impl AuthorizationCode {
    /// Stores the record until `expires_at` and returns the code to hand to the client. Only
    /// a hash of the code is stored.
    pub async fn store(
        &self,
        tx: &dyn TenantTransaction,
        realm: RealmContext,
        expires_at: Timestamp,
        now: Timestamp,
    ) -> OAuthResult<Secret> {
        let code = random_token(AUTHORIZATION_CODE_BYTES)?;
        let record = serde_json::to_string(self).map_err(|_| Reason::Internal)?;
        let entry = SingleUseEntry::new(realm, entry_key(code.expose()), expires_at)
            .with(namespace::RECORD, record);
        if tx.single_use().put_if_absent(entry, now).await? {
            Ok(code)
        } else {
            Err(Reason::Internal.into())
        }
    }

    async fn redeem(
        tx: &dyn TenantTransaction,
        realm: RealmContext,
        code: &str,
        now: Timestamp,
    ) -> OAuthResult<Option<Self>> {
        Ok(tx
            .single_use()
            .take(realm, &entry_key(code), now)
            .await?
            .and_then(|entry| {
                entry
                    .value
                    .get(namespace::RECORD)
                    .and_then(|record| serde_json::from_str(record).ok())
            }))
    }
}

fn entry_key(code: &str) -> String {
    single_use::key(namespace::AUTHORIZATION_CODE, &[hash_secret(code).as_phc()])
}

/// Exchanges a code for tokens of the session it was issued in; with `offline_access` the
/// tokens belong to an offline session. `resource` may narrow the code's resources for the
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
        let code = AuthorizationCode::redeem(ctx.tx, realm, params.require(param::CODE)?, now)
            .await?
            .filter(|code| code.client_id == ctx.client.id)
            .ok_or(Reason::InvalidCode)?;
        if code.redirect_uri.as_str() != params.require(param::REDIRECT_URI)? {
            return Err(Reason::RedirectUriMismatch.into());
        }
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
        let scopes = GrantedScopes::restore(
            code.openid,
            &client_session.scopes,
            realm_scopes(ctx).await?,
        );
        let (session, client_session) = if offline_allowed(ctx, &session, &scopes).await? {
            offline_session(ctx, &session, &client_session).await?
        } else {
            (session, client_session)
        };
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
            family: None,
        }
        .issue(ctx)
        .await
    }
}

fn pkce_required(client: &Client) -> bool {
    client.is_public() || client.oidc().is_some_and(|settings| settings.require_pkce)
}

/// RFC 7636 with `S256` only; a verifier without a challenge is rejected as a downgrade.
fn check_pkce(challenge: Option<&str>, verifier: Option<&str>, required: bool) -> OAuthResult<()> {
    match (challenge, verifier) {
        (Some(challenge), Some(verifier)) => (well_formed(verifier)
            && s256_challenge(verifier) == challenge)
            .then_some(())
            .ok_or_else(|| Reason::InvalidCodeVerifier.into()),
        (Some(_), None) => Err(Reason::MissingCodeVerifier.into()),
        (None, Some(_)) => Err(Reason::UnexpectedCodeVerifier.into()),
        (None, None) if required => Err(Reason::PkceRequired.into()),
        (None, None) => Ok(()),
    }
}

fn well_formed(verifier: &str) -> bool {
    (pkce::MIN_VERIFIER_LENGTH..=pkce::MAX_VERIFIER_LENGTH).contains(&verifier.len())
        && verifier
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || pkce::VERIFIER_SYMBOLS.contains(&c))
}

/// `offline_access` was granted and the user may hold offline tokens.
async fn offline_allowed(
    ctx: &GrantContext<'_>,
    session: &UserSession,
    scopes: &GrantedScopes,
) -> OAuthResult<bool> {
    if !scopes.contains(scope::OFFLINE_ACCESS) {
        return Ok(false);
    }
    let realm = ctx.realm.context();
    let effective = effective_roles(ctx.tx, realm, session.user_id).await?;
    let granted = granted_roles(ctx.tx, realm, ctx.client, scopes, effective).await?;
    Ok(granted.contains(&built_in_role(ctx.realm.id, role::OFFLINE_ACCESS)))
}

/// The offline session derived from `online` (created on first use, refreshed after) and the
/// client's part of it.
async fn offline_session(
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
    let client_session = ClientSession {
        redirect_uri: online_client.redirect_uri.clone(),
        scopes: online_client.scopes.clone(),
        notes: online_client.notes.clone(),
        ..ClientSession::new(
            &session,
            ctx.client.id,
            now,
            client_session_expiry(settings, &session, now, now),
        )
    };
    Ok((session, client_session))
}

#[cfg(test)]
mod tests {
    use super::*;

    const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";

    #[test]
    fn pkce_accepts_only_the_matching_verifier() {
        let challenge = s256_challenge(VERIFIER);
        assert!(check_pkce(Some(&challenge), Some(VERIFIER), true).is_ok());
        let wrong = format!("{VERIFIER}x");
        assert_eq!(
            check_pkce(Some(&challenge), Some(&wrong), true)
                .unwrap_err()
                .reason(),
            &Reason::InvalidCodeVerifier
        );
        assert_eq!(
            check_pkce(Some(&challenge), None, false)
                .unwrap_err()
                .reason(),
            &Reason::MissingCodeVerifier
        );
        assert_eq!(
            check_pkce(None, Some(VERIFIER), false)
                .unwrap_err()
                .reason(),
            &Reason::UnexpectedCodeVerifier
        );
        assert_eq!(
            check_pkce(None, None, true).unwrap_err().reason(),
            &Reason::PkceRequired
        );
        assert!(check_pkce(None, None, false).is_ok());
    }

    #[test]
    fn short_verifiers_are_malformed() {
        assert!(!well_formed("short"));
        assert!(!well_formed(&"a".repeat(pkce::MAX_VERIFIER_LENGTH + 1)));
        assert!(well_formed(VERIFIER));
    }
}
