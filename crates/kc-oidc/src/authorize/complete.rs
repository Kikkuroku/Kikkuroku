use std::fmt;
use std::net::IpAddr;

use chrono::TimeDelta;
use kc_core::{client_session_expiry, user_session_expiry};
use kc_model::{
    AuthenticationSession, BrokerSession, Client, ClientSession, Realm, Secret, SecretHash,
    SessionKind, SignIn, StringMap, Timestamp, User, UserAgent, UserSession, UserSessionId,
};
use kc_storage::TenantTransaction;

use super::response::ResponseTarget;
use crate::error::{OAuthError, OAuthResult, Reason};
use crate::grant::AuthorizationCode;
use crate::scope::{GrantedScopes, ScopeRequest};
use crate::vocabulary::note;

/// What finishing a successful login needs.
#[derive(Clone, Copy)]
pub struct Completion<'a> {
    pub tx: &'a dyn TenantTransaction,
    pub realm: &'a Realm,
    pub client: &'a Client,
    pub session: &'a AuthenticationSession,
    pub user: &'a User,
    /// The browser's single sign-on session; reused when it belongs to `user`.
    pub sso: Option<&'a UserSession>,
    pub ip_address: Option<IpAddr>,
    pub user_agent: Option<&'a UserAgent>,
    pub remember_me: bool,
    /// How the login used the single sign-on session; applied to the user session it ends in.
    pub sign_in: &'a SignIn,
    pub acr: Option<&'a str>,
    /// The identity provider session the user signed in through.
    pub broker: Option<&'a BrokerSession>,
    /// Notes the client session keeps, e.g. the organizations the login chose.
    pub notes: &'a StringMap,
    /// Notes the user session takes over its own.
    pub user_session_notes: &'a StringMap,
    /// Hash of the single sign-on cookie's secret, which a new user session stores.
    pub browser: &'a SecretHash,
    pub now: Timestamp,
}

impl fmt::Debug for Completion<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Completion")
            .field("client", &self.client.client_id)
            .field("user", &self.user.id)
            .finish_non_exhaustive()
    }
}

/// The user session the browser is signed in with and the code for the client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Completed {
    pub user_session: UserSession,
    pub code: Secret,
    pub target: ResponseTarget,
}

/// The user session the browser is signed in with after the login: the reused single sign-on
/// session, refreshed, or a new one.
pub async fn establish_session(completion: &Completion<'_>) -> OAuthResult<UserSession> {
    let Completion {
        tx,
        realm,
        user,
        now,
        ..
    } = *completion;
    let settings = &realm.sessions;
    if let Some(sso) = completion.sso.filter(|sso| sso.user_id == user.id) {
        let expires_at =
            user_session_expiry(settings, sso.kind, sso.remember_me, sso.started_at, now);
        Ok(tx
            .user_sessions()
            .update(UserSession {
                broker: completion.broker.cloned().or_else(|| sso.broker.clone()),
                user_agent: completion
                    .user_agent
                    .cloned()
                    .or_else(|| sso.user_agent.clone()),
                notes: merged(&sso.notes, completion.user_session_notes),
                ..sso
                    .clone()
                    .refreshed(now, expires_at)
                    .signed_in(completion.sign_in.clone(), now)
            })
            .await?)
    } else {
        let remember_me = completion.remember_me;
        let expires_at = user_session_expiry(settings, SessionKind::Online, remember_me, now, now);
        Ok(tx
            .user_sessions()
            .create(
                UserSession {
                    remember_me,
                    ip_address: completion.ip_address,
                    user_agent: completion.user_agent.cloned(),
                    broker: completion.broker.cloned(),
                    notes: completion.user_session_notes.clone(),
                    browser: Some(completion.browser.clone()),
                    ..UserSession::new(
                        UserSessionId::generate(),
                        realm.context(),
                        user.id,
                        SessionKind::Online,
                        now,
                        expires_at,
                    )
                }
                .signed_in(completion.sign_in.clone(), now),
            )
            .await?)
    }
}

fn merged(notes: &StringMap, over: &StringMap) -> StringMap {
    notes
        .iter()
        .chain(over)
        .map(|(key, value)| (key.clone(), value.clone()))
        .collect()
}

/// Turns an authenticated session into a user session (or refreshes the reused SSO session),
/// the client's session with the granted scopes, and a single-use authorization code. The
/// authentication session is deleted.
pub async fn complete(completion: Completion<'_>) -> OAuthResult<Completed> {
    let Completion {
        tx,
        realm,
        client,
        session,
        now,
        ..
    } = completion;
    let context = realm.context();
    let settings = &realm.sessions;
    let user_session = establish_session(&completion).await?;
    let request = session
        .request
        .oidc()
        .ok_or_else(|| OAuthError::from(Reason::NotOpenIdConnect))?;
    let realm_scopes = tx.client_scopes().list(context).await?;
    let scopes = GrantedScopes::grant(
        client,
        realm_scopes,
        &ScopeRequest::parse(request.scope.as_deref()),
    )?;
    let notes: StringMap = completion
        .notes
        .clone()
        .into_iter()
        .chain(
            completion
                .acr
                .map(|acr| (note::ACR.to_owned(), acr.to_owned())),
        )
        .collect();
    tx.client_sessions()
        .put(ClientSession {
            redirect_uri: Some(request.redirect_uri.clone()),
            scopes: scopes.ids(),
            notes,
            ..ClientSession::new(
                &user_session,
                client.id,
                now,
                client_session_expiry(settings, &user_session, now, now),
            )
        })
        .await?;
    let code_expires_at = TimeDelta::from_std(realm.tokens.authorization_code_lifespan)
        .ok()
        .and_then(|lifespan| now.checked_add_signed(lifespan))
        .unwrap_or(now);
    let code = AuthorizationCode {
        client_id: client.id,
        user_session_id: user_session.id,
        redirect_uri: request.redirect_uri.clone(),
        openid: scopes.openid(),
        nonce: request.nonce.clone(),
        code_challenge: request.code_challenge.clone(),
        acr: completion.acr.map(str::to_owned),
        dpop_jkt: request.dpop_jkt.clone(),
    }
    .store(tx, context, code_expires_at, now)
    .await?;
    tx.authentication_sessions()
        .delete(context, session.id)
        .await?;
    Ok(Completed {
        user_session,
        code,
        target: ResponseTarget::of(request),
    })
}
