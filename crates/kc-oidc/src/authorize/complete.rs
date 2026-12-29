use std::fmt;
use std::net::IpAddr;

use chrono::TimeDelta;
use kc_core::{client_session_expiry, user_session_expiry};
use kc_model::{
    AuthenticationSession, BrokerSession, Client, ClientSession, Realm, Secret, SecretHash,
    SessionKind, SignIn, StringMap, Timestamp, User, UserAgent, UserSession, UserSessionId,
};
use kc_storage::TenantTransaction;
use url::Url;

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
    /// When the login authenticated the user: `now`, or earlier when an identity provider did.
    pub authenticated_at: Timestamp,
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
/// session, refreshed, or a new one. A login that authenticated the user gives a reused session
/// the new browser secret, so the cookie from before stops signing anyone in, and never reuses
/// a session someone else acts in.
pub async fn establish_session(completion: &Completion<'_>) -> OAuthResult<UserSession> {
    let Completion {
        tx,
        realm,
        user,
        now,
        ..
    } = *completion;
    let settings = &realm.sessions;
    let reused = completion.sso.filter(|sso| {
        let own = sso.impersonated_by.is_none() || *completion.sign_in == SignIn::SingleSignOn;
        own && sso.user_id == user.id
    });
    if let Some(sso) = reused {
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
                browser: match completion.sign_in {
                    SignIn::SingleSignOn => sso.browser.clone(),
                    SignIn::StepUp(_) | SignIn::Fresh(_) => Some(completion.browser.clone()),
                },
                ..sso
                    .clone()
                    .refreshed(now, expires_at)
                    .signed_in(completion.sign_in.clone(), completion.authenticated_at)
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
                .signed_in(completion.sign_in.clone(), completion.authenticated_at),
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

/// The user session and the client's session in it after a login.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedIn {
    pub user_session: UserSession,
    /// The scopes the client was granted for `scope`.
    pub scopes: GrantedScopes,
}

/// Turns an authenticated session into a user session (or refreshes the reused SSO session) and
/// the client's session in it, leading back to `back_to`, with the scopes `scope` asks for
/// granted. The login's ACR is noted on the client session.
pub async fn sign_in(
    completion: &Completion<'_>,
    back_to: &Url,
    scope: Option<&str>,
) -> OAuthResult<SignedIn> {
    let Completion {
        tx,
        realm,
        client,
        now,
        ..
    } = *completion;
    let user_session = establish_session(completion).await?;
    let realm_scopes = tx.client_scopes().list(realm.context()).await?;
    let scopes = GrantedScopes::grant(client, realm_scopes, &ScopeRequest::parse(scope))?;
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
    let refresh_tokens = tx
        .client_sessions()
        .get(realm.context(), user_session.id, client.id, now)
        .await?
        .map(|kept| kept.refresh_tokens)
        .unwrap_or_default();
    tx.client_sessions()
        .put(ClientSession {
            redirect_uri: Some(back_to.clone()),
            scopes: scopes.ids(),
            notes,
            refresh_tokens,
            ..ClientSession::new(
                &user_session,
                client.id,
                now,
                client_session_expiry(&realm.sessions, &user_session, now, now),
            )
        })
        .await?;
    Ok(SignedIn {
        user_session,
        scopes,
    })
}

/// Signs the user in for the client's OpenID Connect request ([`sign_in`]) and issues a
/// single-use authorization code. The authentication session is deleted.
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
    let request = session
        .request
        .oidc()
        .ok_or_else(|| OAuthError::from(Reason::NotOpenIdConnect))?;
    let SignedIn {
        user_session,
        scopes,
    } = sign_in(&completion, &request.redirect_uri, request.scope.as_deref()).await?;
    let code_expires_at = TimeDelta::from_std(realm.tokens.authorization_code_lifespan)
        .ok()
        .and_then(|lifespan| now.checked_add_signed(lifespan))
        .unwrap_or(now);
    let code = AuthorizationCode {
        client_id: client.id,
        user_session_id: user_session.id,
        redirect_uri: request.redirect_uri.clone(),
        redirect_uri_source: request.redirect_uri_source,
        openid: scopes.openid(),
        nonce: request.nonce.clone(),
        code_challenge: request.code_challenge.clone(),
        acr: completion.acr.map(str::to_owned),
        dpop_jkt: request.dpop_jkt.clone(),
        resources: request.resources.clone(),
        scopes: Some(scopes.ids()),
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
