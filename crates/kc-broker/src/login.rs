use std::str::FromStr;

use kc_crypto::{hash_secret, verify_secret};
use kc_model::{
    Alias, AuthenticationSession, AuthenticationSessionId, BrokerSession, Secret, SecretHash,
    Timestamp,
};
use kc_oidc::Params;
use kc_oidc::vocabulary::param;
use kc_saml::vocabulary::parameter;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::error::{BrokerError, BrokerResult};
use crate::vocabulary::{STATE_SEPARATOR, note};

/// The secrets of a login sent to a provider. The authentication session keeps them until the
/// browser comes back, and gives them up once.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingLogin {
    provider: Alias,
    state: SecretHash,
    nonce: Secret,
    code_verifier: Secret,
}

impl PendingLogin {
    pub(crate) fn new(
        provider: Alias,
        state_secret: &Secret,
        nonce: Secret,
        code_verifier: Secret,
    ) -> Self {
        Self {
            provider,
            state: hash_secret(state_secret.expose()),
            nonce,
            code_verifier,
        }
    }

    pub fn provider(&self) -> &Alias {
        &self.provider
    }

    pub(crate) fn nonce(&self) -> &Secret {
        &self.nonce
    }

    pub(crate) fn code_verifier(&self) -> &Secret {
        &self.code_verifier
    }
}

/// The `state` of a login: the authentication session it belongs to and a secret only that
/// session's [`PendingLogin`] knows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoginState {
    pub session: AuthenticationSessionId,
    secret: Secret,
}

impl LoginState {
    pub(crate) fn new(session: AuthenticationSessionId, secret: Secret) -> Self {
        Self { session, secret }
    }

    /// The state of the provider's answer: its `state`, or the `RelayState` of a SAML one.
    pub fn of(params: &Params) -> Option<Self> {
        let (session, secret) = params
            .get(param::STATE)
            .or_else(|| params.get(parameter::RELAY_STATE))?
            .split_once(STATE_SEPARATOR)?;
        Some(Self {
            session: AuthenticationSessionId::from_str(session).ok()?,
            secret: Secret::new(secret),
        })
    }

    pub(crate) fn secret(&self) -> &Secret {
        &self.secret
    }

    pub(crate) fn value(&self) -> String {
        [
            self.session.to_string(),
            STATE_SEPARATOR.to_string(),
            self.secret.expose().to_owned(),
        ]
        .concat()
    }
}

/// `session` remembering `login` among its secret notes.
pub(crate) fn with_pending_login(
    session: AuthenticationSession,
    login: &PendingLogin,
) -> BrokerResult<AuthenticationSession> {
    with_secret_record(session, note::PENDING_LOGIN, login)
}

/// The login `state` names for `provider`, and `session` without it. Fails unless the session
/// started that login.
pub fn take_pending_login(
    session: AuthenticationSession,
    provider: &Alias,
    state: &LoginState,
) -> BrokerResult<(AuthenticationSession, PendingLogin)> {
    let pending = secret_record::<PendingLogin>(&session, note::PENDING_LOGIN)
        .filter(|login| login.provider == *provider)
        .filter(|login| verify_secret(&login.state, state.secret.expose()))
        .filter(|_| state.session == session.id)
        .ok_or_else(|| BrokerError::invalid_state("no matching login was started"))?;
    Ok((session.without_secret_note(note::PENDING_LOGIN), pending))
}

/// `session` running the post broker login flow of `provider`.
pub fn with_post_login(
    session: AuthenticationSession,
    provider: &Alias,
) -> BrokerResult<AuthenticationSession> {
    with_record(session, note::POST_LOGIN, provider)
}

/// The provider whose post broker login flow `session` runs.
pub fn post_login(session: &AuthenticationSession) -> Option<Alias> {
    record(session, note::POST_LOGIN)
}

pub fn without_post_login(session: AuthenticationSession) -> AuthenticationSession {
    without(session, note::POST_LOGIN)
}

/// `session` signing the user in from `broker`.
pub fn with_broker_session(
    session: AuthenticationSession,
    broker: &BrokerSession,
) -> BrokerResult<AuthenticationSession> {
    with_record(session, note::BROKER_SESSION, broker)
}

/// The provider session the user session is to come from.
pub fn broker_session(session: &AuthenticationSession) -> Option<BrokerSession> {
    record(session, note::BROKER_SESSION)
}

/// `session` recording when the provider authenticated the user, when it said.
pub fn with_provider_authentication(
    session: AuthenticationSession,
    at: Option<Timestamp>,
) -> BrokerResult<AuthenticationSession> {
    match at {
        Some(at) => with_record(session, note::PROVIDER_AUTHENTICATED_AT, &at),
        None => Ok(session),
    }
}

/// When the provider the login came through authenticated the user, when it said.
pub fn provider_authenticated_at(session: &AuthenticationSession) -> Option<Timestamp> {
    record(session, note::PROVIDER_AUTHENTICATED_AT)
}

pub(crate) fn with_record<T: Serialize>(
    session: AuthenticationSession,
    key: &str,
    value: &T,
) -> BrokerResult<AuthenticationSession> {
    let json = serde_json::to_string(value).map_err(BrokerError::internal)?;
    Ok(AuthenticationSession {
        notes: session
            .notes
            .into_iter()
            .chain([(key.to_owned(), json)])
            .collect(),
        ..session
    })
}

pub(crate) fn record<T: DeserializeOwned>(session: &AuthenticationSession, key: &str) -> Option<T> {
    session
        .notes
        .get(key)
        .and_then(|json| serde_json::from_str(json).ok())
}

/// `session` keeping `value` as its secret note `key`, as JSON.
pub(crate) fn with_secret_record<T: Serialize>(
    session: AuthenticationSession,
    key: &str,
    value: &T,
) -> BrokerResult<AuthenticationSession> {
    let json = serde_json::to_string(value).map_err(BrokerError::internal)?;
    Ok(session.with_secret_note(key, Secret::new(json)))
}

pub(crate) fn secret_record<T: DeserializeOwned>(
    session: &AuthenticationSession,
    key: &str,
) -> Option<T> {
    session
        .secret_notes
        .get(key)
        .and_then(|json| serde_json::from_str(json.expose()).ok())
}

pub(crate) fn without(session: AuthenticationSession, key: &str) -> AuthenticationSession {
    AuthenticationSession {
        notes: session
            .notes
            .into_iter()
            .filter(|(existing, _)| existing != key)
            .collect(),
        ..session
    }
}

#[cfg(test)]
mod tests {
    use chrono::Utc;
    use kc_model::{AuthorizationRequest, ClientId, RealmId, TenantContext, TenantId};
    use url::Url;

    use super::*;

    fn session() -> AuthenticationSession {
        let now = Utc::now();
        AuthenticationSession::new(
            AuthenticationSessionId::generate(),
            TenantContext::new(TenantId::generate()).realm(RealmId::generate()),
            hash_secret("binding"),
            ClientId::generate(),
            AuthorizationRequest::openid_connect(Url::parse("https://app.example/cb").unwrap()),
            now,
            now,
        )
    }

    fn started() -> (AuthenticationSession, LoginState) {
        let session = session();
        let secret = Secret::new("s3cret");
        let login = PendingLogin::new(
            "corp".parse().unwrap(),
            &secret,
            Secret::new("nonce"),
            Secret::new("verifier"),
        );
        let state = LoginState::new(session.id, secret);
        (with_pending_login(session, &login).unwrap(), state)
    }

    fn answer(state: &LoginState) -> Params {
        Params::parse([(param::STATE.to_owned(), state.value())]).unwrap()
    }

    #[test]
    fn the_state_names_the_session_and_is_given_up_once() {
        let (session, state) = started();
        let parsed = LoginState::of(&answer(&state)).unwrap();
        assert_eq!(parsed, state);
        assert!(
            session.notes.is_empty(),
            "the login's secrets are kept among the secret notes"
        );
        let (session, pending) =
            take_pending_login(session, &"corp".parse().unwrap(), &parsed).unwrap();
        assert_eq!(pending.nonce().expose(), "nonce");
        assert!(session.secret_notes.is_empty());
        assert!(take_pending_login(session, &"corp".parse().unwrap(), &parsed).is_err());
    }

    #[test]
    fn other_secrets_providers_and_sessions_are_refused() {
        let (session, state) = started();
        let forged = LoginState::new(state.session, Secret::new("guess"));
        assert!(take_pending_login(session.clone(), &"corp".parse().unwrap(), &forged).is_err());
        assert!(take_pending_login(session.clone(), &"other".parse().unwrap(), &state).is_err());
        let elsewhere = LoginState::new(AuthenticationSessionId::generate(), state.secret.clone());
        assert!(take_pending_login(session, &"corp".parse().unwrap(), &elsewhere).is_err());
        assert_eq!(
            LoginState::of(&Params::parse([(param::STATE.to_owned(), "x".to_owned())]).unwrap()),
            None
        );
    }
}
