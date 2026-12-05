use std::collections::BTreeSet;

use kc_model::vocabulary::flow;
use kc_model::{
    Assurance, AuthenticationFlowId, AuthenticationSession, Client, EventKind, FlowProgress, Realm,
    SecretMap, StringMap,
};

use crate::vocabulary::note;

/// The realm flow an authentication session runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LoginFlow {
    /// Signs the user in: the client's browser flow, else the realm's.
    Browser,
    /// Creates an account.
    Registration,
    /// Lets the user choose new credentials after proving they own their e-mail address.
    ResetCredentials,
}

impl LoginFlow {
    pub(crate) fn of(session: &AuthenticationSession) -> Self {
        match session.notes.get(note::FLOW).map(String::as_str) {
            Some(flow::REGISTRATION) => Self::Registration,
            Some(flow::RESET_CREDENTIALS) => Self::ResetCredentials,
            _ => Self::Browser,
        }
    }

    const fn alias(self) -> &'static str {
        match self {
            Self::Browser => flow::BROWSER,
            Self::Registration => flow::REGISTRATION,
            Self::ResetCredentials => flow::RESET_CREDENTIALS,
        }
    }

    /// Whether the realm lets users switch to the flow from the login page.
    pub fn allowed(self, realm: &Realm) -> bool {
        match self {
            Self::Browser => true,
            Self::Registration => realm.login.user_registration,
            Self::ResetCredentials => realm.login.reset_password,
        }
    }

    pub(crate) fn flow_id(self, realm: &Realm, client: &Client) -> Option<AuthenticationFlowId> {
        match self {
            Self::Browser => client.browser_flow.or(realm.flows.browser),
            Self::Registration => realm.flows.registration,
            Self::ResetCredentials => realm.flows.reset_credentials,
        }
    }

    /// The event of a run of the flow that identified the user.
    pub(crate) const fn event(self) -> Option<EventKind> {
        match self {
            Self::Browser => None,
            Self::Registration => Some(EventKind::Register),
            Self::ResetCredentials => Some(EventKind::ResetPassword),
        }
    }

    /// `session` starting the flow over: no progress, no user, nothing proved or pending, no
    /// secrets or user session notes of the attempt, no notes but those saying what the login
    /// is for.
    pub(crate) fn restart(self, session: AuthenticationSession) -> AuthenticationSession {
        let notes = session
            .notes
            .into_iter()
            .filter(|(key, _)| note::KEPT_ACROSS_FLOWS.contains(&key.as_str()))
            .chain([(note::FLOW.to_owned(), self.alias().to_owned())])
            .collect();
        AuthenticationSession {
            progress: FlowProgress::default(),
            assurance: Assurance::default(),
            user_id: None,
            required_actions: BTreeSet::new(),
            notes,
            secret_notes: SecretMap::new(),
            user_session_notes: StringMap::new(),
            ..session
        }
    }
}

#[cfg(test)]
mod tests {
    use chrono::Utc;
    use kc_crypto::hash_secret;
    use kc_model::{
        AuthenticationSessionId, AuthorizationRequest, ClientId, RealmId, Secret, TenantContext,
        TenantId,
    };
    use url::Url;

    use super::*;

    const REDIRECT_URI: &str = "https://app.example/cb";
    const KEPT_SECRET: &str = "totp-secret";
    const PROVIDER_NOTE: &str = "provider-session";
    const VALUE: &str = "value";
    const FLOWS: [LoginFlow; 3] = [
        LoginFlow::Browser,
        LoginFlow::Registration,
        LoginFlow::ResetCredentials,
    ];

    fn session() -> AuthenticationSession {
        let now = Utc::now();
        AuthenticationSession::new(
            AuthenticationSessionId::generate(),
            TenantContext::new(TenantId::generate()).realm(RealmId::generate()),
            hash_secret(VALUE),
            ClientId::generate(),
            AuthorizationRequest::openid_connect(Url::parse(REDIRECT_URI).unwrap()),
            now,
            now,
        )
    }

    #[test]
    fn restarts_forget_the_secrets_and_user_session_notes_of_the_attempt() {
        for flow in FLOWS {
            let attempted = AuthenticationSession {
                secret_notes: [(KEPT_SECRET.to_owned(), Secret::new(VALUE))].into(),
                user_session_notes: [(PROVIDER_NOTE.to_owned(), VALUE.to_owned())].into(),
                ..session()
            };
            let restarted = flow.restart(attempted);
            assert!(restarted.secret_notes.is_empty(), "{flow:?}");
            assert!(restarted.user_session_notes.is_empty(), "{flow:?}");
        }
    }

    #[test]
    fn restarts_keep_what_the_session_is_for() {
        for purpose in [
            note::DEVICE_USER_CODE,
            note::END_AFTER_ACTIONS,
            note::INVITATION,
            note::HEADLESS,
            kc_authn::vocabulary::note::INVITED_ADDRESS,
        ] {
            let started = AuthenticationSession {
                notes: [(purpose.to_owned(), VALUE.to_owned())].into(),
                ..session()
            };
            for flow in FLOWS {
                let restarted = flow.restart(started.clone());
                assert!(restarted.notes.contains_key(purpose), "{flow:?} {purpose}");
            }
        }
    }
}
