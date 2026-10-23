use std::collections::BTreeSet;

use kc_model::vocabulary::flow;
use kc_model::{
    Assurance, AuthenticationFlowId, AuthenticationSession, Client, EventKind, FlowProgress, Realm,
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
    /// notes but those saying what the login is for.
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
            ..session
        }
    }
}
