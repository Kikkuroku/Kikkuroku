mod action;
mod progress;
mod request;

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

pub use self::action::{ActionStatus, RequestedAction};
pub use self::progress::{FlowProgress, StepStatus};
pub use self::request::{
    AuthorizationRequest, OidcRequest, Prompt, ProtocolRequest, RedirectUriSource, ResponseMode,
    ResponseSigning,
};
use crate::acr::RequestedLevel;
use crate::assurance::Assurance;
use crate::context::{RealmContext, impl_realm_scoped};
use crate::ids::{AuthenticationSessionId, ClientId, RealmId, TenantId, UserId};
use crate::names::Alias;
use crate::secret::{Secret, SecretHash};
use crate::{SecretMap, StringMap, Timestamp};

/// A login in progress: one client's request in one browser, until it yields the client's
/// answer or expires. Storage treats it as missing once `expires_at` passed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthenticationSession {
    pub id: AuthenticationSessionId,
    pub tenant_id: TenantId,
    pub realm_id: RealmId,
    /// Hash of the secret in the browser's cookie; requests without it cannot continue the
    /// session.
    pub browser: SecretHash,
    pub client_id: ClientId,
    pub request: AuthorizationRequest,
    /// The level the login has to reach, from the request's `acr` values.
    pub requested_level: Option<RequestedLevel>,
    pub progress: FlowProgress,
    /// What the steps that ran so far proved: levels reached and methods used.
    pub assurance: Assurance,
    /// The user once an authenticator identified them.
    pub user_id: Option<UserId>,
    /// Required actions the user still has to complete in this session.
    pub required_actions: BTreeSet<Alias>,
    pub notes: StringMap,
    /// Notes holding secrets, such as a code generator's seed before it is registered.
    #[serde(default)]
    pub secret_notes: SecretMap,
    /// Notes the user session the login ends in takes.
    #[serde(default)]
    pub user_session_notes: StringMap,
    pub created_at: Timestamp,
    pub expires_at: Timestamp,
    /// Incremented by storage on every update; updating a stale version fails.
    pub version: u64,
}

impl AuthenticationSession {
    #[must_use]
    pub fn new(
        id: AuthenticationSessionId,
        realm: RealmContext,
        browser: SecretHash,
        client_id: ClientId,
        request: AuthorizationRequest,
        created_at: Timestamp,
        expires_at: Timestamp,
    ) -> Self {
        Self {
            id,
            tenant_id: realm.tenant_id(),
            realm_id: realm.realm_id(),
            browser,
            client_id,
            request,
            requested_level: None,
            progress: FlowProgress::default(),
            assurance: Assurance::default(),
            user_id: None,
            required_actions: BTreeSet::new(),
            notes: StringMap::new(),
            secret_notes: SecretMap::new(),
            user_session_notes: StringMap::new(),
            created_at,
            expires_at,
            version: 0,
        }
    }

    #[must_use]
    pub fn with_requested_level(self, requested_level: Option<RequestedLevel>) -> Self {
        Self {
            requested_level,
            ..self
        }
    }

    /// The session keeping `secret` as its secret note `key`.
    #[must_use]
    pub fn with_secret_note(self, key: impl Into<String>, secret: Secret) -> Self {
        Self {
            secret_notes: self
                .secret_notes
                .into_iter()
                .chain([(key.into(), secret)])
                .collect(),
            ..self
        }
    }

    /// The session without its secret note `key`.
    #[must_use]
    pub fn without_secret_note(self, key: &str) -> Self {
        Self {
            secret_notes: self
                .secret_notes
                .into_iter()
                .filter(|(existing, _)| existing != key)
                .collect(),
            ..self
        }
    }

    pub fn is_expired(&self, now: Timestamp) -> bool {
        now >= self.expires_at
    }
}

impl_realm_scoped!(AuthenticationSession => AuthenticationSession);
