use std::collections::BTreeMap;
use std::net::IpAddr;

use kc_model::{
    Client, ClientId, ClientIdentifier, ClientScopeId, ScopeName, SessionKind, Timestamp,
    UserConsent, UserId, UserSession, UserSessionId,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SessionKindRepresentation {
    Online,
    /// Backs offline tokens; survives logout of the online session.
    Offline,
}

impl From<SessionKind> for SessionKindRepresentation {
    fn from(kind: SessionKind) -> Self {
        match kind {
            SessionKind::Online => Self::Online,
            SessionKind::Offline => Self::Offline,
        }
    }
}

impl From<SessionKindRepresentation> for SessionKind {
    fn from(kind: SessionKindRepresentation) -> Self {
        match kind {
            SessionKindRepresentation::Online => Self::Online,
            SessionKindRepresentation::Offline => Self::Offline,
        }
    }
}

/// A user session with the clients taking part in it. Read-only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct UserSessionRepresentation {
    pub id: UserSessionId,
    /// The user the session belongs to.
    pub user_id: UserId,
    pub kind: SessionKindRepresentation,
    pub started_at: Timestamp,
    pub authenticated_at: Timestamp,
    pub last_refresh: Timestamp,
    pub expires_at: Timestamp,
    pub remember_me: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip_address: Option<IpAddr>,
    /// The `clientId`s of the clients with a part in the session, sorted.
    pub clients: Vec<ClientIdentifier>,
}

impl UserSessionRepresentation {
    #[must_use]
    pub fn of(session: &UserSession, clients: Vec<ClientIdentifier>) -> Self {
        Self {
            id: session.id,
            user_id: session.user_id,
            kind: session.kind.into(),
            started_at: session.started_at,
            authenticated_at: session.authenticated_at,
            last_refresh: session.last_refresh,
            expires_at: session.expires_at,
            remember_me: session.remember_me,
            ip_address: session.ip_address,
            clients,
        }
    }
}

/// What a user consented to a client having. Read-only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct UserConsentRepresentation {
    /// The internal id of the client.
    pub client: ClientId,
    pub client_id: ClientIdentifier,
    /// The names of the consented client scopes.
    pub scopes: Vec<ScopeName>,
    pub granted_at: Timestamp,
    pub updated_at: Timestamp,
}

impl UserConsentRepresentation {
    /// `consent` to `client`, its scopes named through `scope_names`.
    #[must_use]
    pub fn of(
        consent: &UserConsent,
        client: &Client,
        scope_names: &BTreeMap<ClientScopeId, ScopeName>,
    ) -> Self {
        Self {
            client: client.id,
            client_id: client.client_id.clone(),
            scopes: consent
                .scopes
                .iter()
                .filter_map(|scope| scope_names.get(scope).cloned())
                .collect(),
            granted_at: consent.granted_at,
            updated_at: consent.updated_at,
        }
    }
}
