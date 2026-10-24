use std::net::IpAddr;

use kc_model::{
    AdminEvent, AdminOperation, AdminResource, ClientId, ClientIdentifier, EventId, EventKind,
    LoginEvent, RealmId, StringMap, Timestamp, UserId, UserSessionId,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// A recorded login event. Read-only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct LoginEventRepresentation {
    pub id: EventId,
    pub time: Timestamp,
    pub kind: EventKind,
    pub client_id: Option<ClientIdentifier>,
    pub user_id: Option<UserId>,
    pub session_id: Option<UserSessionId>,
    pub ip_address: Option<IpAddr>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "StringMap::is_empty")]
    pub details: StringMap,
}

impl From<&LoginEvent> for LoginEventRepresentation {
    fn from(event: &LoginEvent) -> Self {
        Self {
            id: event.id,
            time: event.time,
            kind: event.kind,
            client_id: event.client_id.clone(),
            user_id: event.user_id,
            session_id: event.session_id,
            ip_address: event.ip_address,
            error: event.error.clone(),
            details: event.details.clone(),
        }
    }
}

/// A recorded admin event. Read-only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct AdminEventRepresentation {
    pub id: EventId,
    pub time: Timestamp,
    pub operation: AdminOperation,
    pub resource: AdminResource,
    /// Below the realm, e.g. `users/{id}`.
    pub resource_path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub representation: Option<String>,
    pub actor: AdminActorRepresentation,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct AdminActorRepresentation {
    pub realm_id: RealmId,
    pub client_id: Option<ClientId>,
    pub user_id: Option<UserId>,
    pub ip_address: Option<IpAddr>,
}

impl From<&AdminEvent> for AdminEventRepresentation {
    fn from(event: &AdminEvent) -> Self {
        Self {
            id: event.id,
            time: event.time,
            operation: event.operation,
            resource: event.resource,
            resource_path: event.resource_path.clone(),
            representation: event.representation.clone(),
            actor: AdminActorRepresentation {
                realm_id: event.actor.realm_id,
                client_id: event.actor.client_id,
                user_id: event.actor.user_id,
                ip_address: event.actor.ip_address,
            },
            error: event.error.clone(),
        }
    }
}
