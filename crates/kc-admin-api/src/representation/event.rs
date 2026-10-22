use std::net::IpAddr;

use kc_model::{
    AdminEvent, AdminOperation, AdminResource, ClientId, EventId, RealmId, Timestamp, UserId,
};
use serde::{Deserialize, Serialize};

/// A recorded admin event. Read-only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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
