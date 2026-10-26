use std::net::IpAddr;

use kc_model::{Client, ClientIdentifier, ClientSession, Timestamp, UserSession, UserSessionId};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::device::{Device, DeviceDetector};

/// One of the user's sessions: where and with what they signed in, and the applications using
/// it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct SessionRepresentation {
    pub id: UserSessionId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip_address: Option<IpAddr>,
    pub started_at: Timestamp,
    /// When the session was last used, by the user or an application.
    pub last_access: Timestamp,
    pub expires_at: Timestamp,
    /// The session the request's token belongs to.
    pub current: bool,
    /// What the browser's user agent says; absent when the session was not started in a browser.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device: Option<Device>,
    pub clients: Vec<SessionClientRepresentation>,
}

/// An application's part in a session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct SessionClientRepresentation {
    pub client_id: ClientIdentifier,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub started_at: Timestamp,
    pub last_access: Timestamp,
}

impl SessionRepresentation {
    /// `session` with the parts of `clients` in it.
    pub(crate) fn of(
        session: &UserSession,
        current: bool,
        devices: &dyn DeviceDetector,
        clients: &[(ClientSession, Client)],
    ) -> Self {
        Self {
            id: session.id,
            ip_address: session.ip_address,
            started_at: session.started_at,
            last_access: session.last_refresh,
            expires_at: session.expires_at,
            current,
            device: session
                .user_agent
                .as_ref()
                .map(|user_agent| devices.detect(user_agent)),
            clients: clients
                .iter()
                .map(|(part, client)| SessionClientRepresentation {
                    client_id: client.client_id.clone(),
                    name: client.name.clone(),
                    started_at: part.started_at,
                    last_access: part.last_refresh,
                })
                .collect(),
        }
    }
}
