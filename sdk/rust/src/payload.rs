//! The JSON documents the server passes besides settings, as types. Members the server adds
//! later are ignored, so components keep reading newer servers' documents.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// What a token is about: a protocol mapper's `mapping.subject`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Subject {
    pub user: User,
    /// The `clientId` of the client the token is issued to.
    pub client_id: String,
    pub roles: Vec<Role>,
    /// Paths of the realm groups the user is a direct member of.
    pub groups: Vec<String>,
    /// Aliases of the user's organizations the token shows.
    pub organizations: Vec<String>,
    pub session: Option<Session>,
    /// The authentication context class the login reached.
    pub acr: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct User {
    pub id: String,
    pub username: String,
    pub email: Option<String>,
    pub email_verified: bool,
    pub first_name: Option<String>,
    pub last_name: Option<String>,
    pub attributes: BTreeMap<String, Vec<String>>,
}

impl User {
    /// The first value of the attribute `name`.
    pub fn attribute(&self, name: &str) -> Option<&str> {
        self.attributes
            .get(name)
            .and_then(|values| values.first())
            .map(String::as_str)
    }
}

/// A role granted to the user: a realm role, or a role of the client `client`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Role {
    pub name: String,
    pub client: Option<String>,
}

/// The user session the token belongs to.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Session {
    pub id: String,
    pub notes: BTreeMap<String, String>,
}

/// What an identity provider said about a brokered user: an identity provider mapper's
/// `mapping.identity`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Identity {
    /// The alias of the identity provider.
    pub provider: String,
    /// The user's id at the provider.
    pub subject: String,
    pub username: Option<String>,
    pub email: Option<String>,
    pub email_verified: bool,
    pub first_name: Option<String>,
    pub last_name: Option<String>,
    /// What the provider claimed besides the members above.
    pub claims: Map<String, Value>,
}

/// An event an event sink receives: `delivery.event`, as webhooks receive it.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Event {
    /// The version of this document; a change receivers have to adapt to increments it.
    pub version: u32,
    pub tenant_id: String,
    pub realm_id: String,
    #[serde(rename = "type")]
    pub kind: EventKind,
    /// The event as the admin API lists it; its `id` is the same on repeated deliveries.
    pub event: Map<String, Value>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventKind {
    /// Something a user or client did: a login, a token refresh, a failure.
    #[default]
    Login,
    /// A change an administrator made.
    Admin,
}

/// Who calls a route: `request.subject`, present when the request carries a valid access token
/// of the realm.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Caller {
    pub user_id: String,
    pub username: String,
    pub client_id: String,
    /// The token's scopes, separated by spaces.
    pub scope: String,
    pub session_id: Option<String>,
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn subjects_read_as_the_server_writes_them() {
        let subject: Subject = serde_json::from_value(json!({
            "user": {"id": "1", "username": "jane", "emailVerified": true,
                     "attributes": {"department": ["sales", "support"]}},
            "clientId": "web",
            "roles": [{"name": "reader"}, {"name": "editor", "client": "web"}],
            "groups": ["/staff"],
            "organizations": ["acme"],
            "session": {"id": "s", "notes": {"AUTH_TIME": "1"}},
            "acr": "1",
            "addedLater": true,
        }))
        .unwrap();
        assert_eq!(subject.user.attribute("department"), Some("sales"));
        assert_eq!(subject.roles[1].client.as_deref(), Some("web"));
        assert_eq!(subject.session.unwrap().notes["AUTH_TIME"], "1");
    }

    #[test]
    fn events_tell_their_kind() {
        let event: Event = serde_json::from_value(json!({
            "version": 1, "tenantId": "t", "realmId": "r", "type": "admin",
            "event": {"id": "e", "operation": "create"},
        }))
        .unwrap();
        assert_eq!(event.kind, EventKind::Admin);
        assert_eq!(event.event["id"], "e");
    }

    #[test]
    fn identities_and_callers_read_with_what_is_missing_empty() {
        let identity: Identity =
            serde_json::from_value(json!({"provider": "corp", "subject": "42",
                                          "claims": {"dept": "sales"}}))
            .unwrap();
        assert_eq!(identity.claims["dept"], "sales");
        assert_eq!(identity.email, None);
        let caller: Caller = serde_json::from_value(json!({"userId": "1", "username": "jane",
                                                           "clientId": "web", "scope": "openid"}))
        .unwrap();
        assert_eq!(caller.session_id, None);
    }
}
