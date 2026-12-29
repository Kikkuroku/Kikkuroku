use kc_admin_api::representation::{UserOriginRepresentation, UserRepresentation};
use kc_model::{Attributes, Timestamp};
use serde::{Deserialize, Serialize};

use crate::credentials::KcCredential;

/// Keycloak's `UserRepresentation`, as far as applications use it. Unknown members are ignored.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct KcUser {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) email: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) first_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) last_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) email_verified: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) attributes: Option<Attributes>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) required_actions: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) created_timestamp: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) federation_link: Option<String>,
    /// Only when asked for with `userProfileMetadata=true`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) user_profile_metadata: Option<serde_json::Value>,
    /// Group paths to join; only on creation.
    #[serde(default, skip_serializing)]
    pub(super) groups: Vec<String>,
    /// Only on creation.
    #[serde(default, skip_serializing)]
    pub(super) credentials: Vec<KcCredential>,
}

impl From<UserRepresentation> for KcUser {
    fn from(user: UserRepresentation) -> Self {
        Self {
            id: user.id.map(|id| id.to_string()),
            username: user.username,
            email: user.email,
            first_name: user.first_name,
            last_name: user.last_name,
            enabled: Some(user.enabled),
            email_verified: Some(user.email_verified),
            attributes: Some(user.attributes),
            required_actions: Some(
                user.required_actions
                    .iter()
                    .map(ToString::to_string)
                    .collect(),
            ),
            created_timestamp: user.created_at.map(Timestamp::unix_millis),
            user_profile_metadata: None,
            federation_link: federation_link(user.origin.as_ref()),
            groups: Vec::new(),
            credentials: Vec::new(),
        }
    }
}

fn federation_link(origin: Option<&UserOriginRepresentation>) -> Option<String> {
    match origin {
        Some(UserOriginRepresentation::Federated { component, .. }) => Some(component.to_string()),
        _ => None,
    }
}
