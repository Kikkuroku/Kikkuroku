use kc_model::{Attributes, ClientId, Role, RoleContainer, RoleId, RoleName};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// A realm or client role. Composites are managed through their own endpoints.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RoleRepresentation {
    /// Read-only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<RoleId>,
    pub name: RoleName,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub attributes: Attributes,
    /// Read-only: the internal id of the owning client; unset for realm roles.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client: Option<ClientId>,
    /// Read-only: whether the role contains other roles.
    #[serde(default)]
    pub composite: bool,
}

impl From<&Role> for RoleRepresentation {
    fn from(role: &Role) -> Self {
        Self {
            id: Some(role.id),
            name: role.name.clone(),
            description: role.description.clone(),
            attributes: role.attributes.clone(),
            client: match role.container {
                RoleContainer::Realm => None,
                RoleContainer::Client(client) => Some(client),
            },
            composite: role.is_composite(),
        }
    }
}

impl RoleRepresentation {
    pub fn apply(self, base: Role) -> Role {
        Role {
            name: self.name,
            description: self.description,
            attributes: self.attributes,
            ..base
        }
    }
}
