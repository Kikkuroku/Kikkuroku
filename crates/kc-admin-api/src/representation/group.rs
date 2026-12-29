use kc_model::{Attributes, Group, GroupId, GroupName, OrganizationId};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// A group of the realm or of an organization. Role mappings and members are managed through
/// their own endpoints.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GroupRepresentation {
    /// Read-only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<GroupId>,
    /// Unique among siblings.
    pub name: GroupName,
    #[serde(default)]
    pub description: Option<String>,
    /// Unset: a top-level group. Changing it moves the group with its subgroups.
    #[serde(default)]
    pub parent_id: Option<GroupId>,
    /// Read-only: set for groups of an organization.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub organization_id: Option<OrganizationId>,
    #[serde(default)]
    pub attributes: Attributes,
    /// Read-only: names from the root, e.g. `/engineering/backend`; only on single
    /// groups and in the listing of an admin acting through fine-grained permissions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
}

impl From<&Group> for GroupRepresentation {
    fn from(group: &Group) -> Self {
        Self {
            id: Some(group.id),
            name: group.name.clone(),
            description: group.description.clone(),
            parent_id: group.parent_id,
            organization_id: group.organization_id,
            attributes: group.attributes.clone(),
            path: None,
        }
    }
}

impl GroupRepresentation {
    #[must_use]
    pub fn with_path(self, path: Option<String>) -> Self {
        Self { path, ..self }
    }

    pub fn apply(self, base: Group) -> Group {
        Group {
            name: self.name,
            description: self.description,
            parent_id: self.parent_id,
            attributes: self.attributes,
            ..base
        }
    }
}
