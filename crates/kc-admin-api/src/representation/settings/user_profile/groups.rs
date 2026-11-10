use kc_model::StringMap;
use kc_model::realm::{AttributeGroup, UnmanagedAttributes};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AttributeGroupRepresentation {
    pub name: String,
    #[serde(default)]
    pub display_header: Option<String>,
    #[serde(default)]
    pub display_description: Option<String>,
    #[serde(default)]
    pub annotations: StringMap,
}

/// What happens to attributes the profile does not declare.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum UnmanagedAttributesRepresentation {
    #[default]
    Disabled,
    Enabled,
    AdminView,
    AdminEdit,
}

impl From<&AttributeGroup> for AttributeGroupRepresentation {
    fn from(group: &AttributeGroup) -> Self {
        Self {
            name: group.name.clone(),
            display_header: group.display_header.clone(),
            display_description: group.display_description.clone(),
            annotations: group.annotations.clone(),
        }
    }
}

impl From<AttributeGroupRepresentation> for AttributeGroup {
    fn from(group: AttributeGroupRepresentation) -> Self {
        Self {
            name: group.name,
            display_header: group.display_header,
            display_description: group.display_description,
            annotations: group.annotations,
        }
    }
}

impl From<UnmanagedAttributes> for UnmanagedAttributesRepresentation {
    fn from(policy: UnmanagedAttributes) -> Self {
        match policy {
            UnmanagedAttributes::Disabled => Self::Disabled,
            UnmanagedAttributes::Enabled => Self::Enabled,
            UnmanagedAttributes::AdminView => Self::AdminView,
            UnmanagedAttributes::AdminEdit => Self::AdminEdit,
        }
    }
}

impl From<UnmanagedAttributesRepresentation> for UnmanagedAttributes {
    fn from(policy: UnmanagedAttributesRepresentation) -> Self {
        match policy {
            UnmanagedAttributesRepresentation::Disabled => Self::Disabled,
            UnmanagedAttributesRepresentation::Enabled => Self::Enabled,
            UnmanagedAttributesRepresentation::AdminView => Self::AdminView,
            UnmanagedAttributesRepresentation::AdminEdit => Self::AdminEdit,
        }
    }
}
