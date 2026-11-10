use std::collections::{BTreeMap, BTreeSet};

use kc_model::ScopeName;
use kc_model::realm::{AttributePermissions, InputHints, InputKind, ProfileRole};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// How forms ask for an attribute's value.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct InputRepresentation {
    /// `select` and `select_radio_buttons` offer the values of the attribute's `options`
    /// validation, which they need.
    pub kind: InputKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub placeholder: Option<String>,
    /// Shown above the input.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub helper_text_before: Option<String>,
    /// Shown below the input.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub helper_text_after: Option<String>,
    /// Labels of the values the `options` validation allows, by value.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub option_labels: BTreeMap<String, String>,
}

/// Required for `roles`, or only when one of `scopes` is requested.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RequirementRepresentation {
    #[serde(default)]
    pub roles: BTreeSet<ProfileRoleRepresentation>,
    #[serde(default)]
    pub scopes: BTreeSet<ScopeName>,
}

/// Who may see and edit the attribute; unset: administrators and users both.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PermissionsRepresentation {
    pub view: BTreeSet<ProfileRoleRepresentation>,
    pub edit: BTreeSet<ProfileRoleRepresentation>,
}

impl Default for PermissionsRepresentation {
    fn default() -> Self {
        Self::from(&AttributePermissions::default())
    }
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum ProfileRoleRepresentation {
    Admin,
    User,
}

impl From<&InputHints> for InputRepresentation {
    fn from(input: &InputHints) -> Self {
        Self {
            kind: input.kind,
            placeholder: input.placeholder.clone(),
            helper_text_before: input.helper_text_before.clone(),
            helper_text_after: input.helper_text_after.clone(),
            option_labels: input.option_labels.clone(),
        }
    }
}

impl From<InputRepresentation> for InputHints {
    fn from(input: InputRepresentation) -> Self {
        Self {
            kind: input.kind,
            placeholder: input.placeholder,
            helper_text_before: input.helper_text_before,
            helper_text_after: input.helper_text_after,
            option_labels: input.option_labels,
        }
    }
}

impl From<&AttributePermissions> for PermissionsRepresentation {
    fn from(permissions: &AttributePermissions) -> Self {
        Self {
            view: permissions.view.iter().copied().map(Into::into).collect(),
            edit: permissions.edit.iter().copied().map(Into::into).collect(),
        }
    }
}

impl From<ProfileRole> for ProfileRoleRepresentation {
    fn from(role: ProfileRole) -> Self {
        match role {
            ProfileRole::Admin => Self::Admin,
            ProfileRole::User => Self::User,
        }
    }
}

impl From<ProfileRoleRepresentation> for ProfileRole {
    fn from(role: ProfileRoleRepresentation) -> Self {
        match role {
            ProfileRoleRepresentation::Admin => Self::Admin,
            ProfileRoleRepresentation::User => Self::User,
        }
    }
}
