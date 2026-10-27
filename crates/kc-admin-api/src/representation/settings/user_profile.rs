use std::collections::{BTreeMap, BTreeSet};

use kc_model::realm::{
    AttributeDefinition, AttributeGroup, AttributePermissions, AttributeRequirement, FiniteF64,
    InputHints, InputKind, ProfileRole, UnmanagedAttributes, UserProfileConfig, Validation,
};
use kc_model::validation::{Refusals, Refused, Validated, validated};
use kc_model::{AttributeName, FieldPath, Invalid, ProviderId, Realm, ScopeName, StringMap};
use regex::Regex;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::SettingsGroup;
use crate::violation::Refusal;
use crate::vocabulary::{field, settings};

/// The realm's declarative user profile. Username and e-mail are part of every profile, whether
/// listed or not.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UserProfileRepresentation {
    /// In display order.
    pub attributes: Vec<AttributeRepresentation>,
    #[serde(default)]
    pub groups: Vec<AttributeGroupRepresentation>,
    #[serde(default)]
    pub unmanaged_attributes: UnmanagedAttributesRepresentation,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AttributeRepresentation {
    pub name: AttributeName,
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default)]
    pub group: Option<String>,
    #[serde(default)]
    pub multivalued: bool,
    /// Unset: optional.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub required: Option<RequirementRepresentation>,
    #[serde(default)]
    pub permissions: PermissionsRepresentation,
    /// The attribute only exists when one of these scopes is requested; unset: always.
    #[serde(default)]
    pub selector: Option<BTreeSet<ScopeName>>,
    #[serde(default)]
    pub validations: Vec<ValidationRepresentation>,
    /// How forms ask for the value.
    #[serde(default)]
    pub input: InputRepresentation,
    /// Annotations for themes, which interpret them.
    #[serde(default)]
    pub annotations: StringMap,
    #[serde(default)]
    pub default_value: Option<String>,
}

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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(
    tag = "type",
    rename_all = "snake_case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum ValidationRepresentation {
    Length {
        min: Option<u32>,
        max: Option<u32>,
    },
    Pattern {
        pattern: String,
        error_message: Option<String>,
    },
    Email,
    Uri,
    Integer {
        min: Option<i64>,
        max: Option<i64>,
    },
    Double {
        min: Option<FiniteF64>,
        max: Option<FiniteF64>,
    },
    /// An ISO 8601 calendar date (`YYYY-MM-DD`).
    LocalDate,
    Options {
        values: Vec<String>,
    },
    PersonNameProhibitedCharacters,
    UsernameProhibitedCharacters,
    UsernameNotIdnHomograph,
    Custom {
        validator: ProviderId,
        #[serde(default)]
        config: StringMap,
    },
}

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

impl SettingsGroup for UserProfileRepresentation {
    const SEGMENT: &'static str = settings::USER_PROFILE;

    fn read(realm: &Realm) -> Self {
        let profile = &realm.user_profile;
        Self {
            attributes: profile.attributes.iter().map(Into::into).collect(),
            groups: profile.groups.iter().map(Into::into).collect(),
            unmanaged_attributes: profile.unmanaged_attributes.into(),
        }
    }

    fn apply(self, realm: Realm) -> Validated<Realm> {
        let errors = self.errors();
        let user_profile = UserProfileConfig {
            attributes: self.attributes.into_iter().map(Into::into).collect(),
            groups: self.groups.into_iter().map(Into::into).collect(),
            unmanaged_attributes: self.unmanaged_attributes.into(),
        };
        validated(
            Realm {
                user_profile,
                ..realm
            },
            errors,
        )
    }
}

impl UserProfileRepresentation {
    /// Duplicate attributes, groups nobody declared, patterns that do not compile and inputs
    /// offering options without an `options` validation.
    fn errors(&self) -> Refusals {
        let groups: BTreeSet<&str> = self
            .groups
            .iter()
            .map(|group| group.name.as_str())
            .collect();
        self.attributes
            .iter()
            .enumerate()
            .flat_map(|(index, attribute)| {
                let at = move |member: &str| {
                    FieldPath::member(field::ATTRIBUTES).index(index).at(member)
                };
                let duplicate = self.attributes[..index]
                    .iter()
                    .any(|earlier| earlier.name == attribute.name)
                    .then(|| Refused::new(at(field::NAME), Invalid::Duplicate));
                let unknown_group = attribute
                    .group
                    .as_deref()
                    .filter(|group| !groups.contains(group))
                    .map(|_| {
                        Refused::new(at(field::ATTRIBUTE_GROUP), Refusal::UnknownAttributeGroup)
                    });
                let bad_patterns =
                    attribute
                        .validations
                        .iter()
                        .filter_map(move |validation| match validation {
                            ValidationRepresentation::Pattern { pattern, .. } => {
                                Regex::new(pattern).err().map(|err| {
                                    Refused::new(
                                        at(field::VALIDATIONS),
                                        Invalid::Malformed {
                                            reason: err.to_string(),
                                        },
                                    )
                                })
                            }
                            _ => None,
                        });
                let without_options = (attribute.input.kind.offers_options()
                    && !attribute.validations.iter().any(|validation| {
                        matches!(validation, ValidationRepresentation::Options { .. })
                    }))
                .then(|| Refused::new(at(field::INPUT), Refusal::InputWithoutOptions));
                duplicate
                    .into_iter()
                    .chain(unknown_group)
                    .chain(bad_patterns)
                    .chain(without_options)
            })
            .collect()
    }
}

impl From<&AttributeDefinition> for AttributeRepresentation {
    fn from(attribute: &AttributeDefinition) -> Self {
        Self {
            name: attribute.name.clone(),
            display_name: attribute.display_name.clone(),
            group: attribute.group.clone(),
            multivalued: attribute.multivalued,
            required: attribute
                .required
                .as_ref()
                .map(|required| RequirementRepresentation {
                    roles: required.roles.iter().copied().map(Into::into).collect(),
                    scopes: required.scopes.clone(),
                }),
            permissions: (&attribute.permissions).into(),
            selector: attribute.selector.clone(),
            validations: attribute.validations.iter().map(Into::into).collect(),
            input: (&attribute.input).into(),
            annotations: attribute.annotations.clone(),
            default_value: attribute.default_value.clone(),
        }
    }
}

impl From<AttributeRepresentation> for AttributeDefinition {
    fn from(attribute: AttributeRepresentation) -> Self {
        Self {
            name: attribute.name,
            display_name: attribute.display_name,
            group: attribute.group,
            multivalued: attribute.multivalued,
            required: attribute.required.map(|required| AttributeRequirement {
                roles: required.roles.into_iter().map(Into::into).collect(),
                scopes: required.scopes,
            }),
            permissions: AttributePermissions {
                view: attribute
                    .permissions
                    .view
                    .into_iter()
                    .map(Into::into)
                    .collect(),
                edit: attribute
                    .permissions
                    .edit
                    .into_iter()
                    .map(Into::into)
                    .collect(),
            },
            selector: attribute.selector,
            validations: attribute.validations.into_iter().map(Into::into).collect(),
            input: attribute.input.into(),
            annotations: attribute.annotations,
            default_value: attribute.default_value,
        }
    }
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

impl From<&Validation> for ValidationRepresentation {
    fn from(validation: &Validation) -> Self {
        match validation.clone() {
            Validation::Length { min, max } => Self::Length { min, max },
            Validation::Pattern {
                pattern,
                error_message,
            } => Self::Pattern {
                pattern,
                error_message,
            },
            Validation::Email => Self::Email,
            Validation::Uri => Self::Uri,
            Validation::Integer { min, max } => Self::Integer { min, max },
            Validation::Double { min, max } => Self::Double { min, max },
            Validation::LocalDate => Self::LocalDate,
            Validation::Options(values) => Self::Options { values },
            Validation::PersonNameProhibitedCharacters => Self::PersonNameProhibitedCharacters,
            Validation::UsernameProhibitedCharacters => Self::UsernameProhibitedCharacters,
            Validation::UsernameNotIdnHomograph => Self::UsernameNotIdnHomograph,
            Validation::Custom { validator, config } => Self::Custom { validator, config },
        }
    }
}

impl From<ValidationRepresentation> for Validation {
    fn from(validation: ValidationRepresentation) -> Self {
        match validation {
            ValidationRepresentation::Length { min, max } => Self::Length { min, max },
            ValidationRepresentation::Pattern {
                pattern,
                error_message,
            } => Self::Pattern {
                pattern,
                error_message,
            },
            ValidationRepresentation::Email => Self::Email,
            ValidationRepresentation::Uri => Self::Uri,
            ValidationRepresentation::Integer { min, max } => Self::Integer { min, max },
            ValidationRepresentation::Double { min, max } => Self::Double { min, max },
            ValidationRepresentation::LocalDate => Self::LocalDate,
            ValidationRepresentation::Options { values } => Self::Options(values),
            ValidationRepresentation::PersonNameProhibitedCharacters => {
                Self::PersonNameProhibitedCharacters
            }
            ValidationRepresentation::UsernameProhibitedCharacters => {
                Self::UsernameProhibitedCharacters
            }
            ValidationRepresentation::UsernameNotIdnHomograph => Self::UsernameNotIdnHomograph,
            ValidationRepresentation::Custom { validator, config } => {
                Self::Custom { validator, config }
            }
        }
    }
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
