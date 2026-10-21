use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::StringMap;
use crate::names::{AttributeName, ProviderId, ScopeName};

/// Declarative user profile: which attributes users have, who may see and edit them, and how
/// they are validated.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserProfileConfig {
    /// In display order.
    pub attributes: Vec<AttributeDefinition>,
    pub groups: Vec<AttributeGroup>,
    pub unmanaged_attributes: UnmanagedAttributes,
}

impl UserProfileConfig {
    pub fn attribute(&self, name: &str) -> Option<&AttributeDefinition> {
        self.attributes
            .iter()
            .find(|attribute| attribute.name == name)
    }
}

impl Default for UserProfileConfig {
    fn default() -> Self {
        let max_255 = Validation::Length {
            min: None,
            max: Some(255),
        };
        let person_name = |name: &str, display: &str| {
            AttributeDefinition::new(name, display)
                .required_for([ProfileRole::User])
                .validated_by([max_255.clone(), Validation::PersonNameProhibitedCharacters])
        };
        Self {
            attributes: vec![
                AttributeDefinition::new("username", "Username").validated_by([
                    Validation::Length {
                        min: Some(3),
                        max: Some(255),
                    },
                    Validation::UsernameProhibitedCharacters,
                    Validation::UsernameNotIdnHomograph,
                ]),
                AttributeDefinition::new("email", "Email")
                    .required_for([ProfileRole::User])
                    .validated_by([Validation::Email, max_255.clone()]),
                person_name("firstName", "First name"),
                person_name("lastName", "Last name"),
            ],
            groups: vec![AttributeGroup {
                name: "user-metadata".to_owned(),
                display_header: Some("User metadata".to_owned()),
                display_description: Some("Attributes, which refer to user metadata".to_owned()),
                annotations: StringMap::new(),
            }],
            unmanaged_attributes: UnmanagedAttributes::default(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttributeDefinition {
    pub name: AttributeName,
    pub display_name: Option<String>,
    pub group: Option<String>,
    pub multivalued: bool,
    /// `None`: optional.
    pub required: Option<AttributeRequirement>,
    pub permissions: AttributePermissions,
    /// The attribute only exists when one of these scopes is requested; `None`: always.
    pub selector: Option<BTreeSet<ScopeName>>,
    pub validations: Vec<Validation>,
    pub annotations: StringMap,
    pub default_value: Option<String>,
}

impl AttributeDefinition {
    /// An optional single-valued attribute users and admins can view and edit.
    ///
    /// # Panics
    /// When `name` is not a valid attribute name; meant for built-in definitions.
    #[must_use]
    pub fn new(name: &str, display_name: &str) -> Self {
        Self {
            name: AttributeName::parse(name).expect("valid attribute name"),
            display_name: Some(display_name.to_owned()),
            group: None,
            multivalued: false,
            required: None,
            permissions: AttributePermissions::default(),
            selector: None,
            validations: Vec::new(),
            annotations: StringMap::new(),
            default_value: None,
        }
    }

    #[must_use]
    pub fn required_for(self, roles: impl IntoIterator<Item = ProfileRole>) -> Self {
        Self {
            required: Some(AttributeRequirement {
                roles: roles.into_iter().collect(),
                scopes: BTreeSet::new(),
            }),
            ..self
        }
    }

    #[must_use]
    pub fn validated_by(self, validations: impl IntoIterator<Item = Validation>) -> Self {
        Self {
            validations: self.validations.into_iter().chain(validations).collect(),
            ..self
        }
    }
}

/// Required for the given roles, or — when `scopes` is not empty — only when one of the scopes
/// is requested.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttributeRequirement {
    pub roles: BTreeSet<ProfileRole>,
    pub scopes: BTreeSet<ScopeName>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttributePermissions {
    pub view: BTreeSet<ProfileRole>,
    pub edit: BTreeSet<ProfileRole>,
}

impl Default for AttributePermissions {
    fn default() -> Self {
        let both = BTreeSet::from([ProfileRole::Admin, ProfileRole::User]);
        Self {
            view: both.clone(),
            edit: both,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProfileRole {
    Admin,
    User,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttributeGroup {
    pub name: String,
    pub display_header: Option<String>,
    pub display_description: Option<String>,
    pub annotations: StringMap,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Validation {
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
    LocalDate,
    Options(Vec<String>),
    PersonNameProhibitedCharacters,
    UsernameProhibitedCharacters,
    UsernameNotIdnHomograph,
    Custom {
        validator: ProviderId,
        config: StringMap,
    },
}

/// What happens to attributes that are not in the profile configuration.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnmanagedAttributes {
    /// Rejected.
    #[default]
    Disabled,
    Enabled,
    /// Visible to admins only.
    AdminView,
    /// Visible and editable by admins only.
    AdminEdit,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_profile_matches_the_standard_attributes() {
        let profile = UserProfileConfig::default();
        let names: Vec<&str> = profile.attributes.iter().map(|a| a.name.as_str()).collect();
        assert_eq!(names, ["username", "email", "firstName", "lastName"]);
        assert!(
            profile
                .attribute("username")
                .is_some_and(|a| a.required.is_none())
        );
        assert!(
            profile
                .attribute("email")
                .is_some_and(|a| a.validations.contains(&Validation::Email))
        );
        assert_eq!(profile.unmanaged_attributes, UnmanagedAttributes::Disabled);
        let json = serde_json::to_string(&profile).unwrap();
        assert_eq!(
            serde_json::from_str::<UserProfileConfig>(&json).unwrap(),
            profile
        );
    }
}
