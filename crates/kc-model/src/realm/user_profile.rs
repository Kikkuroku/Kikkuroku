use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::StringMap;
use crate::error::ValidationError;
use crate::names::{AttributeName, ProviderId, ScopeName};
use crate::vocabulary::attribute;

const MAX_ATTRIBUTE_LENGTH: u32 = 255;
const MIN_USERNAME_LENGTH: u32 = 3;
const USER_METADATA_GROUP: &str = "user-metadata";
const FINITE_FIELD: &str = "number";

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
        let bounded = Validation::Length {
            min: None,
            max: Some(MAX_ATTRIBUTE_LENGTH),
        };
        let person_name = |name: &'static str, display: &str| {
            AttributeDefinition::new(name, display)
                .required_for([ProfileRole::User])
                .validated_by([bounded.clone(), Validation::PersonNameProhibitedCharacters])
        };
        Self {
            attributes: vec![
                AttributeDefinition::new(attribute::USERNAME, "Username").validated_by([
                    Validation::Length {
                        min: Some(MIN_USERNAME_LENGTH),
                        max: Some(MAX_ATTRIBUTE_LENGTH),
                    },
                    Validation::UsernameProhibitedCharacters,
                    Validation::UsernameNotIdnHomograph,
                ]),
                AttributeDefinition::new(attribute::EMAIL, "Email")
                    .required_for([ProfileRole::User])
                    .validated_by([Validation::Email, bounded.clone()]),
                person_name(attribute::FIRST_NAME, "First name"),
                person_name(attribute::LAST_NAME, "Last name"),
            ],
            groups: vec![AttributeGroup {
                name: USER_METADATA_GROUP.to_owned(),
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
    /// How forms ask for the value.
    #[serde(default)]
    pub input: InputHints,
    /// Annotations for themes, which interpret them.
    pub annotations: StringMap,
    pub default_value: Option<String>,
}

impl AttributeDefinition {
    /// An optional single-valued attribute users and admins can view and edit; `name` is spelled
    /// out in the code ([`AttributeName::from_builtin`]).
    #[must_use]
    pub fn new(name: &'static str, display_name: &str) -> Self {
        Self::named(AttributeName::from_builtin(name), display_name)
    }

    /// Like [`Self::new`], for the attribute `name`.
    #[must_use]
    pub fn named(name: AttributeName, display_name: &str) -> Self {
        Self {
            name,
            display_name: Some(display_name.to_owned()),
            group: None,
            multivalued: false,
            required: None,
            permissions: AttributePermissions::default(),
            selector: None,
            validations: Vec::new(),
            input: InputHints::default(),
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

/// How forms ask for an attribute's value.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct InputHints {
    pub kind: InputKind,
    pub placeholder: Option<String>,
    /// Shown above the input.
    pub helper_text_before: Option<String>,
    /// Shown below the input.
    pub helper_text_after: Option<String>,
    /// Labels of the values the attribute's [`Validation::Options`] allows, by value; values
    /// without one show as they are.
    pub option_labels: BTreeMap<String, String>,
}

/// The kind of input a form shows for an attribute.
#[cfg_attr(feature = "openapi", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InputKind {
    #[default]
    Text,
    Textarea,
    /// One of the attribute's options from a drop-down list.
    Select,
    /// One of the attribute's options as radio buttons.
    SelectRadioButtons,
    Email,
    Tel,
    Url,
    Number,
    Range,
    DateTimeLocal,
    Date,
    Month,
    Week,
    Time,
}

impl InputKind {
    /// Whether the input offers the values of the attribute's [`Validation::Options`].
    #[must_use]
    pub const fn offers_options(self) -> bool {
        matches!(self, Self::Select | Self::SelectRadioButtons)
    }
}

/// Required for the given roles, or - when `scopes` is not empty - only when one of the scopes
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
    Double {
        min: Option<FiniteF64>,
        max: Option<FiniteF64>,
    },
    /// An ISO 8601 calendar date (`YYYY-MM-DD`).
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

/// A finite `f64`; excluding NaN makes it `Eq`.
#[derive(Debug, Clone, Copy, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(try_from = "f64", into = "f64")]
pub struct FiniteF64(f64);

impl FiniteF64 {
    pub fn new(value: f64) -> Option<Self> {
        value.is_finite().then_some(Self(value))
    }

    pub const fn get(self) -> f64 {
        self.0
    }
}

impl Eq for FiniteF64 {}

impl TryFrom<f64> for FiniteF64 {
    type Error = ValidationError;

    fn try_from(value: f64) -> Result<Self, Self::Error> {
        Self::new(value).ok_or_else(|| ValidationError::malformed(FINITE_FIELD, "must be finite"))
    }
}

impl From<FiniteF64> for f64 {
    fn from(value: FiniteF64) -> Self {
        value.0
    }
}

impl fmt::Display for FiniteF64 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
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
        assert_eq!(
            names,
            [
                attribute::USERNAME,
                attribute::EMAIL,
                attribute::FIRST_NAME,
                attribute::LAST_NAME
            ]
        );
        assert!(
            profile
                .attribute(attribute::USERNAME)
                .is_some_and(|a| a.required.is_none())
        );
        assert!(
            profile
                .attribute(attribute::EMAIL)
                .is_some_and(|a| a.validations.contains(&Validation::Email))
        );
        assert_eq!(profile.unmanaged_attributes, UnmanagedAttributes::Disabled);
        let json = serde_json::to_string(&profile).unwrap();
        assert_eq!(
            serde_json::from_str::<UserProfileConfig>(&json).unwrap(),
            profile
        );
    }

    #[test]
    fn double_bounds_are_finite() {
        let validation = Validation::Double {
            min: FiniteF64::new(-1.5),
            max: FiniteF64::new(2.0),
        };
        let json = serde_json::to_string(&validation).unwrap();
        assert_eq!(
            serde_json::from_str::<Validation>(&json).unwrap(),
            validation
        );
        assert_eq!(FiniteF64::new(f64::NAN), None);
        assert_eq!(FiniteF64::new(f64::INFINITY), None);
        assert_eq!(FiniteF64::new(0.25).map(FiniteF64::get), Some(0.25));
    }
}
