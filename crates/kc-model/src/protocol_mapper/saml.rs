use serde::{Deserialize, Serialize};

use super::mapping::UserField;
use crate::vocabulary::saml::attribute_format;

/// A SAML `Attribute` of the assertions sent to service providers, and what it holds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SamlAttributeMapping {
    pub value: SamlValue,
    pub attribute: SamlAttribute,
}

/// What a SAML attribute holds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "source", rename_all = "snake_case")]
pub enum SamlValue {
    User {
        field: UserField,
    },
    /// The names of the roles the assertion grants, renamed by role mappers.
    Roles,
    /// The user's groups, by full path or by name.
    Groups {
        full_path: bool,
    },
    Hardcoded {
        value: String,
    },
    SessionNote {
        note: String,
    },
    /// The aliases of the user's organizations.
    Organizations,
}

/// The `Attribute` element a mapping fills.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SamlAttribute {
    pub name: String,
    #[serde(default)]
    pub friendly_name: Option<String>,
    #[serde(default)]
    pub name_format: AttributeNameFormat,
    #[serde(default)]
    pub values: AttributeValues,
}

/// How an attribute's `Name` is to be read (SAML 2.0 Core section 8.2).
#[cfg_attr(feature = "openapi", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttributeNameFormat {
    #[default]
    Basic,
    Uri,
    Unspecified,
}

impl AttributeNameFormat {
    pub const fn uri(self) -> &'static str {
        match self {
            Self::Basic => attribute_format::BASIC,
            Self::Uri => attribute_format::URI,
            Self::Unspecified => attribute_format::UNSPECIFIED,
        }
    }
}

/// How several values travel.
#[cfg_attr(feature = "openapi", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttributeValues {
    /// One attribute with every value.
    #[default]
    OneAttribute,
    /// One attribute per value, each named alike.
    AttributePerValue,
}
