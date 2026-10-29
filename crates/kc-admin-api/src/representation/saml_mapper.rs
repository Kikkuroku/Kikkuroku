use kc_model::{
    AttributeName, AttributeNameFormat, AttributeValues, SamlAttribute, SamlAttributeMapping,
    SamlValue, UserField,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::protocol_mapper::{UserPropertyRepresentation, UserSource};

/// What a SAML attribute holds, tagged by `source`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(
    tag = "source",
    rename_all = "snake_case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum SamlValueRepresentation {
    UserProperty {
        property: UserPropertyRepresentation,
    },
    UserAttribute {
        attribute: AttributeName,
    },
    /// The names of the roles the assertion grants.
    Roles,
    Groups {
        #[serde(default)]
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

/// The SAML `Attribute` a mapper fills.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SamlAttributeRepresentation {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub friendly_name: Option<String>,
    /// `basic`, `uri` or `unspecified`.
    #[serde(default)]
    pub name_format: AttributeNameFormat,
    /// `one_attribute` with every value, or `attribute_per_value`.
    #[serde(default)]
    pub values: AttributeValues,
}

/// The representation of a SAML attribute mapping: its value and its attribute.
pub(crate) fn saml_representation(
    mapping: &SamlAttributeMapping,
) -> (SamlValueRepresentation, SamlAttributeRepresentation) {
    let value = match &mapping.value {
        SamlValue::User { field } => match UserSource::of(field) {
            UserSource::Property(property) => SamlValueRepresentation::UserProperty { property },
            UserSource::Attribute(attribute) => {
                SamlValueRepresentation::UserAttribute { attribute }
            }
        },
        SamlValue::Roles => SamlValueRepresentation::Roles,
        SamlValue::Groups { full_path } => SamlValueRepresentation::Groups {
            full_path: *full_path,
        },
        SamlValue::Hardcoded { value } => SamlValueRepresentation::Hardcoded {
            value: value.clone(),
        },
        SamlValue::SessionNote { note } => {
            SamlValueRepresentation::SessionNote { note: note.clone() }
        }
        SamlValue::Organizations => SamlValueRepresentation::Organizations,
    };
    let attribute = &mapping.attribute;
    (
        value,
        SamlAttributeRepresentation {
            name: attribute.name.clone(),
            friendly_name: attribute.friendly_name.clone(),
            name_format: attribute.name_format,
            values: attribute.values,
        },
    )
}

/// The model of a SAML attribute mapping.
pub(crate) fn saml_mapping(
    value: SamlValueRepresentation,
    attribute: SamlAttributeRepresentation,
) -> SamlAttributeMapping {
    SamlAttributeMapping {
        value: match value {
            SamlValueRepresentation::UserProperty { property } => SamlValue::User {
                field: property.into(),
            },
            SamlValueRepresentation::UserAttribute { attribute } => SamlValue::User {
                field: UserField::Attribute(attribute),
            },
            SamlValueRepresentation::Roles => SamlValue::Roles,
            SamlValueRepresentation::Groups { full_path } => SamlValue::Groups { full_path },
            SamlValueRepresentation::Hardcoded { value } => SamlValue::Hardcoded { value },
            SamlValueRepresentation::SessionNote { note } => SamlValue::SessionNote { note },
            SamlValueRepresentation::Organizations => SamlValue::Organizations,
        },
        attribute: SamlAttribute {
            name: attribute.name,
            friendly_name: attribute.friendly_name,
            name_format: attribute.name_format,
            values: attribute.values,
        },
    }
}
