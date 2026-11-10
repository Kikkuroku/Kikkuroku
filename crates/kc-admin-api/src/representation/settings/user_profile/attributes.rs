use std::collections::BTreeSet;

use kc_core::user_profile::ValidatorRegistry;
use kc_model::realm::{
    AttributeDefinition, AttributePermissions, AttributeRequirement, Validation,
};
use kc_model::validation::Refused;
use kc_model::vocabulary::attribute;
use kc_model::{AttributeName, FieldPath, ScopeName, StringMap};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::violation::Refusal;
use crate::vocabulary::field;

use super::ROOT_ATTRIBUTES;
use super::inputs::{InputRepresentation, PermissionsRepresentation, RequirementRepresentation};
use super::validations::ValidationRepresentation;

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

impl AttributeRepresentation {
    /// What is wrong with the attribute on its own, at the members `at` names: an identity
    /// attribute taking several values, validations that accept nothing or do not compile,
    /// an input offering options without an `options` validation or labelling values it does
    /// not offer, and a default value it may not have or that fails its validations.
    pub(super) fn errors(&self, at: impl Fn(&str) -> FieldPath) -> Vec<Refused> {
        let multivalued_identity = (self.multivalued
            && [attribute::USERNAME, attribute::EMAIL].contains(&self.name.as_str()))
        .then(|| Refused::new(at(field::MULTIVALUED), Refusal::MultivaluedIdentity));
        let validations = self
            .validations
            .iter()
            .filter_map(|validation| validation.error(&at(field::VALIDATIONS)));
        let offered: Option<BTreeSet<&str>> =
            self.validations
                .iter()
                .find_map(|validation| match validation {
                    ValidationRepresentation::Options { values } => {
                        Some(values.iter().map(String::as_str).collect())
                    }
                    _ => None,
                });
        let input = match &offered {
            None if self.input.kind.offers_options() => Some(Refusal::InputWithoutOptions),
            Some(values)
                if self
                    .input
                    .option_labels
                    .keys()
                    .any(|value| !values.contains(value.as_str())) =>
            {
                Some(Refusal::UnknownOptionLabel)
            }
            _ => None,
        }
        .map(|refusal| Refused::new(at(field::INPUT), refusal));
        let default_value = self
            .default_value
            .as_deref()
            .and_then(|value| self.default_error(value))
            .map(|refusal| Refused::new(at(field::DEFAULT_VALUE), refusal));
        multivalued_identity
            .into_iter()
            .chain(validations)
            .chain(input)
            .chain(default_value)
            .collect()
    }

    /// Username, e-mail, first and last name take no default; others need one that passes
    /// their validations, custom ones aside.
    fn default_error(&self, value: &str) -> Option<Refusal> {
        let registry = ValidatorRegistry::new();
        if ROOT_ATTRIBUTES.contains(&self.name.as_str()) {
            Some(Refusal::DefaultForRootAttribute)
        } else {
            self.validations
                .iter()
                .filter(|validation| !matches!(validation, ValidationRepresentation::Custom { .. }))
                .map(|validation| Validation::from(validation.clone()))
                .any(|validation| !registry.rule(&validation).keeps(value))
                .then_some(Refusal::InvalidDefaultValue)
        }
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
