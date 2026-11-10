mod attributes;
mod groups;
mod inputs;
mod validations;

use std::collections::BTreeSet;

use kc_model::realm::UserProfileConfig;
use kc_model::validation::{Refusals, Refused, Validated, validated};
use kc_model::vocabulary::attribute;
use kc_model::{FieldPath, Invalid, Realm};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::SettingsGroup;
use crate::usage::ComponentUse;
use crate::violation::Refusal;
use crate::vocabulary::{field, point, settings};

pub use self::attributes::AttributeRepresentation;
pub use self::groups::{AttributeGroupRepresentation, UnmanagedAttributesRepresentation};
pub use self::inputs::{
    PermissionsRepresentation, ProfileRoleRepresentation, RequirementRepresentation,
};
pub use self::validations::ValidationRepresentation;

/// The attributes kept on the user itself, which take no default value.
pub(super) const ROOT_ATTRIBUTES: [&str; 4] = [
    attribute::USERNAME,
    attribute::EMAIL,
    attribute::FIRST_NAME,
    attribute::LAST_NAME,
];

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

    fn component_uses(&self) -> Vec<ComponentUse<'_>> {
        self.attributes
            .iter()
            .enumerate()
            .flat_map(|(attribute, definition)| {
                definition
                    .validations
                    .iter()
                    .enumerate()
                    .filter_map(move |(validation, rule)| match rule {
                        ValidationRepresentation::Custom { validator, config } => {
                            let at = FieldPath::member(field::ATTRIBUTES)
                                .index(attribute)
                                .at(field::VALIDATIONS)
                                .index(validation);
                            Some(
                                ComponentUse::new(point::PROFILE_VALIDATOR, validator, config, at)
                                    .with_provider_member(field::VALIDATOR),
                            )
                        }
                        _ => None,
                    })
            })
            .collect()
    }
}

impl UserProfileRepresentation {
    /// What makes the configuration inconsistent: see [`AttributeRepresentation::errors`] and
    /// [`AttributeGroupRepresentation::errors`].
    fn errors(&self) -> Refusals {
        let groups: BTreeSet<&str> = self
            .groups
            .iter()
            .map(|group| group.name.as_str())
            .collect();
        let attributes = self
            .attributes
            .iter()
            .enumerate()
            .flat_map(|(index, attribute)| {
                let at = move |member: &str| {
                    FieldPath::member(field::ATTRIBUTES).index(index).at(member)
                };
                let duplicate = self
                    .attributes
                    .iter()
                    .take(index)
                    .any(|earlier| earlier.name == attribute.name)
                    .then(|| Refused::new(at(field::NAME), Invalid::Duplicate));
                let unknown_group = attribute
                    .group
                    .as_deref()
                    .filter(|group| !groups.contains(group))
                    .map(|_| {
                        Refused::new(at(field::ATTRIBUTE_GROUP), Refusal::UnknownAttributeGroup)
                    });
                duplicate
                    .into_iter()
                    .chain(unknown_group)
                    .chain(attribute.errors(at))
            });
        let groups = self
            .groups
            .iter()
            .enumerate()
            .filter(|(index, group)| {
                self.groups
                    .iter()
                    .take(*index)
                    .any(|earlier| earlier.name == group.name)
            })
            .map(|(index, _)| {
                Refused::new(
                    FieldPath::member(field::GROUPS)
                        .index(index)
                        .at(field::NAME),
                    Invalid::Duplicate,
                )
            });
        attributes.chain(groups).collect()
    }
}
