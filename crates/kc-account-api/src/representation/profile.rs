use std::collections::BTreeMap;

use kc_core::{Access, AttributeChanges, ProfileAttribute, ProfileTarget, UserProfile};
use kc_model::{User, UserId};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// The user's account as they see it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct AccountRepresentation {
    pub id: UserId,
    /// The values of the profile attributes the user may see, by name.
    pub attributes: BTreeMap<String, Vec<String>>,
    pub email_verified: bool,
    /// What the user may do with each attribute, in display order.
    pub metadata: Vec<AttributeMetadataRepresentation>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct AttributeMetadataRepresentation {
    pub name: String,
    pub display_name: Option<String>,
    pub group: Option<String>,
    pub multivalued: bool,
    pub access: AttributeAccessRepresentation,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AttributeAccessRepresentation {
    ReadOnly,
    Optional,
    Required,
}

/// The profile as it shall be: every attribute the user may edit with its values. Attributes
/// left out are cleared, except read-only ones, which may be left out or sent unchanged.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProfileRepresentation {
    pub attributes: BTreeMap<String, Vec<String>>,
}

impl AccountRepresentation {
    /// `user`'s account as `profile` shows it.
    pub(crate) fn of(profile: &UserProfile<'_>, user: &User) -> Self {
        let target = ProfileTarget::Existing(user);
        let current = profile.current_values(target);
        let visible: Vec<(ProfileAttribute<'_>, AttributeAccessRepresentation)> = profile
            .attributes(target)
            .into_iter()
            .filter_map(|attribute| access(attribute.access).map(|access| (attribute, access)))
            .collect();
        Self {
            id: user.id,
            attributes: visible
                .iter()
                .map(|(attribute, _)| {
                    let name = attribute.name();
                    (
                        name.to_owned(),
                        current
                            .get(name)
                            .map(<[String]>::to_vec)
                            .unwrap_or_default(),
                    )
                })
                .collect(),
            email_verified: user.email.as_ref().is_some_and(|email| email.verified),
            metadata: visible
                .into_iter()
                .map(|(attribute, access)| {
                    let definition = attribute.definition;
                    AttributeMetadataRepresentation {
                        name: definition.name.to_string(),
                        display_name: definition.display_name.clone(),
                        group: definition.group.clone(),
                        multivalued: definition.multivalued,
                        access,
                    }
                })
                .collect(),
        }
    }
}

impl ProfileRepresentation {
    /// The changes to `user`'s profile: the attributes the user may edit take the submitted
    /// values or none, read-only ones keep theirs unless submitted, and attributes outside the
    /// profile are passed on for the profile to refuse.
    pub(crate) fn changes(self, profile: &UserProfile<'_>, user: &User) -> AttributeChanges {
        let target = ProfileTarget::Existing(user);
        let current = profile.current_values(target);
        let profiled: Vec<ProfileAttribute<'_>> = profile
            .attributes(target)
            .into_iter()
            .filter(|attribute| attribute.access != Access::Hidden)
            .collect();
        let submitted = &self.attributes;
        let kept = |attribute: &ProfileAttribute<'_>| match attribute.access {
            Access::ReadOnly => current
                .get(attribute.name())
                .map(<[String]>::to_vec)
                .unwrap_or_default(),
            Access::Hidden | Access::Optional | Access::Required => Vec::new(),
        };
        let unprofiled = self
            .attributes
            .iter()
            .filter(|(name, _)| !profiled.iter().any(|attribute| attribute.name() == *name))
            .map(|(name, values)| (name.clone(), values.clone()));
        profiled
            .iter()
            .map(|attribute| {
                let values = submitted
                    .get(attribute.name())
                    .cloned()
                    .unwrap_or_else(|| kept(attribute));
                (attribute.name().to_owned(), values)
            })
            .chain(unprofiled)
            .collect()
    }
}

fn access(access: Access) -> Option<AttributeAccessRepresentation> {
    match access {
        Access::Hidden => None,
        Access::ReadOnly => Some(AttributeAccessRepresentation::ReadOnly),
        Access::Optional => Some(AttributeAccessRepresentation::Optional),
        Access::Required => Some(AttributeAccessRepresentation::Required),
    }
}
