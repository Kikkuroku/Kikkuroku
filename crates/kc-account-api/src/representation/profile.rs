use std::collections::BTreeMap;

use kc_core::user_profile::offered_options;
use kc_core::{Access, AttributeChanges, ProfileAttribute, ProfileTarget, UserProfile};
use kc_model::realm::{AttributeDefinition, InputKind};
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
    /// The groups of the attributes in `metadata`, in the profile's order.
    pub groups: Vec<AttributeGroupRepresentation>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct AttributeMetadataRepresentation {
    pub name: String,
    pub display_name: Option<String>,
    pub group: Option<String>,
    pub multivalued: bool,
    pub access: AttributeAccessRepresentation,
    /// How to ask for the value.
    pub input: InputRepresentation,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct InputRepresentation {
    pub kind: InputKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub placeholder: Option<String>,
    /// Shown above the input.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub helper_text_before: Option<String>,
    /// Shown below the input.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub helper_text_after: Option<String>,
    /// The values to choose from, when `kind` offers options.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub options: Vec<OptionRepresentation>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct OptionRepresentation {
    pub value: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct AttributeGroupRepresentation {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_header: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_description: Option<String>,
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
        let visible: Vec<(ProfileAttribute<'_>, AttributeAccessRepresentation)> =
            shown(profile, user)
                .into_iter()
                .filter_map(|attribute| access(attribute.access).map(|access| (attribute, access)))
                .collect();
        Self {
            id: user.id,
            attributes: visible
                .iter()
                .map(|(attribute, _)| {
                    let name = attribute.name();
                    (name.to_owned(), values_of(&current, user, name))
                })
                .collect(),
            email_verified: user.email.as_ref().is_some_and(|email| email.verified),
            groups: groups(profile, &visible),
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
                        input: InputRepresentation::of(&definition),
                    }
                })
                .collect(),
        }
    }
}

/// The groups `visible` attributes belong to, each once, in the order of the attributes.
fn groups(
    profile: &UserProfile<'_>,
    visible: &[(ProfileAttribute<'_>, AttributeAccessRepresentation)],
) -> Vec<AttributeGroupRepresentation> {
    visible
        .iter()
        .filter_map(|(attribute, _)| attribute.definition.group.as_deref())
        .fold(Vec::new(), |names: Vec<&str>, name| {
            if names.contains(&name) {
                names
            } else {
                names.into_iter().chain([name]).collect()
            }
        })
        .into_iter()
        .filter_map(|name| profile.group(name))
        .map(|group| AttributeGroupRepresentation {
            name: group.name.clone(),
            display_header: group.display_header.clone(),
            display_description: group.display_description.clone(),
        })
        .collect()
}

impl InputRepresentation {
    /// How to ask for `definition`'s value.
    fn of(definition: &AttributeDefinition) -> Self {
        let hints = &definition.input;
        Self {
            kind: hints.kind,
            placeholder: hints.placeholder.clone(),
            helper_text_before: hints.helper_text_before.clone(),
            helper_text_after: hints.helper_text_after.clone(),
            options: offered_options(definition)
                .into_iter()
                .map(|(value, label)| OptionRepresentation {
                    value: value.to_owned(),
                    label: label.map(str::to_owned),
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
        let profiled: Vec<ProfileAttribute<'_>> = shown(profile, user)
            .into_iter()
            .filter(|attribute| attribute.access != Access::Hidden)
            .collect();
        let submitted = &self.attributes;
        let kept = |attribute: &ProfileAttribute<'_>| match attribute.access {
            Access::ReadOnly => values_of(&current, user, attribute.name()),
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

/// The attributes of the profile and those outside it the account context may see.
fn shown<'a>(profile: &UserProfile<'a>, user: &User) -> Vec<ProfileAttribute<'a>> {
    let target = ProfileTarget::Existing(user);
    profile
        .attributes(target)
        .into_iter()
        .chain(profile.unmanaged(target))
        .collect()
}

/// The values of `name`: those of the profile, else those the user has outside it.
fn values_of(current: &AttributeChanges, user: &User, name: &str) -> Vec<String> {
    current
        .get(name)
        .map(<[String]>::to_vec)
        .or_else(|| user.attributes.get(name).cloned())
        .unwrap_or_default()
}

fn access(access: Access) -> Option<AttributeAccessRepresentation> {
    match access {
        Access::Hidden => None,
        Access::ReadOnly => Some(AttributeAccessRepresentation::ReadOnly),
        Access::Optional => Some(AttributeAccessRepresentation::Optional),
        Access::Required => Some(AttributeAccessRepresentation::Required),
    }
}

#[cfg(test)]
mod tests {
    use kc_core::ProfileContext;
    use kc_model::realm::{
        AttributeGroup, InputHints, UnmanagedAttributes, UserProfileConfig, Validation,
    };
    use kc_model::{Realm, RealmId, StringMap, TenantContext, TenantId};

    use super::*;

    const SHIRT: &str = "shirt";
    const SHIRT_DISPLAY: &str = "Shirt size";
    const CLOTHING: &str = "clothing";
    const CLOTHING_HEADER: &str = "Clothing";
    const SMALL: &str = "s";
    const SMALL_LABEL: &str = "Small";
    const LARGE: &str = "l";
    const USERNAME: &str = "jane";
    const REALM: &str = "main";

    #[test]
    fn metadata_carries_inputs_and_the_groups_in_use() {
        let realm = Realm::new(
            RealmId::generate(),
            TenantContext::new(TenantId::generate()),
            REALM.parse().unwrap(),
        );
        let shirt = AttributeDefinition {
            group: Some(CLOTHING.to_owned()),
            input: InputHints {
                kind: InputKind::Select,
                option_labels: [(SMALL.to_owned(), SMALL_LABEL.to_owned())].into(),
                ..InputHints::default()
            },
            ..AttributeDefinition::new(SHIRT, SHIRT_DISPLAY).validated_by([Validation::Options(
                vec![SMALL.to_owned(), LARGE.to_owned()],
            )])
        };
        let config = UserProfileConfig {
            attributes: realm
                .user_profile
                .attributes
                .iter()
                .cloned()
                .chain([shirt])
                .collect(),
            groups: realm
                .user_profile
                .groups
                .iter()
                .cloned()
                .chain([AttributeGroup {
                    name: CLOTHING.to_owned(),
                    display_header: Some(CLOTHING_HEADER.to_owned()),
                    display_description: None,
                    annotations: StringMap::new(),
                }])
                .collect(),
            ..realm.user_profile.clone()
        };
        let realm = Realm {
            user_profile: config,
            ..realm
        };
        let user = User::new(
            UserId::generate(),
            realm.context(),
            USERNAME.parse().unwrap(),
            kc_model::Timestamp::now(),
        );
        let account = AccountRepresentation::of(
            &UserProfile::for_realm(&realm, ProfileContext::Account),
            &user,
        );

        let shirt = account
            .metadata
            .iter()
            .find(|attribute| attribute.name == SHIRT)
            .unwrap();
        assert_eq!(shirt.input.kind, InputKind::Select);
        assert_eq!(
            shirt.input.options,
            [
                OptionRepresentation {
                    value: SMALL.to_owned(),
                    label: Some(SMALL_LABEL.to_owned()),
                },
                OptionRepresentation {
                    value: LARGE.to_owned(),
                    label: None,
                },
            ]
        );
        assert_eq!(
            account.groups,
            [AttributeGroupRepresentation {
                name: CLOTHING.to_owned(),
                display_header: Some(CLOTHING_HEADER.to_owned()),
                display_description: None,
            }],
            "only the groups attributes use"
        );
    }

    const NICKNAME: &str = "nickname";
    const NICK: &str = "jj";

    fn realm_with(policy: UnmanagedAttributes) -> Realm {
        let realm = Realm::new(
            RealmId::generate(),
            TenantContext::new(TenantId::generate()),
            REALM.parse().unwrap(),
        );
        Realm {
            user_profile: UserProfileConfig {
                unmanaged_attributes: policy,
                ..realm.user_profile.clone()
            },
            ..realm
        }
    }

    #[test]
    fn unmanaged_attributes_show_only_where_the_policy_lets_users_see_them() {
        let enabled = realm_with(UnmanagedAttributes::Enabled);
        let user = User::new(
            UserId::generate(),
            enabled.context(),
            USERNAME.parse().unwrap(),
            kc_model::Timestamp::now(),
        )
        .with_attribute(NICKNAME, [NICK.to_owned()]);
        let profile = UserProfile::for_realm(&enabled, ProfileContext::Account);
        let account = AccountRepresentation::of(&profile, &user);
        assert_eq!(account.attributes[NICKNAME], [NICK]);
        let nickname = account
            .metadata
            .iter()
            .find(|attribute| attribute.name == NICKNAME)
            .unwrap();
        assert!(nickname.multivalued);
        assert_eq!(nickname.access, AttributeAccessRepresentation::Optional);
        let replaced = ProfileRepresentation {
            attributes: account
                .attributes
                .into_iter()
                .filter(|(name, _)| name != NICKNAME)
                .collect(),
        }
        .changes(&profile, &user);
        assert_eq!(
            replaced.get(NICKNAME),
            Some([].as_slice()),
            "left out, it is cleared"
        );

        let admins_only = realm_with(UnmanagedAttributes::AdminEdit);
        let hidden = AccountRepresentation::of(
            &UserProfile::for_realm(&admins_only, ProfileContext::Account),
            &user,
        );
        assert!(!hidden.attributes.contains_key(NICKNAME));
    }
}
