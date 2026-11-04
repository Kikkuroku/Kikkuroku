use kc_core::user_profile::ValidatorRegistry;
use std::collections::BTreeSet;

use kc_core::user_profile::{Access, AttributeChanges, ProfileContext, ProfileTarget, UserProfile};
use kc_model::validation::{Refusals, Refused, Validated, validated};
use kc_model::vocabulary::attribute;
use kc_model::{
    Alias, Attributes, ClientId, ComponentId, EntityKind, FieldPath, Invalid, Realm, Secret,
    SecretHash, Timestamp, User, UserEmail, UserId, UserOrigin,
};
use kc_storage::TenantTransaction;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::yes;
use crate::error::FieldErrorRepresentation;
use crate::violation::Refusal;
use crate::vocabulary::field;

/// A user, without credentials. Username, e-mail, names and `attributes` are the user's
/// profile and are validated against the realm's user profile in the admin context.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UserRepresentation {
    /// Read-only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<UserId>,
    /// Unset: unchanged. Follows the e-mail in realms using e-mails as usernames.
    #[serde(default)]
    pub username: Option<String>,
    /// Unset: cleared, as are `first_name` and `last_name`.
    #[serde(default)]
    pub email: Option<String>,
    /// Only together with `email`.
    #[serde(default)]
    pub email_verified: bool,
    #[serde(default)]
    pub first_name: Option<String>,
    #[serde(default)]
    pub last_name: Option<String>,
    #[serde(default = "yes")]
    pub enabled: bool,
    /// Attributes to set; attributes left out keep their values, an empty list clears one.
    #[serde(default)]
    pub attributes: Attributes,
    /// Aliases of enabled required actions of the realm.
    #[serde(default)]
    pub required_actions: BTreeSet<Alias>,
    /// Read-only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<UserOriginRepresentation>,
    /// Read-only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<Timestamp>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(
    tag = "type",
    rename_all = "snake_case",
    deny_unknown_fields,
    rename_all_fields = "camelCase"
)]
pub enum UserOriginRepresentation {
    Local,
    /// Imported from a user federation provider, where its id is `external_id`.
    Federated {
        component: ComponentId,
        external_id: String,
    },
    /// The service account of a client.
    ServiceAccount {
        client: ClientId,
    },
}

/// A new password for a user.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PasswordReset {
    pub password: Secret,
    /// The user must change the password at the next login.
    #[serde(default)]
    pub temporary: bool,
}

/// A password hashed elsewhere, e.g. by the system the user comes from.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PasswordHashImport {
    /// In PHC string format.
    pub hash: SecretHash,
    /// The user must change the password at the next login.
    #[serde(default)]
    pub temporary: bool,
}

/// A password to check against the policy.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PasswordCheck {
    pub password: Secret,
}

/// The rules a checked password breaks; empty when it is acceptable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct PasswordVerdict {
    pub violations: Vec<FieldErrorRepresentation>,
}

/// A number of matching entities.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct Count {
    pub count: u64,
}

impl UserRepresentation {
    /// `user` as administrators of `realm` see it: attributes the admin context may not see,
    /// in the profile or outside it, are left out.
    pub fn of(user: &User, realm: &Realm) -> Self {
        let profile = UserProfile::for_realm(realm, ProfileContext::Admin);
        let target = ProfileTarget::Existing(user);
        let shown: BTreeSet<String> = profile
            .attributes(target)
            .into_iter()
            .chain(profile.unmanaged(target))
            .filter(|attribute| attribute.access.is_visible())
            .map(|attribute| attribute.name().to_owned())
            .collect();
        Self {
            attributes: user
                .attributes
                .iter()
                .filter(|(name, _)| shown.contains(*name))
                .map(|(name, values)| (name.clone(), values.clone()))
                .collect(),
            ..Self::unfiltered(user)
        }
    }

    fn unfiltered(user: &User) -> Self {
        Self {
            id: Some(user.id),
            username: Some(user.username.to_string()),
            email: user.email_address().map(ToString::to_string),
            email_verified: user.email.as_ref().is_some_and(|email| email.verified),
            first_name: user.first_name.clone(),
            last_name: user.last_name.clone(),
            enabled: user.enabled,
            attributes: user.attributes.clone(),
            required_actions: user.required_actions.clone(),
            origin: Some(match &user.origin {
                UserOrigin::Local => UserOriginRepresentation::Local,
                UserOrigin::Federated(link) => UserOriginRepresentation::Federated {
                    component: link.provider,
                    external_id: link.external_id.clone(),
                },
                UserOrigin::ServiceAccount(client) => {
                    UserOriginRepresentation::ServiceAccount { client: *client }
                }
            }),
            created_at: Some(user.created_at),
        }
    }
}

impl UserRepresentation {
    /// The profile changes this representation submits.
    pub fn changes(&self) -> AttributeChanges {
        let single = |value: &Option<String>| value.iter().cloned().collect::<Vec<_>>();
        let identity = self
            .username
            .iter()
            .map(|username| (attribute::USERNAME.to_owned(), vec![username.clone()]));
        identity
            .chain([
                (attribute::EMAIL.to_owned(), single(&self.email)),
                (attribute::FIRST_NAME.to_owned(), single(&self.first_name)),
                (attribute::LAST_NAME.to_owned(), single(&self.last_name)),
            ])
            .chain(self.attributes.clone())
            .collect()
    }

    /// `validators` with the verdicts of their awaited ones on what [`Self::apply`] checks of
    /// `target`; `apply` refuses values they did not check.
    pub async fn checked(
        &self,
        tx: &dyn TenantTransaction,
        target: ProfileTarget<'_>,
        realm: &Realm,
        (validators, locked): (&ValidatorRegistry, &BTreeSet<String>),
    ) -> ValidatorRegistry {
        if !validators.awaits_any() {
            return validators.clone();
        }
        let profile = UserProfile::for_realm(realm, ProfileContext::Admin)
            .with_validators(validators)
            .with_locked(locked);
        Box::pin(profile.checked(tx, target, &self.changes())).await
    }

    /// `target` with this representation applied: the profile is validated in the admin
    /// context, with the `locked` attributes read-only, required actions against the aliases of
    /// the realm's enabled ones. Uniqueness is left to storage.
    pub fn apply(
        self,
        target: ProfileTarget<'_>,
        realm: &Realm,
        actions: &BTreeSet<Alias>,
        (validators, locked): (&ValidatorRegistry, &BTreeSet<String>),
    ) -> Validated<User> {
        let profile = UserProfile::for_realm(realm, ProfileContext::Admin)
            .with_validators(validators)
            .with_locked(locked)
            .validate(target, &self.changes())
            .map_err(|errors| errors.iter().map(profile_error).collect::<Refusals>());
        let own_errors: Refusals = (self.email_verified && self.email.is_none())
            .then(|| Refused::new(field::EMAIL_VERIFIED, Refusal::NoEmail))
            .into_iter()
            .chain(
                self.required_actions
                    .iter()
                    .filter(|action| !actions.contains(*action))
                    .map(|action| {
                        Refused::new(
                            field::REQUIRED_ACTIONS,
                            Invalid::Unknown {
                                kind: EntityKind::RequiredAction,
                            },
                        )
                        .with_parameters([action.to_string()])
                    }),
            )
            .collect();
        match profile {
            Ok(update) => {
                let user = update.into_user();
                validated(
                    User {
                        email: user.email.map(|email| UserEmail {
                            verified: self.email_verified,
                            ..email
                        }),
                        enabled: self.enabled,
                        required_actions: self.required_actions,
                        ..user
                    },
                    own_errors,
                )
            }
            Err(errors) => Err(errors.into_iter().chain(own_errors).collect()),
        }
    }
}

/// A user profile error at the JSON path of its attribute.
/// `error` at the representation field of its attribute.
pub fn profile_error(error: &kc_core::user_profile::FieldError) -> Refused {
    let path = match error.attribute() {
        attribute::USERNAME => FieldPath::member(field::USERNAME),
        attribute::EMAIL => FieldPath::member(field::EMAIL),
        attribute::FIRST_NAME => FieldPath::member(field::FIRST_NAME),
        attribute::LAST_NAME => FieldPath::member(field::LAST_NAME),
        other => FieldPath::member(field::ATTRIBUTES).at(other),
    };
    Refused::new(path, error.clone())
}

#[cfg(test)]
mod tests {
    use chrono::Utc;
    use kc_core::user_profile::NewUser;
    use kc_model::realm::{EmailUsage, LoginSettings, UnmanagedAttributes, UserProfileConfig};
    use kc_model::{RealmId, TenantContext, TenantId};
    use serde_json::json;

    use super::*;

    fn realm(email: EmailUsage) -> Realm {
        let realm = Realm::new(
            RealmId::generate(),
            TenantContext::new(TenantId::generate()),
            "main".parse().unwrap(),
        );
        Realm {
            login: LoginSettings {
                email,
                ..realm.login.clone()
            },
            ..realm
        }
    }

    fn new_user(realm: &Realm) -> ProfileTarget<'static> {
        ProfileTarget::New(NewUser {
            id: UserId::generate(),
            realm: realm.context(),
            created_at: Utc::now(),
        })
    }

    fn representation(json: serde_json::Value) -> UserRepresentation {
        serde_json::from_value(json).unwrap()
    }

    fn fields(result: Validated<User>) -> Vec<String> {
        result
            .unwrap_err()
            .into_iter()
            .map(|e| e.at().to_string())
            .collect()
    }

    #[test]
    fn the_profile_validates_identity_and_names() {
        let realm = realm(EmailUsage::default());
        let invalid = representation(json!({
            "username": "x",
            "email": "nope",
            "emailVerified": true,
            "requiredActions": ["fly"],
        }));
        assert_eq!(
            fields(invalid.apply(
                new_user(&realm),
                &realm,
                &BTreeSet::new(),
                (&ValidatorRegistry::new(), &BTreeSet::new())
            )),
            ["username", "email", "requiredActions"]
        );
        let missing = representation(json!({"firstName": "Jane"}));
        let errors = missing
            .apply(
                new_user(&realm),
                &realm,
                &BTreeSet::new(),
                (&ValidatorRegistry::new(), &BTreeSet::new()),
            )
            .unwrap_err();
        assert_eq!(errors[0].at().to_string(), "username");
        assert_ne!(errors[0].text(), "");
    }

    #[test]
    fn verified_emails_need_an_email() {
        let realm = realm(EmailUsage::default());
        let unverifiable = representation(json!({"username": "jane", "emailVerified": true}));
        assert_eq!(
            fields(unverifiable.apply(
                new_user(&realm),
                &realm,
                &BTreeSet::new(),
                (&ValidatorRegistry::new(), &BTreeSet::new())
            )),
            ["emailVerified"]
        );
        let verified = representation(
            json!({"username": "jane", "email": "Jane@Example.com", "emailVerified": true}),
        )
        .apply(
            new_user(&realm),
            &realm,
            &BTreeSet::new(),
            (&ValidatorRegistry::new(), &BTreeSet::new()),
        )
        .unwrap();
        assert_eq!(
            verified.email,
            Some(UserEmail {
                address: "jane@example.com".parse().unwrap(),
                verified: true
            })
        );
    }

    #[test]
    fn usernames_follow_emails_where_emails_are_usernames() {
        let realm = realm(EmailUsage::AsUsername);
        let user = representation(json!({"email": "jane@example.com"}))
            .apply(
                new_user(&realm),
                &realm,
                &BTreeSet::new(),
                (&ValidatorRegistry::new(), &BTreeSet::new()),
            )
            .unwrap();
        assert_eq!(user.username, "jane@example.com");
        let other = representation(json!({"username": "jane", "email": "jane@example.com"}));
        assert_eq!(
            fields(other.apply(
                new_user(&realm),
                &realm,
                &BTreeSet::new(),
                (&ValidatorRegistry::new(), &BTreeSet::new())
            )),
            ["username"]
        );
    }

    #[test]
    fn unmanaged_attributes_follow_the_realm_policy() {
        let strict = realm(EmailUsage::default());
        let with_attribute =
            representation(json!({"username": "jane", "attributes": {"department": ["it"]}}));
        assert_eq!(
            fields(with_attribute.clone().apply(
                new_user(&strict),
                &strict,
                &BTreeSet::new(),
                (&ValidatorRegistry::new(), &BTreeSet::new())
            )),
            ["attributes.department"]
        );
        let lenient = Realm {
            user_profile: UserProfileConfig {
                unmanaged_attributes: UnmanagedAttributes::AdminEdit,
                ..UserProfileConfig::default()
            },
            ..strict
        };
        let user = with_attribute
            .apply(
                new_user(&lenient),
                &lenient,
                &BTreeSet::new(),
                (&ValidatorRegistry::new(), &BTreeSet::new()),
            )
            .unwrap();
        assert_eq!(user.attribute("department"), Some("it"));
    }

    #[test]
    fn round_trips_through_the_representation() {
        let realm = realm(EmailUsage::default());
        let user = User::new(
            UserId::generate(),
            realm.context(),
            "jane".parse().unwrap(),
            Utc::now(),
        )
        .with_email("jane@example.com".parse().unwrap(), true)
        .with_name("Jane", "Doe");
        let representation = UserRepresentation::of(&user, &realm);
        assert_eq!(representation.origin, Some(UserOriginRepresentation::Local));
        assert_eq!(
            representation
                .apply(
                    ProfileTarget::Existing(&user),
                    &realm,
                    &BTreeSet::new(),
                    (&ValidatorRegistry::new(), &BTreeSet::new()),
                )
                .unwrap(),
            user
        );
    }
}

/// The user's profile as administrators see it: which attributes exist and what they may do
/// with each. Read-only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ProfileMetadataRepresentation {
    /// In display order; hidden attributes are left out.
    pub attributes: Vec<AttributeMetadataRepresentation>,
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

impl ProfileMetadataRepresentation {
    /// What an administrator may do with `user`'s profile in `realm`, the `locked` attributes
    /// read-only.
    pub fn of(realm: &Realm, user: &User, locked: &BTreeSet<String>) -> Self {
        Self {
            attributes: UserProfile::for_realm(realm, ProfileContext::Admin)
                .with_locked(locked)
                .attributes(ProfileTarget::Existing(user))
                .into_iter()
                .filter_map(|attribute| {
                    let access = match attribute.access {
                        Access::Hidden => None,
                        Access::ReadOnly => Some(AttributeAccessRepresentation::ReadOnly),
                        Access::Optional => Some(AttributeAccessRepresentation::Optional),
                        Access::Required => Some(AttributeAccessRepresentation::Required),
                    }?;
                    let definition = attribute.definition;
                    Some(AttributeMetadataRepresentation {
                        name: definition.name.to_string(),
                        display_name: definition.display_name.clone(),
                        group: definition.group.clone(),
                        multivalued: definition.multivalued,
                        access,
                    })
                })
                .collect(),
        }
    }
}
