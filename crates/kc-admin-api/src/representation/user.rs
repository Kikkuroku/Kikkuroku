use std::collections::BTreeSet;

use kc_model::realm::EmailUsage;
use kc_model::{
    Alias, Attributes, ClientId, ComponentId, Email, Realm, Secret, Timestamp, User, UserEmail,
    UserId, UserOrigin, Username,
};
use serde::{Deserialize, Serialize};

use super::yes;
use crate::error::{FieldError, FieldErrors, validated};
use crate::vocabulary::field;

const NO_EMAIL: &str = "requires an email";
const NOT_THE_EMAIL: &str = "must be the email in this realm";
const SERVICE_ACCOUNT_RENAMED: &str = "service accounts keep their username";
const UNKNOWN_ACTION: &str = "unknown or disabled required action";

/// A user, without credentials.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UserRepresentation {
    /// Read-only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<UserId>,
    /// Must be the email in realms that use emails as usernames.
    pub username: Username,
    #[serde(default)]
    pub email: Option<Email>,
    /// Only together with `email`.
    #[serde(default)]
    pub email_verified: bool,
    #[serde(default)]
    pub first_name: Option<String>,
    #[serde(default)]
    pub last_name: Option<String>,
    #[serde(default = "yes")]
    pub enabled: bool,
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum UserOriginRepresentation {
    Local,
    /// Imported from a user storage component.
    Federated {
        component: ComponentId,
    },
    /// The service account of a client.
    ServiceAccount {
        client: ClientId,
    },
}

/// A new password for a user.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PasswordReset {
    pub password: Secret,
    /// The user must change the password at the next login.
    #[serde(default)]
    pub temporary: bool,
}

/// A number of matching entities.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Count {
    pub count: u64,
}

impl From<&User> for UserRepresentation {
    fn from(user: &User) -> Self {
        Self {
            id: Some(user.id),
            username: user.username.clone(),
            email: user.email.as_ref().map(|email| email.address.clone()),
            email_verified: user.email.as_ref().is_some_and(|email| email.verified),
            first_name: user.first_name.clone(),
            last_name: user.last_name.clone(),
            enabled: user.enabled,
            attributes: user.attributes.clone(),
            required_actions: user.required_actions.clone(),
            origin: Some(match user.origin {
                UserOrigin::Local => UserOriginRepresentation::Local,
                UserOrigin::Federated(component) => {
                    UserOriginRepresentation::Federated { component }
                }
                UserOrigin::ServiceAccount(client) => {
                    UserOriginRepresentation::ServiceAccount { client }
                }
            }),
            created_at: Some(user.created_at),
        }
    }
}

impl UserRepresentation {
    /// `base` with this representation applied, checked against the realm's e-mail usage and
    /// the aliases of its enabled required actions.
    #[expect(
        clippy::needless_pass_by_value,
        reason = "consumes its base like every representation; the fields kept happen to be Copy"
    )]
    pub fn apply(
        self,
        base: User,
        realm: &Realm,
        actions: &BTreeSet<Alias>,
    ) -> Result<User, FieldErrors> {
        let email_errors = match (&self.email, self.email_verified, realm.login.email) {
            (None, true, _) => Some(FieldError::new(field::EMAIL_VERIFIED, NO_EMAIL)),
            (email, _, EmailUsage::AsUsername)
                if email.as_ref().map(Email::as_str) != Some(self.username.as_str()) =>
            {
                Some(FieldError::new(field::USERNAME, NOT_THE_EMAIL))
            }
            _ => None,
        };
        let renamed = (base.is_service_account() && self.username != base.username)
            .then(|| FieldError::new(field::USERNAME, SERVICE_ACCOUNT_RENAMED));
        let unknown_actions = self
            .required_actions
            .iter()
            .filter(|action| !actions.contains(*action))
            .map(|action| {
                FieldError::new(
                    field::REQUIRED_ACTIONS,
                    format!("{UNKNOWN_ACTION}: {action}"),
                )
            });
        let errors: FieldErrors = email_errors
            .into_iter()
            .chain(renamed)
            .chain(unknown_actions)
            .collect();
        validated(
            User {
                username: self.username,
                email: self.email.map(|address| UserEmail {
                    address,
                    verified: self.email_verified,
                }),
                first_name: self.first_name,
                last_name: self.last_name,
                enabled: self.enabled,
                attributes: self.attributes,
                required_actions: self.required_actions,
                ..base
            },
            errors,
        )
    }
}

#[cfg(test)]
mod tests {
    use chrono::Utc;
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
            login: kc_model::realm::LoginSettings {
                email,
                ..realm.login.clone()
            },
            ..realm
        }
    }

    fn user(realm: &Realm) -> User {
        User::new(
            UserId::generate(),
            realm.context(),
            "jane".parse().unwrap(),
            Utc::now(),
        )
    }

    fn fields(result: Result<User, FieldErrors>) -> Vec<String> {
        result.unwrap_err().into_iter().map(|e| e.field).collect()
    }

    #[test]
    fn emails_are_checked_against_the_realm() {
        let shared = realm(EmailUsage::Shared);
        let verified_without_email: UserRepresentation =
            serde_json::from_value(json!({"username": "jane", "email_verified": true})).unwrap();
        assert_eq!(
            fields(verified_without_email.apply(user(&shared), &shared, &BTreeSet::new())),
            ["email_verified"]
        );
        let as_username = realm(EmailUsage::AsUsername);
        let other: UserRepresentation =
            serde_json::from_value(json!({"username": "jane", "email": "jane@example.com"}))
                .unwrap();
        assert_eq!(
            fields(other.apply(user(&as_username), &as_username, &BTreeSet::new())),
            ["username"]
        );
        let matching: UserRepresentation = serde_json::from_value(
            json!({"username": "jane@example.com", "email": "Jane@Example.com", "email_verified": true}),
        )
        .unwrap();
        let applied = matching
            .apply(user(&as_username), &as_username, &BTreeSet::new())
            .unwrap();
        assert_eq!(applied.email.unwrap().address, "jane@example.com");
    }

    #[test]
    fn required_actions_must_be_known() {
        let realm = realm(EmailUsage::default());
        let known = BTreeSet::from(["verify-email".parse().unwrap()]);
        let representation: UserRepresentation = serde_json::from_value(
            json!({"username": "jane", "required_actions": ["verify-email", "fly"]}),
        )
        .unwrap();
        assert_eq!(
            fields(representation.apply(user(&realm), &realm, &known)),
            ["required_actions"]
        );
    }

    #[test]
    fn round_trips_through_the_representation() {
        let realm = realm(EmailUsage::default());
        let user = user(&realm)
            .with_email("jane@example.com".parse().unwrap(), true)
            .with_name("Jane", "Doe");
        let representation = UserRepresentation::from(&user);
        assert_eq!(representation.origin, Some(UserOriginRepresentation::Local));
        assert_eq!(
            representation
                .apply(user.clone(), &realm, &BTreeSet::new())
                .unwrap(),
            user
        );
    }
}
