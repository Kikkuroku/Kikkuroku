use std::collections::BTreeSet;

use kc_model::vocabulary::attribute;
use kc_model::{AttributeName, Attributes, Email, GroupId, RoleId, User};
use serde::{Deserialize, Serialize};

use crate::identity::BrokeredIdentity;

/// What a brokered user's account gets: profile fields, attributes, roles and groups.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MappedUser {
    pub username: Option<String>,
    pub email: Option<Email>,
    pub email_verified: bool,
    pub first_name: Option<String>,
    pub last_name: Option<String>,
    /// Attributes set by mappers; they replace the account's values.
    pub attributes: Attributes,
    pub granted: BTreeSet<RoleId>,
    /// Roles whose mapper no longer applies; synchronizing logins take them away.
    pub revoked: BTreeSet<RoleId>,
    #[serde(default)]
    pub joined: BTreeSet<GroupId>,
    /// Groups whose mapper no longer applies; synchronizing logins leave them.
    #[serde(default)]
    pub left: BTreeSet<GroupId>,
}

impl MappedUser {
    /// The identity's profile; its e-mail counts as verified only when `trust_email`.
    pub fn from_identity(identity: &BrokeredIdentity, trust_email: bool) -> Self {
        Self {
            username: identity.username.clone(),
            email: identity.email.clone(),
            email_verified: trust_email && identity.email_verified,
            first_name: identity.first_name.clone(),
            last_name: identity.last_name.clone(),
            ..Self::default()
        }
    }

    /// The profile `user` has now.
    pub fn from_user(user: &User) -> Self {
        Self {
            username: Some(user.username.to_string()),
            email: user.email_address().cloned(),
            email_verified: user.email.as_ref().is_some_and(|email| email.verified),
            first_name: user.first_name.clone(),
            last_name: user.last_name.clone(),
            ..Self::default()
        }
    }

    /// The values of the attribute `name`, the profile attributes included.
    pub fn values(&self, name: &str) -> Vec<String> {
        let field = |value: Option<&String>| value.cloned().into_iter().collect();
        match name {
            attribute::USERNAME => field(self.username.as_ref()),
            attribute::EMAIL => self
                .email
                .iter()
                .map(|email| email.as_str().to_owned())
                .collect(),
            attribute::FIRST_NAME => field(self.first_name.as_ref()),
            attribute::LAST_NAME => field(self.last_name.as_ref()),
            _ => self.attributes.get(name).cloned().unwrap_or_default(),
        }
    }

    /// `name` set to `values`. The profile attributes set the profile fields; a changed
    /// e-mail is unverified.
    #[must_use]
    pub fn with_attribute(self, name: &AttributeName, values: Vec<String>) -> Self {
        let first = values.first().cloned();
        match name.as_str() {
            attribute::USERNAME => Self {
                username: first,
                ..self
            },
            attribute::EMAIL => {
                let email = first.and_then(|email| Email::parse(&email).ok());
                Self {
                    email_verified: self.email_verified && email == self.email,
                    email,
                    ..self
                }
            }
            attribute::FIRST_NAME => Self {
                first_name: first,
                ..self
            },
            attribute::LAST_NAME => Self {
                last_name: first,
                ..self
            },
            _ => Self {
                attributes: self
                    .attributes
                    .into_iter()
                    .chain([(name.to_string(), values)])
                    .collect(),
                ..self
            },
        }
    }

    #[must_use]
    pub fn with_role(self, role: RoleId) -> Self {
        Self {
            granted: self.granted.into_iter().chain([role]).collect(),
            revoked: self.revoked.into_iter().filter(|r| *r != role).collect(),
            ..self
        }
    }

    /// Takes `role` away unless another mapper grants it.
    #[must_use]
    pub fn without_role(self, role: RoleId) -> Self {
        if self.granted.contains(&role) {
            self
        } else {
            Self {
                revoked: self.revoked.into_iter().chain([role]).collect(),
                ..self
            }
        }
    }

    #[must_use]
    pub fn with_group(self, group: GroupId) -> Self {
        Self {
            joined: self.joined.into_iter().chain([group]).collect(),
            left: self.left.into_iter().filter(|g| *g != group).collect(),
            ..self
        }
    }

    /// Leaves `group` unless another mapper joins it.
    #[must_use]
    pub fn without_group(self, group: GroupId) -> Self {
        if self.joined.contains(&group) {
            self
        } else {
            Self {
                left: self.left.into_iter().chain([group]).collect(),
                ..self
            }
        }
    }
}
