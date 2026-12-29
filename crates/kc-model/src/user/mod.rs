mod consent;
mod federated_identity;

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

pub use self::consent::UserConsent;
pub use self::federated_identity::FederatedIdentity;
use crate::context::{RealmContext, impl_realm_scoped};
use crate::ids::{ClientId, ComponentId, RealmId, TenantId, UserId};
use crate::names::{Alias, Email, Username};
use crate::{Attributes, Timestamp};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct User {
    pub id: UserId,
    pub tenant_id: TenantId,
    pub realm_id: RealmId,
    pub username: Username,
    pub email: Option<UserEmail>,
    pub first_name: Option<String>,
    pub last_name: Option<String>,
    pub enabled: bool,
    pub origin: UserOrigin,
    pub attributes: Attributes,
    pub required_actions: BTreeSet<Alias>,
    pub revoked_before: Option<Timestamp>,
    pub created_at: Timestamp,
}

impl User {
    #[must_use]
    pub fn new(id: UserId, realm: RealmContext, username: Username, created_at: Timestamp) -> Self {
        Self {
            id,
            tenant_id: realm.tenant_id(),
            realm_id: realm.realm_id(),
            username,
            email: None,
            first_name: None,
            last_name: None,
            enabled: true,
            origin: UserOrigin::Local,
            attributes: Attributes::new(),
            required_actions: BTreeSet::new(),
            revoked_before: None,
            created_at,
        }
    }

    #[must_use]
    pub fn with_email(self, address: Email, verified: bool) -> Self {
        Self {
            email: Some(UserEmail { address, verified }),
            ..self
        }
    }

    #[must_use]
    pub fn with_name(self, first_name: impl Into<String>, last_name: impl Into<String>) -> Self {
        Self {
            first_name: Some(first_name.into()),
            last_name: Some(last_name.into()),
            ..self
        }
    }

    #[must_use]
    pub fn with_origin(self, origin: UserOrigin) -> Self {
        Self { origin, ..self }
    }

    #[must_use]
    pub fn with_attribute(
        self,
        name: impl Into<String>,
        values: impl IntoIterator<Item = String>,
    ) -> Self {
        let attributes = self
            .attributes
            .into_iter()
            .chain([(name.into(), values.into_iter().collect())])
            .collect();
        Self { attributes, ..self }
    }

    #[must_use]
    pub fn with_required_action(self, action: Alias) -> Self {
        let required_actions = self.required_actions.into_iter().chain([action]).collect();
        Self {
            required_actions,
            ..self
        }
    }

    pub fn email_address(&self) -> Option<&Email> {
        self.email.as_ref().map(|email| &email.address)
    }

    pub fn attribute(&self, name: &str) -> Option<&str> {
        self.attributes.get(name)?.first().map(String::as_str)
    }

    pub const fn is_service_account(&self) -> bool {
        matches!(self.origin, UserOrigin::ServiceAccount(_))
    }
}

impl_realm_scoped!(User => User);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserEmail {
    pub address: Email,
    pub verified: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UserOrigin {
    #[default]
    Local,
    /// Imported from a user federation provider; deleted together with it.
    Federated(FederationLink),
    /// The service account of a client; deleted together with it.
    ServiceAccount(ClientId),
}

/// Where an imported user comes from: the federation provider and the user's id there.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct FederationLink {
    pub provider: ComponentId,
    /// The provider's stable id of the user, such as an LDAP entry's UUID.
    pub external_id: String,
}

/// What made a role grant or group membership of a user, and may take it away again; grants
/// made otherwise have no owner.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum GrantOwner {
    /// The mappers of the identity provider with this alias.
    IdentityProvider { alias: Alias },
    /// The mappers of this user federation provider.
    Federation { provider: ComponentId },
}

#[cfg(test)]
mod tests {
    use crate::Timestamp;

    use super::*;
    use crate::context::TenantContext;

    #[test]
    fn builders_compose() {
        let realm = TenantContext::new(TenantId::generate()).realm(RealmId::generate());
        let user = User::new(
            UserId::generate(),
            realm,
            Username::parse("alice").unwrap(),
            Timestamp::now(),
        )
        .with_email(Email::parse("alice@example.com").unwrap(), true)
        .with_attribute("department", ["it".to_owned(), "ops".to_owned()]);
        assert_eq!(
            user.email_address().map(Email::as_str),
            Some("alice@example.com")
        );
        assert_eq!(user.attribute("department"), Some("it"));
        assert_eq!(user.attribute("missing"), None);
        assert!(!user.is_service_account());
    }
}
