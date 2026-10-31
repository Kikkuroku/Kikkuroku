//! An in-memory kind of federation provider for tests.

use std::collections::BTreeSet;

use async_trait::async_trait;
use kc_model::{
    Component, LdapAttribute, LdapBind, LdapConnection, LdapDn, LdapFederation, LdapScope, LdapUrl,
    LdapUsers,
};

use crate::error::{FederationError, FederationErrorKind, FederationResult};
use crate::provider::{FederatedUser, Lookup, UserFederation};

/// The URL of the directory [`settings`] point at, which nothing answers.
pub const DIRECTORY: &str = "ldap://directory.invalid";

/// A kind of federation provider whose providers all have the same users and passwords. The
/// providers named as unavailable fail every call as unreachable.
#[derive(Debug, Clone, Default)]
pub struct FakeFederation {
    users: Vec<(FederatedUser, String)>,
    unavailable: BTreeSet<String>,
}

impl FakeFederation {
    /// `self` with `user` and their `password`, in place of a user with the same external id.
    #[must_use]
    pub fn with_user(self, user: FederatedUser, password: impl Into<String>) -> Self {
        let users = self
            .users
            .into_iter()
            .filter(|(known, _)| known.external_id != user.external_id)
            .collect::<Vec<_>>();
        Self {
            users: users.into_iter().chain([(user, password.into())]).collect(),
            ..self
        }
    }

    /// `self` with the provider called `provider` unreachable.
    #[must_use]
    pub fn unavailable(self, provider: impl Into<String>) -> Self {
        Self {
            unavailable: self
                .unavailable
                .into_iter()
                .chain([provider.into()])
                .collect(),
            ..self
        }
    }

    fn reachable(&self, provider: &Component) -> FederationResult<&[(FederatedUser, String)]> {
        if self.unavailable.contains(&provider.name) {
            Err(FederationError::new(
                FederationErrorKind::Unavailable,
                "the fake directory is unavailable",
            ))
        } else {
            Ok(&self.users)
        }
    }

    fn entry(
        &self,
        provider: &Component,
        external_id: &str,
    ) -> FederationResult<Option<&(FederatedUser, String)>> {
        Ok(self
            .reachable(provider)?
            .iter()
            .find(|(user, _)| user.external_id == external_id))
    }
}

#[async_trait]
impl UserFederation for FakeFederation {
    async fn find(
        &self,
        provider: &Component,
        lookup: Lookup<'_>,
    ) -> FederationResult<Option<FederatedUser>> {
        Ok(self
            .reachable(provider)?
            .iter()
            .map(|(user, _)| user)
            .find(|user| match lookup {
                Lookup::Username(username) => &user.username == username,
                Lookup::Email(email) => user.email.as_ref() == Some(email),
            })
            .cloned())
    }

    async fn get(
        &self,
        provider: &Component,
        external_id: &str,
    ) -> FederationResult<Option<FederatedUser>> {
        Ok(self
            .entry(provider, external_id)?
            .map(|(user, _)| user.clone()))
    }

    async fn authenticate(
        &self,
        provider: &Component,
        external_id: &str,
        password: &str,
    ) -> FederationResult<bool> {
        Ok(self
            .entry(provider, external_id)?
            .is_some_and(|(_, known)| known == password))
    }

    async fn check(&self, provider: &Component) -> FederationResult<()> {
        self.reachable(provider).map(|_| ())
    }
}

/// The settings of an enabled, read-only LDAP provider of [`DIRECTORY`].
#[must_use]
#[expect(clippy::missing_panics_doc, reason = "the values are valid")]
pub fn settings() -> LdapFederation {
    let attribute = |name: &str| LdapAttribute::parse(name).expect("a valid attribute");
    LdapFederation::new(
        LdapConnection::new(
            vec![LdapUrl::parse(DIRECTORY).expect("a valid URL")],
            LdapBind::Anonymous,
        ),
        LdapUsers {
            dn: LdapDn::parse("ou=people,dc=example,dc=org").expect("a valid DN"),
            scope: LdapScope::OneLevel,
            object_classes: vec![attribute("inetOrgPerson")],
            filter: None,
            username_attribute: attribute("uid"),
            rdn_attribute: attribute("uid"),
            uuid_attribute: attribute("entryUUID"),
        },
    )
}
