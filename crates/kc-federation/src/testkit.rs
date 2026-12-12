//! An in-memory kind of federation provider for tests.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::string_slice,
    reason = "test support fails the test by panicking"
)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use kc_model::vocabulary::attribute;
use kc_model::{
    AdminRoleMapping, Component, FederationEditMode, FederationSync, LdapAttribute, LdapBind,
    LdapConnection, LdapDn, LdapFederation, LdapScope, LdapUrl, LdapUsers, NewUsers, StatusChecks,
    Timestamp, User,
};

use crate::error::{FederationError, FederationErrorKind, FederationResult};
use crate::provider::{
    FederatedUser, FederationProvider, GrantChange, GrantRef, Lookup, PasswordCheck,
    ProviderSettings, UserFederation,
};

/// Starts the ids of the users a fake provider creates.
pub const CREATED_PREFIX: &str = "created-";

/// The URL of the directory [`settings`] point at, which nothing answers.
pub const DIRECTORY: &str = "ldap://directory.invalid";

/// The settings of fake providers configured by other components than LDAP ones.
const OTHER_SETTINGS: ProviderSettings = ProviderSettings {
    enabled: true,
    priority: 0,
    edit_mode: FederationEditMode::ReadOnly,
    trust_email: false,
    admin_roles: AdminRoleMapping::Refused,
    sync: FederationSync {
        full_every: None,
        changed_every: None,
    },
    new_users: NewUsers::Realm,
    status: StatusChecks {
        recheck: StatusChecks::DEFAULT_RECHECK,
        grace: StatusChecks::DEFAULT_GRACE,
    },
};

/// A kind of federation provider whose providers all have the same users and passwords; LDAP
/// components keep their settings, others make enabled read-only providers. It reads no
/// mappers. The providers named as unavailable fail every call as unreachable; listing the
/// users of those named as stalling never ends.
#[derive(Debug, Clone, Default)]
pub struct FakeFederation {
    users: Vec<(FederatedUser, String)>,
    /// What the right passwords of users get in place of [`PasswordCheck::Valid`], by external
    /// id.
    answers: BTreeMap<String, PasswordCheck>,
    /// The roles and groups it takes changes of, as a mapper translating them back would.
    translated: Vec<GrantRef>,
    unavailable: BTreeSet<String>,
    stalling: BTreeSet<String>,
    writes: Arc<Mutex<Vec<FakeWrite>>>,
}

/// What a fake provider was asked to write; clones share them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FakeWrite {
    Profile {
        external_id: String,
        user: Box<User>,
    },
    Password {
        external_id: String,
        password: String,
    },
    Created {
        external_id: String,
        username: String,
    },
    Deleted {
        external_id: String,
    },
    Grant {
        external_id: String,
        change: GrantChange,
    },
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

    /// `self` answering the right password of the user `external_id` with `check`.
    #[must_use]
    pub fn answering(self, external_id: impl Into<String>, check: PasswordCheck) -> Self {
        Self {
            answers: self
                .answers
                .into_iter()
                .chain([(external_id.into(), check)])
                .collect(),
            ..self
        }
    }

    /// `self` taking the changes of `grant`, named as the realm names it to providers: roles by
    /// name, groups by path.
    #[must_use]
    pub fn with_translated(self, grant: GrantRef) -> Self {
        Self {
            translated: self.translated.into_iter().chain([grant]).collect(),
            ..self
        }
    }

    /// `self` with the users of the provider called `provider` never listed.
    #[must_use]
    pub fn stalling(self, provider: impl Into<String>) -> Self {
        Self {
            stalling: self.stalling.into_iter().chain([provider.into()]).collect(),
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

    /// The writes asked of this fake and its clones, in order.
    ///
    /// # Panics
    ///
    /// When a test holding the writes panicked.
    pub fn writes(&self) -> Vec<FakeWrite> {
        self.writes.lock().expect("the writes are readable").clone()
    }

    fn written_down(&self, write: FakeWrite) {
        self.writes
            .lock()
            .expect("the writes are writable")
            .push(write);
    }

    fn reachable(
        &self,
        provider: FederationProvider<'_>,
    ) -> FederationResult<&[(FederatedUser, String)]> {
        if self.unavailable.contains(&provider.component.name) {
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
        provider: FederationProvider<'_>,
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
    fn settings(&self, component: &Component) -> Option<ProviderSettings> {
        Some(
            component
                .config
                .ldap_federation()
                .map_or(OTHER_SETTINGS, ProviderSettings::from),
        )
    }

    async fn find(
        &self,
        provider: FederationProvider<'_>,
        lookup: Lookup<'_>,
    ) -> FederationResult<Option<FederatedUser>> {
        Ok(self
            .reachable(provider)?
            .iter()
            .map(|(user, _)| user)
            .find(|user| match lookup {
                Lookup::Username(username) => &user.username == username,
                Lookup::Email(email) => user
                    .attributes
                    .get(attribute::EMAIL)
                    .and_then(|values| values.first())
                    .is_some_and(|value| value.eq_ignore_ascii_case(email.as_str())),
            })
            .cloned())
    }

    async fn get(
        &self,
        provider: FederationProvider<'_>,
        external_id: &str,
    ) -> FederationResult<Option<FederatedUser>> {
        Ok(self
            .entry(provider, external_id)?
            .map(|(user, _)| user.clone()))
    }

    async fn authenticate(
        &self,
        provider: FederationProvider<'_>,
        external_id: &str,
        password: &str,
    ) -> FederationResult<PasswordCheck> {
        let right = self
            .entry(provider, external_id)?
            .is_some_and(|(_, known)| known == password);
        Ok(if right {
            self.answers
                .get(external_id)
                .copied()
                .unwrap_or(PasswordCheck::Valid)
        } else {
            PasswordCheck::Invalid
        })
    }

    async fn check(&self, provider: FederationProvider<'_>) -> FederationResult<()> {
        self.reachable(provider).map(|_| ())
    }

    /// The attributes its users have.
    fn managed(&self, _provider: FederationProvider<'_>) -> FederationResult<BTreeSet<String>> {
        Ok(self
            .users
            .iter()
            .flat_map(|(user, _)| user.attributes.keys().cloned())
            .collect())
    }

    /// Every attribute it manages.
    fn written(&self, provider: FederationProvider<'_>) -> FederationResult<BTreeSet<String>> {
        self.managed(provider)
    }

    async fn update(
        &self,
        provider: FederationProvider<'_>,
        external_id: &str,
        user: &User,
    ) -> FederationResult<()> {
        self.reachable(provider)?;
        self.written_down(FakeWrite::Profile {
            external_id: external_id.to_owned(),
            user: Box::new(user.clone()),
        });
        Ok(())
    }

    async fn set_password(
        &self,
        provider: FederationProvider<'_>,
        external_id: &str,
        password: &str,
    ) -> FederationResult<()> {
        self.reachable(provider)?;
        self.written_down(FakeWrite::Password {
            external_id: external_id.to_owned(),
            password: password.to_owned(),
        });
        Ok(())
    }

    /// Creates `created-<username>`.
    async fn create(
        &self,
        provider: FederationProvider<'_>,
        user: &User,
    ) -> FederationResult<String> {
        self.reachable(provider)?;
        let external_id = [CREATED_PREFIX, user.username.as_str()].concat();
        self.written_down(FakeWrite::Created {
            external_id: external_id.clone(),
            username: user.username.to_string(),
        });
        Ok(external_id)
    }

    async fn delete(
        &self,
        provider: FederationProvider<'_>,
        external_id: &str,
    ) -> FederationResult<()> {
        self.reachable(provider)?;
        self.written_down(FakeWrite::Deleted {
            external_id: external_id.to_owned(),
        });
        Ok(())
    }

    /// Every user, whatever `changed_since` says.
    async fn users(
        &self,
        provider: FederationProvider<'_>,
        _changed_since: Option<Timestamp>,
    ) -> FederationResult<Vec<FederatedUser>> {
        if self.stalling.contains(&provider.component.name) {
            std::future::pending::<()>().await;
        }
        Ok(self
            .reachable(provider)?
            .iter()
            .map(|(user, _)| user.clone())
            .collect())
    }

    async fn write_grant(
        &self,
        provider: FederationProvider<'_>,
        external_id: &str,
        change: &GrantChange,
    ) -> FederationResult<bool> {
        self.reachable(provider)?;
        let taken = self.translated.contains(change.grant());
        if taken {
            self.written_down(FakeWrite::Grant {
                external_id: external_id.to_owned(),
                change: change.clone(),
            });
        }
        Ok(taken)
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
