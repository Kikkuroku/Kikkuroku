use std::collections::BTreeSet;

use async_trait::async_trait;
use kc_model::{
    AdminRoleMapping, Attributes, ClientIdentifier, Component, Email, FederationEditMode,
    FederationSync, GroupId, LdapFederation, NewUsers, RoleId, StatusChecks, Timestamp, User,
    Username,
};

use crate::error::{FederationError, FederationErrorKind, FederationResult};

/// A user as a federation provider has them, read through the provider's mappers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FederatedUser {
    /// The provider's stable id of the user.
    pub external_id: String,
    pub username: Username,
    /// The values of the user attributes the provider sets, by name; an empty list clears
    /// one. `email`, `firstName` and `lastName` set the user's e-mail and names.
    pub attributes: Attributes,
    /// The roles the provider grants the user, in place of those it granted before.
    pub roles: BTreeSet<RoleRef>,
    /// The groups the provider makes the user a member of, in place of those it did before.
    pub groups: BTreeSet<GroupRef>,
    /// Whether the user is enabled, when the provider says.
    pub enabled: Option<bool>,
    /// Whether the user has to change their password at the next sign-in, when the provider
    /// says.
    pub password_change: Option<bool>,
}

/// What a provider says of a password presented for one of its users.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PasswordCheck {
    Valid,
    Invalid,
    /// The password is right but has to be changed before it signs the user in again:
    /// expired, or reset to be changed at the next sign-in.
    Expired,
    /// The password is right but the provider disabled the account.
    Disabled,
}

/// A change the realm makes to the roles or groups of a provider's user.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum GrantChange {
    Grant(GrantRef),
    Revoke(GrantRef),
}

impl GrantChange {
    pub fn grant(&self) -> &GrantRef {
        match self {
            Self::Grant(grant) | Self::Revoke(grant) => grant,
        }
    }
}

/// A role or a group of the realm.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum GrantRef {
    Role(RoleRef),
    Group(GroupRef),
}

/// A role a provider grants: by id, or by name among the realm's or a client's roles.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum RoleRef {
    Id(RoleId),
    Realm(String),
    Client {
        client: ClientIdentifier,
        role: String,
    },
}

impl From<RoleId> for RoleRef {
    fn from(id: RoleId) -> Self {
        Self::Id(id)
    }
}

/// A group a provider makes the user a member of: by id, or by path (`/parent/child`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum GroupRef {
    Id(GroupId),
    Path(String),
}

impl From<GroupId> for GroupRef {
    fn from(id: GroupId) -> Self {
        Self::Id(id)
    }
}

impl FederatedUser {
    #[must_use]
    pub fn new(external_id: impl Into<String>, username: Username) -> Self {
        Self {
            external_id: external_id.into(),
            username,
            attributes: Attributes::new(),
            roles: BTreeSet::new(),
            groups: BTreeSet::new(),
            enabled: None,
            password_change: None,
        }
    }

    #[must_use]
    pub fn with_enabled(self, enabled: bool) -> Self {
        Self {
            enabled: Some(enabled),
            ..self
        }
    }

    #[must_use]
    pub fn with_password_change(self, password_change: bool) -> Self {
        Self {
            password_change: Some(password_change),
            ..self
        }
    }

    /// `self` setting the user attribute `name` to `values`, in place of earlier values.
    #[must_use]
    pub fn with_attribute(self, name: impl Into<String>, values: Vec<String>) -> Self {
        Self {
            attributes: self
                .attributes
                .into_iter()
                .chain([(name.into(), values)])
                .collect(),
            ..self
        }
    }

    #[must_use]
    pub fn with_role(self, role: impl Into<RoleRef>) -> Self {
        Self {
            roles: self.roles.into_iter().chain([role.into()]).collect(),
            ..self
        }
    }

    #[must_use]
    pub fn with_group(self, group: impl Into<GroupRef>) -> Self {
        Self {
            groups: self.groups.into_iter().chain([group.into()]).collect(),
            ..self
        }
    }
}

/// What a login names a user by.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lookup<'a> {
    Username(&'a Username),
    Email(&'a Email),
}

/// One provider as its kind sees it: the component configuring it and those of its mappers.
#[derive(Debug, Clone, Copy)]
pub struct FederationProvider<'a> {
    pub component: &'a Component,
    pub mappers: &'a [Component],
}

/// What a realm needs to know of any federation provider, whatever its kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProviderSettings {
    pub enabled: bool,
    /// Providers are asked in ascending priority.
    pub priority: i32,
    pub edit_mode: FederationEditMode,
    /// E-mail addresses read from the provider count as verified.
    pub trust_email: bool,
    /// Whether the provider may grant the realm's admin roles.
    pub admin_roles: AdminRoleMapping,
    pub sync: FederationSync,
    pub new_users: NewUsers,
    pub status: StatusChecks,
}

impl From<&LdapFederation> for ProviderSettings {
    fn from(federation: &LdapFederation) -> Self {
        Self {
            enabled: federation.enabled,
            priority: federation.priority,
            edit_mode: federation.edit_mode,
            trust_email: federation.trust_email,
            admin_roles: federation.admin_roles,
            sync: federation.sync,
            new_users: federation.new_users,
            status: federation.status,
        }
    }
}

/// One kind of federation provider (Keycloak's user storage providers), operating on one
/// provider of the kind at a time.
#[async_trait]
pub trait UserFederation: Send + Sync {
    /// The settings of the provider `component` configures; none when they are not this
    /// kind's, and the provider is left out.
    fn settings(&self, component: &Component) -> Option<ProviderSettings>;

    /// The user `lookup` names at `provider`, if it has one.
    async fn find(
        &self,
        provider: FederationProvider<'_>,
        lookup: Lookup<'_>,
    ) -> FederationResult<Option<FederatedUser>>;

    /// The user `provider` has under `external_id`, if it still has one.
    async fn get(
        &self,
        provider: FederationProvider<'_>,
        external_id: &str,
    ) -> FederationResult<Option<FederatedUser>>;

    /// What `provider` says of `password` for its user `external_id`; invalid for a user it
    /// does not have.
    async fn authenticate(
        &self,
        provider: FederationProvider<'_>,
        external_id: &str,
        password: &str,
    ) -> FederationResult<PasswordCheck>;

    /// Whether `provider` can be reached with its settings.
    async fn check(&self, provider: FederationProvider<'_>) -> FederationResult<()>;

    /// The user attributes `provider` sets on its users, besides the username.
    fn managed(&self, provider: FederationProvider<'_>) -> FederationResult<BTreeSet<String>>;

    /// The user attributes `provider` writes back to its users' entries, among those it
    /// manages; none for providers that do not write.
    fn written(&self, provider: FederationProvider<'_>) -> FederationResult<BTreeSet<String>> {
        let _ = provider;
        Ok(BTreeSet::new())
    }

    /// Writes the attributes `provider` writes back of `user` to its user `external_id`.
    async fn update(
        &self,
        provider: FederationProvider<'_>,
        external_id: &str,
        user: &User,
    ) -> FederationResult<()> {
        let _ = (provider, external_id, user);
        Err(FederationError::new(
            FederationErrorKind::Misconfigured,
            "the provider writes no users",
        ))
    }

    /// Makes `password` the password of `provider`'s user `external_id`.
    async fn set_password(
        &self,
        provider: FederationProvider<'_>,
        external_id: &str,
        password: &str,
    ) -> FederationResult<()> {
        let _ = (provider, external_id, password);
        Err(FederationError::new(
            FederationErrorKind::Misconfigured,
            "the provider writes no passwords",
        ))
    }

    /// Creates an entry for `user` at `provider`; the user's id there.
    async fn create(
        &self,
        provider: FederationProvider<'_>,
        user: &User,
    ) -> FederationResult<String> {
        let _ = (provider, user);
        Err(FederationError::new(
            FederationErrorKind::Misconfigured,
            "the provider creates no users",
        ))
    }

    /// Deletes `provider`'s user `external_id`; nothing when it has none.
    async fn delete(
        &self,
        provider: FederationProvider<'_>,
        external_id: &str,
    ) -> FederationResult<()> {
        let _ = (provider, external_id);
        Err(FederationError::new(
            FederationErrorKind::Misconfigured,
            "the provider deletes no users",
        ))
    }

    /// Makes `change` to the roles or groups of `provider`'s user `external_id` where a mapper
    /// translates them back; whether one did, the provider then holding the grant.
    async fn write_grant(
        &self,
        provider: FederationProvider<'_>,
        external_id: &str,
        change: &GrantChange,
    ) -> FederationResult<bool> {
        let _ = (provider, external_id, change);
        Ok(false)
    }

    /// Every user `provider` has; with `changed_since`, those it changed since then.
    async fn users(
        &self,
        provider: FederationProvider<'_>,
        changed_since: Option<Timestamp>,
    ) -> FederationResult<Vec<FederatedUser>>;
}
