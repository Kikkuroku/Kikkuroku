use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::Arc;

use kc_core::{admin_groups_among, admin_roles_among};
use kc_model::vocabulary::separator::GROUP_PATH;
use kc_model::vocabulary::{attribute, component, required_action};
use kc_model::{
    AdminRoleMapping, Alias, Component, Email, FederationEditMode, FederationLink, GrantOwner,
    GroupId, NewUsers, ProviderId, Realm, RoleContainer, RoleId, RoleName, Timestamp, User,
    UserEmail, UserId, UserOrigin,
};
use kc_storage::{ComponentParent, ComponentQuery, GroupParent, Page, TenantTransaction};

use crate::error::{FederationError, FederationErrorKind, FederationResult};
use crate::provider::{
    FederatedUser, FederationProvider, GrantChange, GrantRef, GroupRef, Lookup, PasswordCheck,
    ProviderSettings, RoleRef, UserFederation,
};

/// What the realm may not change of a federated user itself.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Locked {
    /// User profile attributes, by name.
    pub attributes: BTreeSet<String>,
    pub password: PasswordHandling,
}

/// Where a user's new password goes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum PasswordHandling {
    /// The realm keeps it: local users, and those of unsynced or deleted providers.
    #[default]
    Realm,
    /// The user's provider takes it ([`Federations::write_password`]).
    Provider,
    /// Nowhere: the user's provider is read-only.
    Locked,
}

/// The kinds of federation provider the server knows, by provider id, and what a realm does
/// with their users: looking them up, importing them, refreshing their imported copies and
/// checking their passwords.
#[derive(Clone, Default)]
pub struct Federations {
    kinds: BTreeMap<String, Arc<dyn UserFederation>>,
}

/// A provider of the realm with its mappers and settings.
pub(crate) struct Configured {
    pub(crate) component: Component,
    mappers: Vec<Component>,
    settings: ProviderSettings,
}

impl Configured {
    pub(crate) fn provider(&self) -> FederationProvider<'_> {
        FederationProvider {
            component: &self.component,
            mappers: &self.mappers,
        }
    }
}

impl Federations {
    /// `self` reaching the providers of the kind `provider` through `kind`.
    #[must_use]
    pub fn with(self, provider: impl Into<String>, kind: Arc<dyn UserFederation>) -> Self {
        Self {
            kinds: self
                .kinds
                .into_iter()
                .chain([(provider.into(), kind)])
                .collect(),
        }
    }

    /// The provider ids of the kinds.
    pub fn kinds(&self) -> impl Iterator<Item = &str> {
        self.kinds.keys().map(String::as_str)
    }

    fn kind(&self, component: &Component) -> Option<&dyn UserFederation> {
        self.kinds.get(component.provider()).map(AsRef::as_ref)
    }

    /// The settings of the provider `component` configures, when its kind is installed.
    pub fn settings(&self, component: &Component) -> Option<ProviderSettings> {
        self.known(component).map(|(_, settings)| settings)
    }

    /// The kind and settings of the provider `component` configures, when the kind is
    /// installed and knows the settings.
    pub(crate) fn known(
        &self,
        component: &Component,
    ) -> Option<(&dyn UserFederation, ProviderSettings)> {
        self.kind(component)
            .and_then(|kind| kind.settings(component).map(|settings| (kind, settings)))
    }

    fn installed(&self, component: &Component) -> FederationResult<&dyn UserFederation> {
        self.kind(component).ok_or_else(|| {
            FederationError::new(
                FederationErrorKind::Misconfigured,
                format!("no {} user federation is installed", component.provider()),
            )
        })
    }

    /// The realm's enabled providers of known kinds, in ascending priority.
    async fn providers(
        &self,
        tx: &dyn TenantTransaction,
        realm: &Realm,
    ) -> FederationResult<Vec<Configured>> {
        let provider_type = ProviderId::parse(component::USER_FEDERATION)
            .map_err(|err| FederationError::new(FederationErrorKind::Misconfigured, err))?;
        let query = ComponentQuery {
            provider_type: Some(provider_type),
            ..ComponentQuery::default()
        };
        let mut enabled: Vec<(Component, ProviderSettings)> = tx
            .components()
            .list(realm.context(), &query)
            .await?
            .into_iter()
            .filter_map(|component| {
                self.known(&component)
                    .map(|(_, settings)| (component, settings))
            })
            .filter(|(_, settings)| settings.enabled)
            .collect();
        enabled.sort_by_key(|(_, settings)| settings.priority);
        let mut providers = Vec::with_capacity(enabled.len());
        for (component, settings) in enabled {
            providers.push(configured(tx, realm, component, settings).await?);
        }
        Ok(providers)
    }

    /// The user the first of `lookups` names at the realm's first provider that has one,
    /// imported into the realm, or their imported copy refreshed; none when no provider has
    /// one. Unreachable providers are passed over.
    pub async fn import(
        &self,
        tx: &dyn TenantTransaction,
        realm: &Realm,
        lookups: &[Lookup<'_>],
        now: Timestamp,
    ) -> FederationResult<Option<User>> {
        for provider in self.providers(tx, realm).await? {
            let kind = self.installed(&provider.component)?;
            for lookup in lookups {
                match kind.find(provider.provider(), *lookup).await {
                    Ok(Some(found)) => {
                        return imported(tx, realm, &provider, found, now)
                            .await
                            .map(|(user, _)| Some(user));
                    }
                    Ok(None) => {}
                    Err(err) if err.kind() == FederationErrorKind::Unavailable => {
                        tracing::warn!(provider = %provider.component.name, error = %err, "user federation provider unavailable");
                        break;
                    }
                    Err(err) => return Err(err),
                }
            }
        }
        Ok(None)
    }

    /// `user`, refreshed from the provider they were imported from; local users as they are.
    /// None once the provider no longer has them, after their imported copy is deleted. The
    /// users of disabled providers stay as they are.
    pub async fn refresh(
        &self,
        tx: &dyn TenantTransaction,
        realm: &Realm,
        user: User,
    ) -> FederationResult<Option<User>> {
        let UserOrigin::Federated(link) = &user.origin else {
            return Ok(Some(user));
        };
        let Some(component) = tx.components().get(realm.context(), link.provider).await? else {
            return Ok(Some(user));
        };
        let Some((kind, settings)) = self.known(&component) else {
            return Ok(Some(user));
        };
        if !settings.enabled {
            return Ok(Some(user));
        }
        let provider = configured(tx, realm, component, settings).await?;
        if let Some(found) = kind.get(provider.provider(), &link.external_id).await? {
            updated(tx, realm, &provider, user, found).await.map(Some)
        } else {
            tx.users().delete(realm.context(), user.id).await?;
            Ok(None)
        }
    }

    /// What the imported `user`'s provider says of `password`. None for users the realm checks
    /// itself: local ones, and those of an unsynced provider with a `local_password`. The users
    /// of disabled or deleted providers have no valid password; an expired password is invalid
    /// unless the provider is writable, the realm then letting the user change it there.
    pub async fn authenticate(
        &self,
        tx: &dyn TenantTransaction,
        realm: &Realm,
        user: &User,
        (password, local_password): (&str, bool),
    ) -> FederationResult<Option<PasswordCheck>> {
        let UserOrigin::Federated(link) = &user.origin else {
            return Ok(None);
        };
        let Some(component) = tx.components().get(realm.context(), link.provider).await? else {
            return Ok(Some(PasswordCheck::Invalid));
        };
        let kind = self.installed(&component)?;
        let Some(settings) = kind
            .settings(&component)
            .filter(|settings| settings.enabled)
        else {
            return Ok(Some(PasswordCheck::Invalid));
        };
        if settings.edit_mode == FederationEditMode::Unsynced && local_password {
            return Ok(None);
        }
        let provider = FederationProvider {
            component: &component,
            mappers: &[],
        };
        let check = kind
            .authenticate(provider, &link.external_id, password)
            .await?;
        Ok(Some(match check {
            PasswordCheck::Expired if settings.edit_mode != FederationEditMode::Writable => {
                PasswordCheck::Invalid
            }
            check => check,
        }))
    }

    /// What the realm may not change of `user` itself, their provider owning it, and where
    /// their password goes. A read-only provider owns the username, the attributes its mappers
    /// set and the password; a writable one the username and the attributes it does not write
    /// back, and takes the password; an unsynced one owns nothing. Local users and the users of
    /// deleted providers have nothing locked.
    pub async fn locked(
        &self,
        tx: &dyn TenantTransaction,
        realm: &Realm,
        user: &User,
    ) -> FederationResult<Locked> {
        let UserOrigin::Federated(link) = &user.origin else {
            return Ok(Locked::default());
        };
        let Some(component) = tx.components().get(realm.context(), link.provider).await? else {
            return Ok(Locked::default());
        };
        let Some((kind, settings)) = self.known(&component) else {
            return Ok(Locked::default());
        };
        if settings.edit_mode == FederationEditMode::Unsynced {
            return Ok(Locked::default());
        }
        let provider = configured(tx, realm, component, settings).await?;
        let managed = kind.managed(provider.provider())?;
        let (written, password) = match settings.edit_mode {
            FederationEditMode::Writable => (
                kind.written(provider.provider())?,
                PasswordHandling::Provider,
            ),
            _ => (BTreeSet::new(), PasswordHandling::Locked),
        };
        Ok(Locked {
            attributes: [attribute::USERNAME.to_owned()]
                .into_iter()
                .chain(managed.difference(&written).cloned())
                .collect(),
            password,
        })
    }

    /// Writes the attributes `user`'s provider writes back to their entry there, when the
    /// provider is writable; nothing for other users.
    pub async fn write_profile(
        &self,
        tx: &dyn TenantTransaction,
        realm: &Realm,
        user: &User,
    ) -> FederationResult<()> {
        match self.writable(tx, realm, user).await? {
            Some((kind, provider, external_id)) => {
                kind.update(provider.provider(), &external_id, user).await
            }
            None => Ok(()),
        }
    }

    /// `user`, a user the realm is about to create, with an entry at the first writable
    /// provider taking new users, by priority, and imported from it; as they are when no
    /// provider takes them.
    pub async fn adopt(
        &self,
        tx: &dyn TenantTransaction,
        realm: &Realm,
        user: User,
    ) -> FederationResult<User> {
        let taking = self
            .providers(tx, realm)
            .await?
            .into_iter()
            .find(|provider| {
                provider.settings.edit_mode == FederationEditMode::Writable
                    && provider.settings.new_users == NewUsers::Provider
            });
        let Some(provider) = taking else {
            return Ok(user);
        };
        let kind = self.installed(&provider.component)?;
        let external_id = kind.create(provider.provider(), &user).await?;
        Ok(user.with_origin(UserOrigin::Federated(FederationLink {
            provider: provider.component.id,
            external_id,
        })))
    }

    /// Makes `change` of `user`'s roles or groups at their writable provider when one of its
    /// mappers translates the role or group back: the owner the realm then keeps the grant
    /// under. None when the change stays in the realm: for local users, other providers'
    /// users, roles and groups no mapper translates back, and those that no longer exist.
    pub async fn write_grant(
        &self,
        tx: &dyn TenantTransaction,
        realm: &Realm,
        user: &User,
        change: &GrantChange,
    ) -> FederationResult<Option<GrantOwner>> {
        let Some((kind, provider, external_id)) = self.writable(tx, realm, user).await? else {
            return Ok(None);
        };
        let Some(named) = named(tx, realm, change.grant()).await? else {
            return Ok(None);
        };
        let named = match change {
            GrantChange::Grant(_) => GrantChange::Grant(named),
            GrantChange::Revoke(_) => GrantChange::Revoke(named),
        };
        let written = kind
            .write_grant(provider.provider(), &external_id, &named)
            .await?;
        Ok(written.then_some(GrantOwner::Federation {
            provider: provider.component.id,
        }))
    }

    /// Deletes the entry of `user` at their writable provider; nothing for other users,
    /// whose provider keeps them and would import them again.
    pub async fn delete_user(
        &self,
        tx: &dyn TenantTransaction,
        realm: &Realm,
        user: &User,
    ) -> FederationResult<()> {
        match self.writable(tx, realm, user).await? {
            Some((kind, provider, external_id)) => {
                kind.delete(provider.provider(), &external_id).await
            }
            None => Ok(()),
        }
    }

    /// Makes `password` the password of `user` at their writable provider, then writes their
    /// profile back, e.g. to enable an Active Directory account that waited for a password;
    /// refused for other users, whose password is not the provider's to take. `user` is the
    /// user as the realm stores them once the password is set, their required actions telling
    /// whether the new password is to be changed again.
    pub async fn write_password(
        &self,
        tx: &dyn TenantTransaction,
        realm: &Realm,
        user: &User,
        password: &str,
    ) -> FederationResult<()> {
        let (kind, provider, external_id) =
            self.writable(tx, realm, user).await?.ok_or_else(|| {
                FederationError::new(
                    FederationErrorKind::Misconfigured,
                    "the user's password is not their provider's",
                )
            })?;
        kind.set_password(provider.provider(), &external_id, password)
            .await?;
        kind.update(provider.provider(), &external_id, user).await
    }

    /// The kind, provider and external id of `user` when their provider is enabled and
    /// writable.
    async fn writable(
        &self,
        tx: &dyn TenantTransaction,
        realm: &Realm,
        user: &User,
    ) -> FederationResult<Option<(&dyn UserFederation, Configured, String)>> {
        let UserOrigin::Federated(link) = &user.origin else {
            return Ok(None);
        };
        let Some(component) = tx.components().get(realm.context(), link.provider).await? else {
            return Ok(None);
        };
        let Some((kind, settings)) = self.known(&component) else {
            return Ok(None);
        };
        if !settings.enabled || settings.edit_mode != FederationEditMode::Writable {
            return Ok(None);
        }
        let provider = configured(tx, realm, component, settings).await?;
        Ok(Some((kind, provider, link.external_id.clone())))
    }

    /// Whether the provider `component` configures can be reached with its settings.
    pub async fn check(&self, component: &Component) -> FederationResult<()> {
        self.installed(component)?
            .check(FederationProvider {
                component,
                mappers: &[],
            })
            .await
    }
}

impl fmt::Debug for Federations {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Federations")
            .field("kinds", &self.kinds.keys().collect::<Vec<_>>())
            .finish()
    }
}

/// `component` with its mappers.
pub(crate) async fn configured(
    tx: &dyn TenantTransaction,
    realm: &Realm,
    component: Component,
    settings: ProviderSettings,
) -> FederationResult<Configured> {
    let mappers = tx
        .components()
        .list(
            realm.context(),
            &ComponentQuery {
                parent: ComponentParent::Component(component.id),
                ..ComponentQuery::default()
            },
        )
        .await?;
    Ok(Configured {
        component,
        mappers,
        settings,
    })
}

/// The imported copy of `found`, the user of `provider`: created, or refreshed when the
/// realm has one already; with whether it was created.
pub(crate) async fn imported(
    tx: &dyn TenantTransaction,
    realm: &Realm,
    provider: &Configured,
    found: FederatedUser,
    now: Timestamp,
) -> FederationResult<(User, bool)> {
    let link = FederationLink {
        provider: provider.component.id,
        external_id: found.external_id.clone(),
    };
    if let Some(user) = tx.users().get_federated(realm.context(), &link).await? {
        updated(tx, realm, provider, user, found)
            .await
            .map(|user| (user, false))
    } else {
        let user = User::new(
            UserId::generate(),
            realm.context(),
            found.username.clone(),
            now,
        )
        .with_origin(UserOrigin::Federated(link));
        let user = tx
            .users()
            .create(profiled(user, provider.settings, &found))
            .await?;
        granted(tx, realm, provider, &user, &found).await?;
        Ok((user, true))
    }
}

/// `user` with the profile and grants of `found`, stored when the profile changed. The users
/// of an unsynced provider keep their own profile, only their enabled state follows.
async fn updated(
    tx: &dyn TenantTransaction,
    realm: &Realm,
    provider: &Configured,
    user: User,
    found: FederatedUser,
) -> FederationResult<User> {
    let refreshed = match provider.settings.edit_mode {
        FederationEditMode::Unsynced => User {
            enabled: found.enabled.unwrap_or(user.enabled),
            ..user.clone()
        },
        _ => profiled(user.clone(), provider.settings, &found),
    };
    let user = if refreshed == user {
        user
    } else {
        tx.users().update(refreshed).await?
    };
    granted(tx, realm, provider, &user, &found).await?;
    Ok(user)
}

/// `grant` with its role by name and its group by path; none when it no longer exists.
async fn named(
    tx: &dyn TenantTransaction,
    realm: &Realm,
    grant: &GrantRef,
) -> FederationResult<Option<GrantRef>> {
    let context = realm.context();
    match grant {
        GrantRef::Role(RoleRef::Id(id)) => {
            let Some(role) = tx.roles().get(context, *id).await? else {
                return Ok(None);
            };
            let named = match role.container {
                RoleContainer::Realm => Some(RoleRef::Realm(role.name.to_string())),
                RoleContainer::Client(client) => {
                    tx.clients()
                        .get(context, client)
                        .await?
                        .map(|client| RoleRef::Client {
                            client: client.client_id,
                            role: role.name.to_string(),
                        })
                }
            };
            Ok(named.map(GrantRef::Role))
        }
        GrantRef::Group(GroupRef::Id(id)) => Ok(tx
            .groups()
            .path(context, *id)
            .await?
            .map(|path| GrantRef::Group(GroupRef::Path(path)))),
        named => Ok(Some(named.clone())),
    }
}

/// Makes the roles and groups `provider` grants `user` those of `found` that exist.
async fn granted(
    tx: &dyn TenantTransaction,
    realm: &Realm,
    provider: &Configured,
    user: &User,
    found: &FederatedUser,
) -> FederationResult<()> {
    let context = realm.context();
    let owner = GrantOwner::Federation {
        provider: provider.component.id,
    };
    let roles = resolved_roles(tx, realm, &found.roles).await?;
    let groups = resolved_groups(tx, realm, &found.groups).await?;
    if roles.len() < found.roles.len() || groups.len() < found.groups.len() {
        tracing::warn!(provider = %provider.component.name, "user federation mappers name missing roles or groups");
    }
    let (roles, groups) = match provider.settings.admin_roles {
        AdminRoleMapping::Allowed => (roles, groups),
        AdminRoleMapping::Refused => {
            let admin_roles = admin_roles_among(tx, context, &roles).await?;
            let admin_groups = admin_groups_among(tx, context, &groups).await?;
            if !admin_roles.is_empty() || !admin_groups.is_empty() {
                tracing::warn!(provider = %provider.component.name, "user federation mappers name admin roles, which the provider may not grant");
            }
            (
                roles.difference(&admin_roles).copied().collect(),
                groups.difference(&admin_groups).copied().collect(),
            )
        }
    };
    tx.users()
        .replace_owned_roles(context, user.id, &owner, &roles)
        .await?;
    tx.users()
        .replace_owned_groups(context, user.id, &owner, &groups)
        .await?;
    Ok(())
}

/// The ids of the roles `refs` name that exist.
async fn resolved_roles(
    tx: &dyn TenantTransaction,
    realm: &Realm,
    refs: &BTreeSet<RoleRef>,
) -> FederationResult<BTreeSet<RoleId>> {
    let context = realm.context();
    let ids: BTreeSet<RoleId> = refs
        .iter()
        .filter_map(|role| match role {
            RoleRef::Id(id) => Some(*id),
            _ => None,
        })
        .collect();
    let mut resolved: BTreeSet<RoleId> = tx
        .roles()
        .get_many(context, &ids)
        .await?
        .into_iter()
        .map(|role| role.id)
        .collect();
    for role in refs {
        let named = match role {
            RoleRef::Id(_) => None,
            RoleRef::Realm(name) => role_named(tx, realm, RoleContainer::Realm, name).await?,
            RoleRef::Client { client, role } => {
                match tx.clients().get_by_client_id(context, client).await? {
                    Some(client) => {
                        role_named(tx, realm, RoleContainer::Client(client.id), role).await?
                    }
                    None => None,
                }
            }
        };
        resolved.extend(named);
    }
    Ok(resolved)
}

async fn role_named(
    tx: &dyn TenantTransaction,
    realm: &Realm,
    container: RoleContainer,
    name: &str,
) -> FederationResult<Option<RoleId>> {
    let Ok(name) = RoleName::parse(name) else {
        return Ok(None);
    };
    Ok(tx
        .roles()
        .get_by_name(realm.context(), container, &name)
        .await?
        .map(|role| role.id))
}

/// The ids of the groups `refs` name that exist.
async fn resolved_groups(
    tx: &dyn TenantTransaction,
    realm: &Realm,
    refs: &BTreeSet<GroupRef>,
) -> FederationResult<BTreeSet<GroupId>> {
    let ids: BTreeSet<GroupId> = refs
        .iter()
        .filter_map(|group| match group {
            GroupRef::Id(id) => Some(*id),
            GroupRef::Path(_) => None,
        })
        .collect();
    let mut resolved: BTreeSet<GroupId> = tx
        .groups()
        .get_many(realm.context(), &ids)
        .await?
        .into_iter()
        .map(|group| group.id)
        .collect();
    for group in refs {
        if let GroupRef::Path(path) = group {
            resolved.extend(group_at(tx, realm, path).await?);
        }
    }
    Ok(resolved)
}

/// The realm group at `path`, one name per level from the top.
async fn group_at(
    tx: &dyn TenantTransaction,
    realm: &Realm,
    path: &str,
) -> FederationResult<Option<GroupId>> {
    let mut parent = GroupParent::Realm;
    let mut found = None;
    for name in path.split(GROUP_PATH).filter(|name| !name.is_empty()) {
        let Some(group) = tx
            .groups()
            .list_children(realm.context(), parent, Some(name), Page::ALL)
            .await?
            .into_iter()
            .find(|group| group.name.as_str() == name)
        else {
            return Ok(None);
        };
        parent = GroupParent::Group(group.id);
        found = Some(group.id);
    }
    Ok(found)
}

/// `user` with the username, the attributes, the enabled state and, from a writable provider,
/// the pending password change of `found`.
fn profiled(user: User, settings: ProviderSettings, found: &FederatedUser) -> User {
    let profiled = found.attributes.iter().fold(
        User {
            username: found.username.clone(),
            enabled: found.enabled.unwrap_or(user.enabled),
            ..user
        },
        |user, (name, values)| with_attribute(user, settings, name, values),
    );
    match found.password_change {
        Some(required) if settings.edit_mode == FederationEditMode::Writable => {
            with_update_password(profiled, required)
        }
        _ => profiled,
    }
}

/// `user` asked to change their password at the next sign-in when `required`, and no longer
/// asked otherwise.
fn with_update_password(user: User, required: bool) -> User {
    let required_actions = user
        .required_actions
        .iter()
        .filter(|action| action.as_str() != required_action::UPDATE_PASSWORD)
        .cloned()
        .chain(
            Alias::parse(required_action::UPDATE_PASSWORD)
                .ok()
                .filter(|_| required),
        )
        .collect();
    User {
        required_actions,
        ..user
    }
}

/// `user` with the attribute `name` set to `values`: the e-mail and names go to their
/// fields, taking the first value. See [`verified`] for the e-mail.
fn with_attribute(user: User, settings: ProviderSettings, name: &str, values: &[String]) -> User {
    let first = values.first().filter(|value| !value.is_empty()).cloned();
    match name {
        attribute::EMAIL => {
            let email = first
                .and_then(|value| Email::parse(&value).ok())
                .map(|address| UserEmail {
                    verified: verified(user.email.as_ref(), &address, settings),
                    address,
                });
            User { email, ..user }
        }
        attribute::FIRST_NAME => User {
            first_name: first,
            ..user
        },
        attribute::LAST_NAME => User {
            last_name: first,
            ..user
        },
        _ => {
            let attributes = user
                .attributes
                .iter()
                .filter(|(existing, _)| existing.as_str() != name)
                .map(|(existing, values)| (existing.clone(), values.clone()))
                .chain((!values.is_empty()).then(|| (name.to_owned(), values.to_vec())))
                .collect();
            User { attributes, ..user }
        }
    }
}

/// Whether the provider's `address` counts as verified: as the user's own address was, when
/// it is the same; else when the provider's addresses are trusted. A writable provider's
/// unverified address is the user's own, written there by the realm, so it stays unverified.
fn verified(current: Option<&UserEmail>, address: &Email, settings: ProviderSettings) -> bool {
    match current.filter(|email| email.address == *address) {
        Some(email) if email.verified => true,
        Some(_) if settings.edit_mode == FederationEditMode::Writable => false,
        _ => settings.trust_email,
    }
}
