use std::borrow::Borrow;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Display;

use imbl::{OrdMap, OrdSet};
use kc_model::authz::{AdminPermission, Policy, PolicyOwner};
use kc_model::realm::RealmDefaults;
use kc_model::resource_server::{Resource, ResourcePermission, ResourceScope};
use kc_model::{
    AdminEvent, AdminPermissionId, Alias, AuthenticationFlow, AuthenticationFlowId,
    AuthenticationSession, AuthenticationSessionId, Client, ClientId, ClientInitialAccess,
    ClientInitialAccessId, ClientScope, ClientScopeId, ClientSession, Component, ComponentId,
    Credential, CredentialId, EntityKind, EventId, ExtensionModule, FederatedIdentity, GrantOwner,
    Group, GroupId, IdentityProvider, IdentityProviderId, IdentityProviderMapper,
    IdentityProviderMapperId, ImageOwner, Locale, LocalizedTexts, LoginEvent, LoginFailures,
    ModuleHash, Organization, OrganizationDomain, OrganizationId, OrganizationInvitation,
    OrganizationInvitationId, OrganizationMember, OutgoingEmail, OutgoingEmailId, OutgoingEvent,
    OutgoingEventId, PolicyId, Realm, RealmExtension, RealmExtensionId, RealmId, RealmKey,
    RealmKeyId, RealmScoped, RequiredAction, RequiredActionId, ResourceId, ResourcePermissionId,
    ResourceScopeId, RevokedToken, Role, RoleContainer, RoleId, SingleUseEntry, TenantScoped, User,
    UserConsent, UserId, UserOrigin, UserSession, UserSessionId,
};
use kc_storage::vocabulary::field;
use kc_storage::{StorageError, StorageResult};

use crate::theme_image::ThemeImages;

/// Everything one tenant owns, as persistent maps: cloning is O(1) and every write produces a
/// new value sharing structure with the old one.
#[derive(Debug, Clone, Default)]
pub(crate) struct TenantState {
    pub(crate) realms: OrdMap<RealmId, Realm>,
    pub(crate) clients: OrdMap<ClientId, Client>,
    pub(crate) client_scopes: OrdMap<ClientScopeId, ClientScope>,
    pub(crate) roles: OrdMap<RoleId, Role>,
    pub(crate) groups: OrdMap<GroupId, Group>,
    pub(crate) users: OrdMap<UserId, User>,
    pub(crate) user_roles: OrdSet<(UserId, RoleId)>,
    pub(crate) user_groups: OrdSet<(UserId, GroupId)>,
    /// The owner of a role grant, for grants one owns.
    pub(crate) role_owners: OrdMap<(UserId, RoleId), GrantOwner>,
    /// The owner of a group membership, for memberships one owns.
    pub(crate) membership_owners: OrdMap<(UserId, GroupId), GrantOwner>,
    pub(crate) credentials: OrdMap<CredentialId, Credential>,
    pub(crate) federated_identities: OrdMap<(UserId, Alias), FederatedIdentity>,
    pub(crate) consents: OrdMap<(UserId, ClientId), UserConsent>,
    pub(crate) identity_providers: OrdMap<IdentityProviderId, IdentityProvider>,
    pub(crate) identity_provider_mappers: OrdMap<IdentityProviderMapperId, IdentityProviderMapper>,
    pub(crate) organizations: OrdMap<OrganizationId, Organization>,
    pub(crate) organization_members: OrdMap<(OrganizationId, UserId), OrganizationMember>,
    pub(crate) organization_invitations: OrdMap<OrganizationInvitationId, OrganizationInvitation>,
    pub(crate) flows: OrdMap<AuthenticationFlowId, AuthenticationFlow>,
    pub(crate) required_actions: OrdMap<RequiredActionId, RequiredAction>,
    pub(crate) components: OrdMap<ComponentId, Component>,
    pub(crate) extensions: OrdMap<RealmExtensionId, RealmExtension>,
    pub(crate) extension_modules: OrdMap<(RealmId, ModuleHash), ExtensionModule>,
    pub(crate) client_initial_access: OrdMap<ClientInitialAccessId, ClientInitialAccess>,
    pub(crate) revoked_tokens: OrdMap<(RealmId, String), RevokedToken>,
    pub(crate) localizations: OrdMap<(RealmId, Locale), LocalizedTexts>,
    pub(crate) theme_images: ThemeImages,
    pub(crate) keys: OrdMap<RealmKeyId, RealmKey>,
    pub(crate) user_sessions: OrdMap<UserSessionId, UserSession>,
    pub(crate) client_sessions: OrdMap<(UserSessionId, ClientId), ClientSession>,
    pub(crate) single_use: OrdMap<(RealmId, String), SingleUseEntry>,
    pub(crate) login_failures: OrdMap<UserId, LoginFailures>,
    pub(crate) login_events: OrdMap<EventId, LoginEvent>,
    pub(crate) admin_events: OrdMap<EventId, AdminEvent>,
    pub(crate) authentication_sessions: OrdMap<AuthenticationSessionId, AuthenticationSession>,
    pub(crate) policies: OrdMap<PolicyId, Policy>,
    pub(crate) admin_permissions: OrdMap<AdminPermissionId, AdminPermission>,
    pub(crate) resource_scopes: OrdMap<ResourceScopeId, ResourceScope>,
    pub(crate) resources: OrdMap<ResourceId, Resource>,
    pub(crate) resource_permissions: OrdMap<ResourcePermissionId, ResourcePermission>,
    pub(crate) outgoing_emails: OrdMap<OutgoingEmailId, OutgoingEmail>,
    pub(crate) outgoing_events: OrdMap<OutgoingEventId, OutgoingEvent>,
}

impl TenantState {
    pub(crate) fn require_realm(&self, entity: EntityKind, realm: RealmId) -> StorageResult<()> {
        ensure(self.realms.contains_key(&realm), || {
            StorageError::invalid_reference(entity, EntityKind::Realm, realm)
        })
    }

    pub(crate) fn has_identity_provider(&self, realm: RealmId, alias: &Alias) -> bool {
        self.identity_providers
            .values()
            .any(|provider| provider.realm_id == realm && &provider.alias == alias)
    }

    /// `Ok` when `owner` exists in `realm`.
    pub(crate) fn require_owner(
        &self,
        entity: EntityKind,
        realm: RealmId,
        owner: &GrantOwner,
    ) -> StorageResult<()> {
        match owner {
            GrantOwner::IdentityProvider { alias } => {
                self.require_identity_provider(entity, realm, alias)
            }
            GrantOwner::Federation { provider } => {
                require(&self.components, entity, realm, provider)
            }
        }
    }

    pub(crate) fn require_identity_provider(
        &self,
        entity: EntityKind,
        realm: RealmId,
        alias: &Alias,
    ) -> StorageResult<()> {
        ensure(self.has_identity_provider(realm, alias), || {
            StorageError::invalid_reference(entity, EntityKind::IdentityProvider, alias)
        })
    }

    /// Restores referential integrity after entities were removed: deletes what cannot exist
    /// without them and unlinks the remaining references.
    pub(crate) fn pruned(self) -> Self {
        self.cascaded().unlinked()
    }

    #[expect(
        clippy::too_many_lines,
        reason = "one entry per kind of entity, listed so that new kinds are not missed"
    )]
    fn cascaded(&self) -> Self {
        let live = |realm: RealmId| self.realms.contains_key(&realm);
        let components = closure(
            keep(&self.components, |_, c| live(c.realm_id)),
            |components| {
                keep(components, |_, c| {
                    c.parent_id
                        .is_none_or(|parent| components.contains_key(&parent))
                })
            },
        );
        let clients = keep(&self.clients, |_, c| live(c.realm_id));
        let users = keep(&self.users, |_, u| {
            live(u.realm_id)
                && match &u.origin {
                    UserOrigin::Local => true,
                    UserOrigin::Federated(link) => components.contains_key(&link.provider),
                    UserOrigin::ServiceAccount(client) => clients.contains_key(client),
                }
        });
        let roles = keep(&self.roles, |_, r| {
            live(r.realm_id)
                && match r.container {
                    RoleContainer::Realm => true,
                    RoleContainer::Client(client) => clients.contains_key(&client),
                }
        });
        let organizations = keep(&self.organizations, |_, o| live(o.realm_id));
        let groups = closure(
            keep(&self.groups, |_, g| {
                live(g.realm_id)
                    && g.organization_id
                        .is_none_or(|o| organizations.contains_key(&o))
            }),
            |groups| {
                keep(groups, |_, g| {
                    g.parent_id
                        .is_none_or(|parent| groups.contains_key(&parent))
                })
            },
        );
        let user_sessions = keep(&self.user_sessions, |_, s| users.contains_key(&s.user_id));
        let identity_providers = keep(&self.identity_providers, |_, p| live(p.realm_id));
        let aliases: BTreeSet<(RealmId, &Alias)> = identity_providers
            .values()
            .map(|p| (p.realm_id, &p.alias))
            .collect();
        Self {
            realms: self.realms.clone(),
            client_scopes: keep(&self.client_scopes, |_, s| live(s.realm_id)),
            user_roles: keep_set(&self.user_roles, |(user, role)| {
                users.contains_key(user) && roles.contains_key(role)
            }),
            user_groups: keep_set(&self.user_groups, |(user, group)| {
                users.contains_key(user) && groups.contains_key(group)
            }),
            role_owners: self.role_owners.clone(),
            membership_owners: self.membership_owners.clone(),
            credentials: keep(&self.credentials, |_, c| users.contains_key(&c.user_id)),
            federated_identities: keep(&self.federated_identities, |(user, alias), identity| {
                users.contains_key(user) && aliases.contains(&(identity.realm_id, alias))
            }),
            consents: keep(&self.consents, |(user, client), _| {
                users.contains_key(user) && clients.contains_key(client)
            }),
            identity_provider_mappers: keep(&self.identity_provider_mappers, |_, m| {
                aliases.contains(&(m.realm_id, &m.identity_provider))
            }),
            organization_members: keep(&self.organization_members, |(organization, user), _| {
                organizations.contains_key(organization) && users.contains_key(user)
            }),
            organization_invitations: keep(&self.organization_invitations, |_, i| {
                organizations.contains_key(&i.organization_id)
            }),
            flows: keep(&self.flows, |_, f| live(f.realm_id)),
            required_actions: keep(&self.required_actions, |_, a| live(a.realm_id)),
            client_initial_access: keep(&self.client_initial_access, |_, a| live(a.realm_id)),
            revoked_tokens: keep(&self.revoked_tokens, |(realm, _), _| live(*realm)),
            localizations: keep(&self.localizations, |(realm, _), _| live(*realm)),
            theme_images: keep(&self.theme_images, |(realm, owner, _), _| {
                live(*realm)
                    && match owner {
                        ImageOwner::Realm => true,
                        ImageOwner::Organization(organization) => {
                            organizations.contains_key(organization)
                        }
                    }
            }),
            keys: keep(&self.keys, |_, k| live(k.realm_id)),
            client_sessions: keep(&self.client_sessions, |(user_session, client), _| {
                user_sessions.contains_key(user_session) && clients.contains_key(client)
            }),
            login_failures: keep(&self.login_failures, |user, _| users.contains_key(user)),
            single_use: keep(&self.single_use, |(realm, _), _| live(*realm)),
            login_events: keep(&self.login_events, |_, e| live(e.realm_id)),
            admin_events: keep(&self.admin_events, |_, e| live(e.realm_id)),
            authentication_sessions: keep(&self.authentication_sessions, |_, session| {
                clients.contains_key(&session.client_id)
                    && session.user_id.is_none_or(|user| users.contains_key(&user))
            }),
            policies: keep(&self.policies, |_, p| {
                live(p.realm_id)
                    && match p.owner {
                        PolicyOwner::Realm => true,
                        PolicyOwner::ResourceServer(server) => clients.contains_key(&server),
                    }
            }),
            admin_permissions: keep(&self.admin_permissions, |_, p| live(p.realm_id)),
            resource_scopes: keep(&self.resource_scopes, |_, s| {
                clients.contains_key(&s.server)
            }),
            resources: keep(&self.resources, |_, r| clients.contains_key(&r.server)),
            resource_permissions: keep(&self.resource_permissions, |_, p| {
                clients.contains_key(&p.server)
            }),
            outgoing_emails: keep(&self.outgoing_emails, |_, e| live(e.realm_id)),
            outgoing_events: keep(&self.outgoing_events, |_, e| live(e.realm_id)),
            extension_modules: keep(&self.extension_modules, |(realm, hash), _| {
                live(*realm)
                    && self
                        .extensions
                        .values()
                        .any(|e| e.realm_id == *realm && &e.module == hash)
            }),
            extensions: keep(&self.extensions, |_, e| live(e.realm_id)),
            user_sessions,
            identity_providers,
            components,
            clients,
            users,
            roles,
            organizations,
            groups,
        }
    }

    /// The resources without the scopes deleted since.
    fn resources_unlinked(&self) -> OrdMap<ResourceId, Resource> {
        map_values(&self.resources, |resource| Resource {
            scopes: resource
                .scopes
                .iter()
                .copied()
                .filter(|scope| self.resource_scopes.contains_key(scope))
                .collect(),
            ..resource.clone()
        })
    }

    fn unlinked(self) -> Self {
        let aliases: BTreeSet<(RealmId, &Alias)> = self
            .identity_providers
            .values()
            .map(|p| (p.realm_id, &p.alias))
            .collect();
        let lives = |realm: RealmId, owner: &GrantOwner| match owner {
            GrantOwner::IdentityProvider { alias } => aliases.contains(&(realm, alias)),
            GrantOwner::Federation { provider } => self
                .components
                .get(provider)
                .is_some_and(|component| component.realm_id == realm),
        };
        let has_role = |role: &RoleId| self.roles.contains_key(role);
        let has_scope = |scope: &ClientScopeId| self.client_scopes.contains_key(scope);
        let has_provider =
            |provider: &IdentityProviderId| self.identity_providers.contains_key(provider);
        Self {
            realms: map_values(&self.realms, |realm| Realm {
                defaults: RealmDefaults {
                    role_id: realm.defaults.role_id.filter(has_role),
                    group_ids: realm
                        .defaults
                        .group_ids
                        .iter()
                        .copied()
                        .filter(|g| self.groups.contains_key(g))
                        .collect(),
                    client_scopes: retained(&realm.defaults.client_scopes, has_scope),
                },
                ..realm.clone()
            }),
            clients: map_values(&self.clients, |client| Client {
                client_scopes: retained(&client.client_scopes, has_scope),
                scope_mappings: client
                    .scope_mappings
                    .iter()
                    .copied()
                    .filter(has_role)
                    .collect(),
                ..client.clone()
            }),
            client_scopes: map_values(&self.client_scopes, |scope| ClientScope {
                scope_mappings: scope
                    .scope_mappings
                    .iter()
                    .copied()
                    .filter(has_role)
                    .collect(),
                ..scope.clone()
            }),
            roles: map_values(&self.roles, |role| Role {
                composites: role.composites.iter().copied().filter(has_role).collect(),
                supervises: role.supervises.iter().copied().filter(has_role).collect(),
                ..role.clone()
            }),
            groups: map_values(&self.groups, |group| Group {
                role_mappings: group
                    .role_mappings
                    .iter()
                    .copied()
                    .filter(has_role)
                    .collect(),
                ..group.clone()
            }),
            consents: map_values(&self.consents, |consent| UserConsent {
                scopes: consent.scopes.iter().copied().filter(has_scope).collect(),
                ..consent.clone()
            }),
            organizations: map_values(&self.organizations, |organization| Organization {
                identity_providers: retained(&organization.identity_providers, has_provider),
                domains: organization
                    .domains
                    .iter()
                    .map(|(name, domain)| {
                        let identity_provider = domain.identity_provider.filter(has_provider);
                        (
                            name.clone(),
                            OrganizationDomain {
                                identity_provider,
                                ..domain.clone()
                            },
                        )
                    })
                    .collect(),
                ..organization.clone()
            }),
            resources: self.resources_unlinked(),
            role_owners: live_owners(&self.role_owners, &self.user_roles, &self.users, &lives),
            membership_owners: live_owners(
                &self.membership_owners,
                &self.user_groups,
                &self.users,
                &lives,
            ),
            ..self.clone()
        }
    }
}

pub(crate) fn ensure(condition: bool, error: impl FnOnce() -> StorageError) -> StorageResult<()> {
    condition.then_some(()).ok_or_else(error)
}

pub(crate) fn in_realm<'a, K, V>(map: &'a OrdMap<K, V>, realm: RealmId, id: &K) -> Option<&'a V>
where
    K: Ord + Clone,
    V: RealmScoped + Clone,
{
    map.get(id).filter(|value| value.realm_id() == realm)
}

/// The entity with `id` in `realm`, or `NotFound`.
pub(crate) fn existing<'a, K, V>(
    map: &'a OrdMap<K, V>,
    realm: RealmId,
    id: &K,
) -> StorageResult<&'a V>
where
    K: Ord + Clone + Display,
    V: RealmScoped + Clone,
{
    in_realm(map, realm, id).ok_or_else(|| StorageError::not_found(V::KIND, id))
}

/// `InvalidReference` unless `id` exists in `realm`.
/// The owners of `links` that still exist, where the owning provider still exists in the
/// user's realm.
fn live_owners<K: Ord + Clone>(
    owners: &OrdMap<(UserId, K), GrantOwner>,
    links: &OrdSet<(UserId, K)>,
    users: &OrdMap<UserId, User>,
    lives: &impl Fn(RealmId, &GrantOwner) -> bool,
) -> OrdMap<(UserId, K), GrantOwner> {
    keep(owners, |link, owner| {
        links.contains(link)
            && users
                .get(&link.0)
                .is_some_and(|user| lives(user.realm_id, owner))
    })
}

pub(crate) fn require<K, V>(
    map: &OrdMap<K, V>,
    entity: EntityKind,
    realm: RealmId,
    id: &K,
) -> StorageResult<()>
where
    K: Ord + Clone + Display,
    V: RealmScoped + Clone,
{
    in_realm(map, realm, id)
        .map(|_| ())
        .ok_or_else(|| StorageError::invalid_reference(entity, V::KIND, id))
}

pub(crate) fn require_all<K, V, I>(
    map: &OrdMap<K, V>,
    entity: EntityKind,
    realm: RealmId,
    ids: I,
) -> StorageResult<()>
where
    K: Ord + Clone + Display,
    V: RealmScoped + Clone,
    I: IntoIterator,
    I::Item: Borrow<K>,
{
    ids.into_iter()
        .try_for_each(|id| require(map, entity, realm, id.borrow()))
}

/// `map` with a new entry; `Duplicate` if the id is taken.
pub(crate) fn inserted<K, V>(map: &OrdMap<K, V>, key: K, value: V) -> StorageResult<OrdMap<K, V>>
where
    K: Ord + Clone + Display,
    V: TenantScoped + Clone,
{
    ensure(!map.contains_key(&key), || {
        StorageError::duplicate(V::KIND, field::ID, &key)
    })
    .map(|()| map.update(key, value))
}

pub(crate) fn keep<K, V>(map: &OrdMap<K, V>, predicate: impl Fn(&K, &V) -> bool) -> OrdMap<K, V>
where
    K: Ord + Clone,
    V: Clone,
{
    map.iter()
        .filter(|(k, v)| predicate(k, v))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect()
}

/// `map` without at most `limit` of the entries `gone` picks, and how many those were.
pub(crate) fn purged<K, V>(
    map: &OrdMap<K, V>,
    limit: u64,
    gone: impl Fn(&K, &V) -> bool,
) -> (OrdMap<K, V>, u64)
where
    K: Ord + Clone,
    V: Clone,
{
    let picked: Vec<K> = map
        .iter()
        .filter(|(k, v)| gone(k, v))
        .take(usize::try_from(limit).unwrap_or(usize::MAX))
        .map(|(k, _)| k.clone())
        .collect();
    let left = picked
        .iter()
        .fold(map.clone(), |left, key| left.without(key));
    (left, count(picked.iter()))
}

fn keep_set<A: Ord + Clone>(set: &OrdSet<A>, predicate: impl Fn(&A) -> bool) -> OrdSet<A> {
    set.iter().filter(|a| predicate(a)).cloned().collect()
}

fn map_values<K, V>(map: &OrdMap<K, V>, f: impl Fn(&V) -> V) -> OrdMap<K, V>
where
    K: Ord + Clone,
    V: Clone,
{
    map.iter().map(|(k, v)| (k.clone(), f(v))).collect()
}

fn retained<K: Ord + Clone, V: Clone>(
    map: &BTreeMap<K, V>,
    predicate: impl Fn(&K) -> bool,
) -> BTreeMap<K, V> {
    map.iter()
        .filter(|(k, _)| predicate(k))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect()
}

/// Applies `step` until it stops removing entries.
fn closure<K, V>(map: OrdMap<K, V>, step: impl Fn(&OrdMap<K, V>) -> OrdMap<K, V>) -> OrdMap<K, V>
where
    K: Ord + Clone,
    V: Clone,
{
    let next = step(&map);
    if next.len() == map.len() {
        map
    } else {
        closure(next, step)
    }
}

/// Values ordered by `key` (ties keep their input order).
pub(crate) fn sorted_by<'a, V: 'a, K: Ord>(
    values: impl Iterator<Item = &'a V>,
    key: impl Fn(&'a V) -> K,
) -> impl Iterator<Item = &'a V> {
    values
        .enumerate()
        .map(|(position, value)| ((key(value), position), value))
        .collect::<BTreeMap<_, _>>()
        .into_values()
}

/// Whether one of `fields` contains `search` case-insensitively (`None` matches everything).
pub(crate) fn search_matches<'a>(
    search: Option<&str>,
    fields: impl IntoIterator<Item = &'a str>,
) -> bool {
    search.map(str::to_lowercase).is_none_or(|needle| {
        fields
            .into_iter()
            .any(|field| field.to_lowercase().contains(&needle))
    })
}

pub(crate) fn count<T>(items: impl Iterator<Item = T>) -> u64 {
    u64::try_from(items.count()).unwrap_or(u64::MAX)
}

/// `pairs` grouped by their first element.
pub(crate) fn grouped<K: Ord + Copy, V: Ord + Copy>(
    pairs: impl IntoIterator<Item = (K, V)>,
) -> BTreeMap<K, BTreeSet<V>> {
    let sorted: Vec<(K, V)> = pairs
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    sorted
        .chunk_by(|first, second| first.0 == second.0)
        .filter_map(|chunk| {
            chunk
                .first()
                .map(|(key, _)| (*key, chunk.iter().map(|(_, value)| *value).collect()))
        })
        .collect()
}
