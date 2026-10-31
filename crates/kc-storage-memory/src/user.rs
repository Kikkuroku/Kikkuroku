use std::collections::{BTreeMap, BTreeSet};

use async_trait::async_trait;
use imbl::{OrdMap, OrdSet};
use kc_model::{
    ClientId, Email, EntityKind, FederationLink, GrantOwner, GroupId, RealmContext, RealmId,
    RoleId, User, UserId, UserOrigin, Username,
};
use kc_storage::vocabulary::field;
use kc_storage::{Page, StorageError, StorageResult, UserQuery, UserRepository};

use crate::state::{
    TenantState, count, ensure, existing, grouped, in_realm, inserted, require, search_matches,
    sorted_by,
};
use crate::transaction::MemoryTenantTransaction;

impl TenantState {
    fn check_user(&self, user: &User) -> StorageResult<()> {
        let (kind, realm_id) = (EntityKind::User, user.realm_id);
        let realm = self
            .realms
            .get(&realm_id)
            .ok_or_else(|| StorageError::invalid_reference(kind, EntityKind::Realm, realm_id))?;
        let others = || {
            self.users
                .values()
                .filter(|u| u.realm_id == realm_id && u.id != user.id)
        };
        ensure(!others().any(|u| u.username == user.username), || {
            StorageError::duplicate(kind, field::USERNAME, &user.username)
        })?;
        user.email_address()
            .filter(|_| realm.login.email.requires_unique_email())
            .map_or(Ok(()), |email| {
                ensure(!others().any(|u| u.email_address() == Some(email)), || {
                    StorageError::duplicate(kind, field::EMAIL, email)
                })
            })?;
        match &user.origin {
            UserOrigin::Local => Ok(()),
            UserOrigin::Federated(link) => {
                require(&self.components, kind, realm_id, &link.provider).and_then(|()| {
                    ensure(!others().any(|u| u.origin == user.origin), || {
                        StorageError::duplicate(kind, field::FEDERATION_LINK, &link.external_id)
                    })
                })
            }
            UserOrigin::ServiceAccount(client) => require(&self.clients, kind, realm_id, client)
                .and_then(|()| {
                    ensure(!others().any(|u| u.origin == user.origin), || {
                        StorageError::duplicate(kind, field::SERVICE_ACCOUNT_CLIENT, client)
                    })
                }),
        }
    }

    fn created_user(&self, user: User) -> StorageResult<(Self, User)> {
        self.check_user(&user)?;
        let users = inserted(&self.users, user.id, user.clone())?;
        Ok((
            Self {
                users,
                ..self.clone()
            },
            user,
        ))
    }

    fn updated_user(&self, user: User) -> StorageResult<(Self, User)> {
        existing(&self.users, user.realm_id, &user.id)?;
        self.check_user(&user)?;
        Ok((
            Self {
                users: self.users.update(user.id, user.clone()),
                ..self.clone()
            },
            user,
        ))
    }

    fn without_user(&self, realm: RealmId, id: UserId) -> Option<Self> {
        in_realm(&self.users, realm, &id).map(|_| {
            Self {
                users: self.users.without(&id),
                ..self.clone()
            }
            .pruned()
        })
    }

    /// `user` granted `role`, owned by `owner` when given; a grant held already only loses
    /// its owner, and only without `owner`.
    fn with_role_granted(
        &self,
        realm: RealmId,
        user: UserId,
        role: RoleId,
        owner: Option<&GrantOwner>,
    ) -> StorageResult<Option<Self>> {
        existing(&self.users, realm, &user)?;
        require(&self.roles, EntityKind::User, realm, &role)?;
        if let Some(owner) = owner {
            self.require_owner(EntityKind::User, realm, owner)?;
        }
        let key = (user, role);
        Ok(match (self.user_roles.contains(&key), owner) {
            (false, _) => Some(Self {
                user_roles: self.user_roles.update(key),
                role_owners: owned(&self.role_owners, key, owner),
                ..self.clone()
            }),
            (true, None) if self.role_owners.contains_key(&key) => Some(Self {
                role_owners: self.role_owners.without(&key),
                ..self.clone()
            }),
            (true, _) => None,
        })
    }

    /// `user` without `role`; with `owner`, only when it owns the grant.
    fn with_role_revoked(
        &self,
        realm: RealmId,
        user: UserId,
        role: RoleId,
        owner: Option<&GrantOwner>,
    ) -> Option<Self> {
        let key = (user, role);
        in_realm(&self.users, realm, &user)
            .filter(|_| self.user_roles.contains(&key))
            .filter(|_| owner.is_none_or(|owner| self.role_owners.get(&key) == Some(owner)))
            .map(|_| Self {
                user_roles: self.user_roles.without(&key),
                role_owners: self.role_owners.without(&key),
                ..self.clone()
            })
    }

    /// `user` in `group`, owned by `owner` when given; a membership held already only loses
    /// its owner, and only without `owner`.
    fn with_member(
        &self,
        realm: RealmId,
        user: UserId,
        group: GroupId,
        owner: Option<&GrantOwner>,
    ) -> StorageResult<Option<Self>> {
        existing(&self.users, realm, &user)?;
        require(&self.groups, EntityKind::User, realm, &group)?;
        if let Some(owner) = owner {
            self.require_owner(EntityKind::User, realm, owner)?;
        }
        let key = (user, group);
        Ok(match (self.user_groups.contains(&key), owner) {
            (false, _) => Some(Self {
                user_groups: self.user_groups.update(key),
                membership_owners: owned(&self.membership_owners, key, owner),
                ..self.clone()
            }),
            (true, None) if self.membership_owners.contains_key(&key) => Some(Self {
                membership_owners: self.membership_owners.without(&key),
                ..self.clone()
            }),
            (true, _) => None,
        })
    }

    /// `user` out of `group`; with `owner`, only when it owns the membership.
    fn without_member(
        &self,
        realm: RealmId,
        user: UserId,
        group: GroupId,
        owner: Option<&GrantOwner>,
    ) -> Option<Self> {
        let key = (user, group);
        in_realm(&self.users, realm, &user)
            .filter(|_| self.user_groups.contains(&key))
            .filter(|_| owner.is_none_or(|owner| self.membership_owners.get(&key) == Some(owner)))
            .map(|_| Self {
                user_groups: self.user_groups.without(&key),
                membership_owners: self.membership_owners.without(&key),
                ..self.clone()
            })
    }

    /// `user` with the role grants `owner` owns replaced by `roles`.
    fn with_owned_roles(
        &self,
        realm: RealmId,
        user: UserId,
        owner: &GrantOwner,
        roles: &BTreeSet<RoleId>,
    ) -> StorageResult<Self> {
        existing(&self.users, realm, &user)?;
        self.require_owner(EntityKind::User, realm, owner)?;
        roles
            .iter()
            .try_for_each(|role| require(&self.roles, EntityKind::User, realm, role))?;
        let (user_roles, role_owners) =
            replaced_owned(&self.user_roles, &self.role_owners, user, owner, roles);
        Ok(Self {
            user_roles,
            role_owners,
            ..self.clone()
        })
    }

    /// `user` with the group memberships `owner` owns replaced by `groups`.
    fn with_owned_groups(
        &self,
        realm: RealmId,
        user: UserId,
        owner: &GrantOwner,
        groups: &BTreeSet<GroupId>,
    ) -> StorageResult<Self> {
        existing(&self.users, realm, &user)?;
        self.require_owner(EntityKind::User, realm, owner)?;
        groups
            .iter()
            .try_for_each(|group| require(&self.groups, EntityKind::User, realm, group))?;
        let (user_groups, membership_owners) = replaced_owned(
            &self.user_groups,
            &self.membership_owners,
            user,
            owner,
            groups,
        );
        Ok(Self {
            user_groups,
            membership_owners,
            ..self.clone()
        })
    }

    fn users_where(
        &self,
        realm: RealmId,
        predicate: impl Fn(&User) -> bool,
        page: Page,
    ) -> Vec<User> {
        let found = self
            .users
            .values()
            .filter(|u| u.realm_id == realm && predicate(u));
        page.apply(sorted_by(found, |u| &u.username))
            .cloned()
            .collect()
    }
}

/// Whether `user` has the relations `query` asks for.
fn related(state: &TenantState, user: &User, query: &UserQuery) -> bool {
    let holds = |roles: &BTreeSet<RoleId>| {
        roles
            .iter()
            .any(|role| state.user_roles.contains(&(user.id, *role)))
    };
    let member = |groups: &BTreeSet<GroupId>| {
        groups
            .iter()
            .any(|group| state.user_groups.contains(&(user.id, *group)))
    };
    query
        .holding
        .as_ref()
        .is_none_or(|holding| holds(&holding.roles) || member(&holding.groups))
        && query.member_of.as_ref().is_none_or(member)
        && query.linked_to.as_ref().is_none_or(|alias| {
            state
                .federated_identities
                .contains_key(&(user.id, alias.clone()))
        })
        && query.organization.is_none_or(|organization| {
            state
                .organization_members
                .contains_key(&(organization, user.id))
        })
        && query.credential.is_none_or(|kind| {
            state
                .credentials
                .values()
                .any(|credential| credential.user_id == user.id && credential.kind() == kind)
        })
        && query
            .origin
            .is_none_or(|origin| origin.matches(&user.origin))
        && query
            .after
            .as_ref()
            .is_none_or(|after| user.username.as_str() > after.as_str())
}

fn matches(user: &User, query: &UserQuery) -> bool {
    let email = user.email_address().map(Email::as_str);
    let field = |value: Option<&str>, filter: &Option<String>| {
        filter.as_deref().is_none_or(|filter| {
            value.is_some_and(|value| {
                let (value, filter) = (value.to_lowercase(), filter.to_lowercase());
                if query.exact {
                    value == filter
                } else {
                    value.contains(&filter)
                }
            })
        })
    };
    (query.include_service_accounts || !user.is_service_account())
        && search_matches(
            query.search.as_deref(),
            [
                Some(user.username.as_str()),
                email,
                user.first_name.as_deref(),
                user.last_name.as_deref(),
            ]
            .into_iter()
            .flatten(),
        )
        && field(Some(user.username.as_str()), &query.username)
        && field(email, &query.email)
        && field(user.first_name.as_deref(), &query.first_name)
        && field(user.last_name.as_deref(), &query.last_name)
        && query.enabled.is_none_or(|enabled| user.enabled == enabled)
        && query
            .email_verified
            .is_none_or(|verified| user.email.as_ref().is_some_and(|e| e.verified == verified))
        && query.attributes.iter().all(|(name, value)| {
            user.attributes
                .get(name)
                .is_some_and(|values| values.contains(value))
        })
}

#[async_trait]
impl UserRepository for MemoryTenantTransaction {
    async fn create(&self, user: User) -> StorageResult<User> {
        let user = self.owned(user)?;
        self.write(|state| state.created_user(user.clone()))
    }

    async fn get(&self, realm: RealmContext, id: UserId) -> StorageResult<Option<User>> {
        let realm = self.scope(realm)?;
        Ok(self.read(|state| in_realm(&state.users, realm, &id).cloned()))
    }

    async fn get_by_username(
        &self,
        realm: RealmContext,
        username: &Username,
    ) -> StorageResult<Option<User>> {
        let realm = self.scope(realm)?;
        Ok(self.read(|state| {
            state
                .users
                .values()
                .find(|u| u.realm_id == realm && &u.username == username)
                .cloned()
        }))
    }

    async fn get_by_email(
        &self,
        realm: RealmContext,
        email: &Email,
    ) -> StorageResult<Option<User>> {
        let realm = self.scope(realm)?;
        self.read(|state| {
            let found: Vec<&User> = state
                .users
                .values()
                .filter(|u| u.realm_id == realm && u.email_address() == Some(email))
                .take(2)
                .collect();
            match found.as_slice() {
                [] => Ok(None),
                [user] => Ok(Some((*user).clone())),
                _ => Err(StorageError::duplicate(
                    EntityKind::User,
                    field::EMAIL,
                    email,
                )),
            }
        })
    }

    async fn get_service_account(
        &self,
        realm: RealmContext,
        client: ClientId,
    ) -> StorageResult<Option<User>> {
        let realm = self.scope(realm)?;
        Ok(self.read(|state| {
            state
                .users
                .values()
                .find(|u| u.realm_id == realm && u.origin == UserOrigin::ServiceAccount(client))
                .cloned()
        }))
    }

    async fn get_federated(
        &self,
        realm: RealmContext,
        link: &FederationLink,
    ) -> StorageResult<Option<User>> {
        let realm = self.scope(realm)?;
        Ok(self.read(|state| {
            state
                .users
                .values()
                .find(|u| {
                    u.realm_id == realm
                        && matches!(&u.origin, UserOrigin::Federated(found) if found == link)
                })
                .cloned()
        }))
    }

    async fn search(
        &self,
        realm: RealmContext,
        query: &UserQuery,
        page: Page,
    ) -> StorageResult<Vec<User>> {
        let realm = self.scope(realm)?;
        Ok(self.read(|state| {
            state.users_where(
                realm,
                |u| matches(u, query) && related(state, u, query),
                page,
            )
        }))
    }

    async fn count(&self, realm: RealmContext, query: &UserQuery) -> StorageResult<u64> {
        let realm = self.scope(realm)?;
        Ok(self.read(|state| {
            count(
                state.users.values().filter(|u| {
                    u.realm_id == realm && matches(u, query) && related(state, u, query)
                }),
            )
        }))
    }

    async fn update(&self, user: User) -> StorageResult<User> {
        let user = self.owned(user)?;
        self.write(|state| state.updated_user(user.clone()))
    }

    async fn delete(&self, realm: RealmContext, id: UserId) -> StorageResult<bool> {
        let realm = self.scope(realm)?;
        self.remove(|state| state.without_user(realm, id))
    }

    async fn grant_role(
        &self,
        realm: RealmContext,
        user: UserId,
        role: RoleId,
    ) -> StorageResult<()> {
        let realm = self.scope(realm)?;
        self.write_if(|state| state.with_role_granted(realm, user, role, None))
            .map(|_| ())
    }

    async fn grant_role_through(
        &self,
        realm: RealmContext,
        user: UserId,
        role: RoleId,
        owner: &GrantOwner,
    ) -> StorageResult<()> {
        let realm = self.scope(realm)?;
        self.write_if(|state| state.with_role_granted(realm, user, role, Some(owner)))
            .map(|_| ())
    }

    async fn revoke_role(
        &self,
        realm: RealmContext,
        user: UserId,
        role: RoleId,
    ) -> StorageResult<bool> {
        let realm = self.scope(realm)?;
        self.remove(|state| state.with_role_revoked(realm, user, role, None))
    }

    async fn revoke_role_through(
        &self,
        realm: RealmContext,
        user: UserId,
        role: RoleId,
        owner: &GrantOwner,
    ) -> StorageResult<bool> {
        let realm = self.scope(realm)?;
        self.remove(|state| state.with_role_revoked(realm, user, role, Some(owner)))
    }

    async fn replace_owned_roles(
        &self,
        realm: RealmContext,
        user: UserId,
        owner: &GrantOwner,
        roles: &BTreeSet<RoleId>,
    ) -> StorageResult<()> {
        let realm = self.scope(realm)?;
        self.write(|state| {
            state
                .with_owned_roles(realm, user, owner, roles)
                .map(|state| (state, ()))
        })
    }

    async fn role_mappings(
        &self,
        realm: RealmContext,
        user: UserId,
    ) -> StorageResult<BTreeSet<RoleId>> {
        let realm = self.scope(realm)?;
        Ok(self.read(|state| {
            in_realm(&state.users, realm, &user)
                .map(|_| {
                    state
                        .user_roles
                        .iter()
                        .filter(|(u, _)| *u == user)
                        .map(|(_, role)| *role)
                        .collect()
                })
                .unwrap_or_default()
        }))
    }

    async fn role_mappings_of(
        &self,
        realm: RealmContext,
        users: &BTreeSet<UserId>,
    ) -> StorageResult<BTreeMap<UserId, BTreeSet<RoleId>>> {
        let realm = self.scope(realm)?;
        Ok(self.read(|state| {
            grouped(state.user_roles.iter().copied().filter(|(user, _)| {
                users.contains(user) && in_realm(&state.users, realm, user).is_some()
            }))
        }))
    }

    async fn users_with_role(
        &self,
        realm: RealmContext,
        role: RoleId,
        page: Page,
    ) -> StorageResult<Vec<User>> {
        let realm = self.scope(realm)?;
        Ok(self.read(|state| {
            state.users_where(realm, |u| state.user_roles.contains(&(u.id, role)), page)
        }))
    }

    async fn join_group(
        &self,
        realm: RealmContext,
        user: UserId,
        group: GroupId,
    ) -> StorageResult<()> {
        let realm = self.scope(realm)?;
        self.write_if(|state| state.with_member(realm, user, group, None))
            .map(|_| ())
    }

    async fn join_group_through(
        &self,
        realm: RealmContext,
        user: UserId,
        group: GroupId,
        owner: &GrantOwner,
    ) -> StorageResult<()> {
        let realm = self.scope(realm)?;
        self.write_if(|state| state.with_member(realm, user, group, Some(owner)))
            .map(|_| ())
    }

    async fn leave_group(
        &self,
        realm: RealmContext,
        user: UserId,
        group: GroupId,
    ) -> StorageResult<bool> {
        let realm = self.scope(realm)?;
        self.remove(|state| state.without_member(realm, user, group, None))
    }

    async fn leave_group_through(
        &self,
        realm: RealmContext,
        user: UserId,
        group: GroupId,
        owner: &GrantOwner,
    ) -> StorageResult<bool> {
        let realm = self.scope(realm)?;
        self.remove(|state| state.without_member(realm, user, group, Some(owner)))
    }

    async fn replace_owned_groups(
        &self,
        realm: RealmContext,
        user: UserId,
        owner: &GrantOwner,
        groups: &BTreeSet<GroupId>,
    ) -> StorageResult<()> {
        let realm = self.scope(realm)?;
        self.write(|state| {
            state
                .with_owned_groups(realm, user, owner, groups)
                .map(|state| (state, ()))
        })
    }

    async fn memberships_of(
        &self,
        realm: RealmContext,
        users: &BTreeSet<UserId>,
    ) -> StorageResult<BTreeMap<UserId, BTreeSet<GroupId>>> {
        let realm = self.scope(realm)?;
        Ok(self.read(|state| {
            grouped(state.user_groups.iter().copied().filter(|(user, _)| {
                users.contains(user) && in_realm(&state.users, realm, user).is_some()
            }))
        }))
    }

    async fn group_memberships(
        &self,
        realm: RealmContext,
        user: UserId,
    ) -> StorageResult<BTreeSet<GroupId>> {
        let realm = self.scope(realm)?;
        Ok(self.read(|state| {
            in_realm(&state.users, realm, &user)
                .map(|_| {
                    state
                        .user_groups
                        .iter()
                        .filter(|(u, _)| *u == user)
                        .map(|(_, group)| *group)
                        .collect()
                })
                .unwrap_or_default()
        }))
    }

    async fn group_members(
        &self,
        realm: RealmContext,
        group: GroupId,
        page: Page,
    ) -> StorageResult<Vec<User>> {
        let realm = self.scope(realm)?;
        Ok(self.read(|state| {
            state.users_where(realm, |u| state.user_groups.contains(&(u.id, group)), page)
        }))
    }
}

/// `owners` with `key` owned by `owner`, or without an owner for it.
fn owned<K: Ord + Clone>(
    owners: &OrdMap<K, GrantOwner>,
    key: K,
    owner: Option<&GrantOwner>,
) -> OrdMap<K, GrantOwner> {
    match owner {
        Some(owner) => owners.update(key, owner.clone()),
        None => owners.without(&key),
    }
}

/// Users' role grants or group memberships.
type Links<K> = OrdSet<(UserId, K)>;
/// The owners of the links that have one.
type Owners<K> = OrdMap<(UserId, K), GrantOwner>;

/// `links` and their `owners` with the links `owner` owns for `user` replaced by `targets`:
/// the missing ones added and owned by `owner`, the owned ones outside `targets` removed.
fn replaced_owned<K: Ord + Clone>(
    links: &Links<K>,
    owners: &Owners<K>,
    user: UserId,
    owner: &GrantOwner,
    targets: &BTreeSet<K>,
) -> (Links<K>, Owners<K>) {
    let stale: Vec<(UserId, K)> = owners
        .iter()
        .filter(|((holder, target), held_by)| {
            *holder == user && *held_by == owner && !targets.contains(target)
        })
        .map(|(link, _)| link.clone())
        .collect();
    let added: Vec<(UserId, K)> = targets
        .iter()
        .map(|target| (user, target.clone()))
        .filter(|link| !links.contains(link))
        .collect();
    let links = stale
        .iter()
        .fold(links.clone(), |links, link| links.without(link));
    let owners = stale
        .iter()
        .fold(owners.clone(), |owners, link| owners.without(link));
    (
        added
            .iter()
            .cloned()
            .fold(links, |links, link| links.update(link)),
        added
            .into_iter()
            .fold(owners, |owners, link| owners.update(link, owner.clone())),
    )
}
