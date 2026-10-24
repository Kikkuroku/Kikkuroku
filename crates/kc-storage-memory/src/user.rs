use std::collections::{BTreeMap, BTreeSet};

use async_trait::async_trait;
use kc_model::{
    ClientId, Email, EntityKind, GroupId, RealmContext, RealmId, RoleId, User, UserId, UserOrigin,
    Username,
};
use kc_storage::vocabulary::field;
use kc_storage::{Page, StorageError, StorageResult, UserQuery, UserRepository};

use crate::state::{
    TenantState, count, ensure, existing, in_realm, inserted, require, search_matches, sorted_by,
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
        match user.origin {
            UserOrigin::Local => Ok(()),
            UserOrigin::Federated(component) => {
                require(&self.components, kind, realm_id, &component)
            }
            UserOrigin::ServiceAccount(client) => require(&self.clients, kind, realm_id, &client)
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

    fn with_role_granted(
        &self,
        realm: RealmId,
        user: UserId,
        role: RoleId,
    ) -> StorageResult<Option<Self>> {
        existing(&self.users, realm, &user)?;
        require(&self.roles, EntityKind::User, realm, &role)?;
        Ok((!self.user_roles.contains(&(user, role))).then(|| Self {
            user_roles: self.user_roles.update((user, role)),
            ..self.clone()
        }))
    }

    fn with_role_revoked(&self, realm: RealmId, user: UserId, role: RoleId) -> Option<Self> {
        in_realm(&self.users, realm, &user)
            .filter(|_| self.user_roles.contains(&(user, role)))
            .map(|_| Self {
                user_roles: self.user_roles.without(&(user, role)),
                ..self.clone()
            })
    }

    fn with_member(
        &self,
        realm: RealmId,
        user: UserId,
        group: GroupId,
    ) -> StorageResult<Option<Self>> {
        existing(&self.users, realm, &user)?;
        require(&self.groups, EntityKind::User, realm, &group)?;
        Ok((!self.user_groups.contains(&(user, group))).then(|| Self {
            user_groups: self.user_groups.update((user, group)),
            ..self.clone()
        }))
    }

    fn without_member(&self, realm: RealmId, user: UserId, group: GroupId) -> Option<Self> {
        in_realm(&self.users, realm, &user)
            .filter(|_| self.user_groups.contains(&(user, group)))
            .map(|_| Self {
                user_groups: self.user_groups.without(&(user, group)),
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
            .federation
            .is_none_or(|component| user.origin == UserOrigin::Federated(component))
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
        self.write_if(|state| state.with_role_granted(realm, user, role))
            .map(|_| ())
    }

    async fn revoke_role(
        &self,
        realm: RealmContext,
        user: UserId,
        role: RoleId,
    ) -> StorageResult<bool> {
        let realm = self.scope(realm)?;
        self.remove(|state| state.with_role_revoked(realm, user, role))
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
        self.write_if(|state| state.with_member(realm, user, group))
            .map(|_| ())
    }

    async fn leave_group(
        &self,
        realm: RealmContext,
        user: UserId,
        group: GroupId,
    ) -> StorageResult<bool> {
        let realm = self.scope(realm)?;
        self.remove(|state| state.without_member(realm, user, group))
    }

    async fn memberships_of(
        &self,
        realm: RealmContext,
        users: &BTreeSet<UserId>,
    ) -> StorageResult<BTreeMap<UserId, BTreeSet<GroupId>>> {
        let realm = self.scope(realm)?;
        Ok(self.read(|state| {
            let pairs: Vec<(UserId, GroupId)> = state
                .user_groups
                .iter()
                .filter(|(user, _)| {
                    users.contains(user) && in_realm(&state.users, realm, user).is_some()
                })
                .copied()
                .collect();
            pairs
                .chunk_by(|first, second| first.0 == second.0)
                .filter_map(|chunk| {
                    chunk
                        .first()
                        .map(|(user, _)| (*user, chunk.iter().map(|(_, group)| *group).collect()))
                })
                .collect()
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
