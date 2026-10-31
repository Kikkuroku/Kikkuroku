use std::collections::{BTreeMap, BTreeSet};

use async_trait::async_trait;
use kc_model::{
    ClientId, Email, FederationLink, GrantOwner, GroupId, RealmContext, RealmScoped, RoleId, User,
    UserId, Username,
};
use kc_storage::{Page, StorageResult, UserQuery, UserRepository};

use crate::key::Lookup;
use crate::transaction::CachedTenantTransaction;

#[async_trait]
impl UserRepository for CachedTenantTransaction {
    async fn create(&self, user: User) -> StorageResult<User> {
        self.touch_users(user.realm_context());
        self.inner.users().create(user).await
    }

    async fn get(&self, realm: RealmContext, id: UserId) -> StorageResult<Option<User>> {
        self.user_level(realm, Lookup::User(id), self.inner.users().get(realm, id))
            .await
    }

    async fn get_by_username(
        &self,
        realm: RealmContext,
        username: &Username,
    ) -> StorageResult<Option<User>> {
        self.user_level(
            realm,
            Lookup::UserByUsername(username.clone()),
            self.inner.users().get_by_username(realm, username),
        )
        .await
    }

    async fn get_by_email(
        &self,
        realm: RealmContext,
        email: &Email,
    ) -> StorageResult<Option<User>> {
        self.inner.users().get_by_email(realm, email).await
    }

    async fn get_service_account(
        &self,
        realm: RealmContext,
        client: ClientId,
    ) -> StorageResult<Option<User>> {
        self.user_level(
            realm,
            Lookup::ServiceAccount(client),
            self.inner.users().get_service_account(realm, client),
        )
        .await
    }

    async fn get_federated(
        &self,
        realm: RealmContext,
        link: &FederationLink,
    ) -> StorageResult<Option<User>> {
        self.inner.users().get_federated(realm, link).await
    }

    async fn search(
        &self,
        realm: RealmContext,
        query: &UserQuery,
        page: Page,
    ) -> StorageResult<Vec<User>> {
        self.inner.users().search(realm, query, page).await
    }

    async fn count(&self, realm: RealmContext, query: &UserQuery) -> StorageResult<u64> {
        self.inner.users().count(realm, query).await
    }

    async fn update(&self, user: User) -> StorageResult<User> {
        self.touch_users(user.realm_context());
        self.inner.users().update(user).await
    }

    async fn delete(&self, realm: RealmContext, id: UserId) -> StorageResult<bool> {
        self.touch_users(realm);
        self.inner.users().delete(realm, id).await
    }

    async fn grant_role(
        &self,
        realm: RealmContext,
        user: UserId,
        role: RoleId,
    ) -> StorageResult<()> {
        self.touch_users(realm);
        self.inner.users().grant_role(realm, user, role).await
    }

    async fn grant_role_through(
        &self,
        realm: RealmContext,
        user: UserId,
        role: RoleId,
        owner: &GrantOwner,
    ) -> StorageResult<()> {
        self.touch_users(realm);
        self.inner
            .users()
            .grant_role_through(realm, user, role, owner)
            .await
    }

    async fn revoke_role(
        &self,
        realm: RealmContext,
        user: UserId,
        role: RoleId,
    ) -> StorageResult<bool> {
        self.touch_users(realm);
        self.inner.users().revoke_role(realm, user, role).await
    }

    async fn revoke_role_through(
        &self,
        realm: RealmContext,
        user: UserId,
        role: RoleId,
        owner: &GrantOwner,
    ) -> StorageResult<bool> {
        self.touch_users(realm);
        self.inner
            .users()
            .revoke_role_through(realm, user, role, owner)
            .await
    }

    async fn replace_owned_roles(
        &self,
        realm: RealmContext,
        user: UserId,
        owner: &GrantOwner,
        roles: &BTreeSet<RoleId>,
    ) -> StorageResult<()> {
        self.touch_users(realm);
        self.inner
            .users()
            .replace_owned_roles(realm, user, owner, roles)
            .await
    }

    async fn role_mappings(
        &self,
        realm: RealmContext,
        user: UserId,
    ) -> StorageResult<BTreeSet<RoleId>> {
        self.user_level(
            realm,
            Lookup::UserRoles(user),
            self.inner.users().role_mappings(realm, user),
        )
        .await
    }

    async fn role_mappings_of(
        &self,
        realm: RealmContext,
        users: &BTreeSet<UserId>,
    ) -> StorageResult<BTreeMap<UserId, BTreeSet<RoleId>>> {
        let mappings = self
            .per_user(realm, users, Lookup::UserRoles, |missing| async move {
                self.inner.users().role_mappings_of(realm, &missing).await
            })
            .await?;
        Ok(held(mappings))
    }

    async fn users_with_role(
        &self,
        realm: RealmContext,
        role: RoleId,
        page: Page,
    ) -> StorageResult<Vec<User>> {
        self.inner.users().users_with_role(realm, role, page).await
    }

    async fn join_group(
        &self,
        realm: RealmContext,
        user: UserId,
        group: GroupId,
    ) -> StorageResult<()> {
        self.touch_users(realm);
        self.inner.users().join_group(realm, user, group).await
    }

    async fn join_group_through(
        &self,
        realm: RealmContext,
        user: UserId,
        group: GroupId,
        owner: &GrantOwner,
    ) -> StorageResult<()> {
        self.touch_users(realm);
        self.inner
            .users()
            .join_group_through(realm, user, group, owner)
            .await
    }

    async fn leave_group(
        &self,
        realm: RealmContext,
        user: UserId,
        group: GroupId,
    ) -> StorageResult<bool> {
        self.touch_users(realm);
        self.inner.users().leave_group(realm, user, group).await
    }

    async fn leave_group_through(
        &self,
        realm: RealmContext,
        user: UserId,
        group: GroupId,
        owner: &GrantOwner,
    ) -> StorageResult<bool> {
        self.touch_users(realm);
        self.inner
            .users()
            .leave_group_through(realm, user, group, owner)
            .await
    }

    async fn replace_owned_groups(
        &self,
        realm: RealmContext,
        user: UserId,
        owner: &GrantOwner,
        groups: &BTreeSet<GroupId>,
    ) -> StorageResult<()> {
        self.touch_users(realm);
        self.inner
            .users()
            .replace_owned_groups(realm, user, owner, groups)
            .await
    }

    async fn group_memberships(
        &self,
        realm: RealmContext,
        user: UserId,
    ) -> StorageResult<BTreeSet<GroupId>> {
        self.user_level(
            realm,
            Lookup::UserGroups(user),
            self.inner.users().group_memberships(realm, user),
        )
        .await
    }

    async fn memberships_of(
        &self,
        realm: RealmContext,
        users: &BTreeSet<UserId>,
    ) -> StorageResult<BTreeMap<UserId, BTreeSet<GroupId>>> {
        let memberships = self
            .per_user(realm, users, Lookup::UserGroups, |missing| async move {
                self.inner.users().memberships_of(realm, &missing).await
            })
            .await?;
        Ok(held(memberships))
    }

    async fn group_members(
        &self,
        realm: RealmContext,
        group: GroupId,
        page: Page,
    ) -> StorageResult<Vec<User>> {
        self.inner.users().group_members(realm, group, page).await
    }
}

fn held<T: Ord>(sets: BTreeMap<UserId, BTreeSet<T>>) -> BTreeMap<UserId, BTreeSet<T>> {
    sets.into_iter()
        .filter(|(_, set)| !set.is_empty())
        .collect()
}
