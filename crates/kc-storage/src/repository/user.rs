use std::collections::{BTreeMap, BTreeSet};

use async_trait::async_trait;
use kc_model::{
    Alias, ClientId, Credential, CredentialId, Email, FederatedIdentity, GroupId, RealmContext,
    RoleId, User, UserConsent, UserId, Username,
};

use crate::error::StorageResult;
use crate::query::{Page, UserQuery};

#[async_trait]
pub trait UserRepository: Send + Sync {
    /// Usernames are unique; e-mails too, unless the realm's e-mail usage is `Shared`.
    async fn create(&self, user: User) -> StorageResult<User>;
    async fn get(&self, realm: RealmContext, id: UserId) -> StorageResult<Option<User>>;
    async fn get_by_username(
        &self,
        realm: RealmContext,
        username: &Username,
    ) -> StorageResult<Option<User>>;
    /// Fails with `Duplicate` when several users share the e-mail.
    async fn get_by_email(&self, realm: RealmContext, email: &Email)
    -> StorageResult<Option<User>>;
    async fn get_service_account(
        &self,
        realm: RealmContext,
        client: ClientId,
    ) -> StorageResult<Option<User>>;
    /// Sorted by username.
    async fn search(
        &self,
        realm: RealmContext,
        query: &UserQuery,
        page: Page,
    ) -> StorageResult<Vec<User>>;
    async fn count(&self, realm: RealmContext, query: &UserQuery) -> StorageResult<u64>;
    async fn update(&self, user: User) -> StorageResult<User>;
    /// Also deletes credentials, federated identities, consents and all memberships.
    async fn delete(&self, realm: RealmContext, id: UserId) -> StorageResult<bool>;

    /// Idempotent. `NotFound` for a missing user, `InvalidReference` for a missing role.
    async fn grant_role(
        &self,
        realm: RealmContext,
        user: UserId,
        role: RoleId,
    ) -> StorageResult<()>;
    async fn revoke_role(
        &self,
        realm: RealmContext,
        user: UserId,
        role: RoleId,
    ) -> StorageResult<bool>;
    /// Direct mappings only.
    async fn role_mappings(
        &self,
        realm: RealmContext,
        user: UserId,
    ) -> StorageResult<BTreeSet<RoleId>>;
    /// The direct role mappings of each of `users` that has any.
    async fn role_mappings_of(
        &self,
        realm: RealmContext,
        users: &BTreeSet<UserId>,
    ) -> StorageResult<BTreeMap<UserId, BTreeSet<RoleId>>>;
    /// Users with a direct mapping; sorted by username.
    async fn users_with_role(
        &self,
        realm: RealmContext,
        role: RoleId,
        page: Page,
    ) -> StorageResult<Vec<User>>;

    /// Idempotent. `NotFound` for a missing user, `InvalidReference` for a missing group.
    async fn join_group(
        &self,
        realm: RealmContext,
        user: UserId,
        group: GroupId,
    ) -> StorageResult<()>;
    async fn leave_group(
        &self,
        realm: RealmContext,
        user: UserId,
        group: GroupId,
    ) -> StorageResult<bool>;
    /// Direct memberships only.
    async fn group_memberships(
        &self,
        realm: RealmContext,
        user: UserId,
    ) -> StorageResult<BTreeSet<GroupId>>;
    /// The direct memberships of each of `users` that has any.
    async fn memberships_of(
        &self,
        realm: RealmContext,
        users: &BTreeSet<UserId>,
    ) -> StorageResult<BTreeMap<UserId, BTreeSet<GroupId>>>;
    /// Direct members; sorted by username.
    async fn group_members(
        &self,
        realm: RealmContext,
        group: GroupId,
        page: Page,
    ) -> StorageResult<Vec<User>>;
}

#[async_trait]
pub trait CredentialRepository: Send + Sync {
    async fn create(&self, credential: Credential) -> StorageResult<Credential>;
    async fn get(&self, realm: RealmContext, id: CredentialId)
    -> StorageResult<Option<Credential>>;
    /// Sorted by kind, then creation time.
    async fn list_for_user(
        &self,
        realm: RealmContext,
        user: UserId,
    ) -> StorageResult<Vec<Credential>>;
    /// Fails with `StaleVersion` unless `credential.version` is the stored version; returns
    /// the credential with the incremented version. A credential cannot move to another user.
    async fn update(&self, credential: Credential) -> StorageResult<Credential>;
    async fn delete(&self, realm: RealmContext, id: CredentialId) -> StorageResult<bool>;
}

#[async_trait]
pub trait FederatedIdentityRepository: Send + Sync {
    /// One link per (user, provider); one user per (provider, subject). The provider must exist.
    async fn create(&self, identity: FederatedIdentity) -> StorageResult<FederatedIdentity>;
    async fn get(
        &self,
        realm: RealmContext,
        user: UserId,
        provider: &Alias,
    ) -> StorageResult<Option<FederatedIdentity>>;
    async fn get_by_subject(
        &self,
        realm: RealmContext,
        provider: &Alias,
        subject: &str,
    ) -> StorageResult<Option<FederatedIdentity>>;
    /// Sorted by provider alias.
    async fn list_for_user(
        &self,
        realm: RealmContext,
        user: UserId,
    ) -> StorageResult<Vec<FederatedIdentity>>;
    async fn update(&self, identity: FederatedIdentity) -> StorageResult<FederatedIdentity>;
    async fn delete(
        &self,
        realm: RealmContext,
        user: UserId,
        provider: &Alias,
    ) -> StorageResult<bool>;
}

#[async_trait]
pub trait UserConsentRepository: Send + Sync {
    /// One consent per (user, client).
    async fn create(&self, consent: UserConsent) -> StorageResult<UserConsent>;
    async fn get(
        &self,
        realm: RealmContext,
        user: UserId,
        client: ClientId,
    ) -> StorageResult<Option<UserConsent>>;
    /// Sorted by client id.
    async fn list_for_user(
        &self,
        realm: RealmContext,
        user: UserId,
    ) -> StorageResult<Vec<UserConsent>>;
    async fn update(&self, consent: UserConsent) -> StorageResult<UserConsent>;
    async fn delete(
        &self,
        realm: RealmContext,
        user: UserId,
        client: ClientId,
    ) -> StorageResult<bool>;
}
