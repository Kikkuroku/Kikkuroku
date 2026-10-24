//! What deciding fine-grained admin permissions needs to know, as a port to storage.

use std::collections::BTreeSet;
use std::future::Future;
use std::pin::Pin;

use async_trait::async_trait;
use kc_authz::Identity;
use kc_model::authz::{AdminPermission, Policy};
use kc_model::{ClientId, GroupId, RealmContext, Timestamp, UserId};
use kc_storage::{StorageResult, TenantTransaction};

use crate::roles::effective_roles;

type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// The facts admin permissions are decided on.
#[async_trait]
pub trait AuthorizationFacts: Send + Sync {
    /// The realm's policies and admin permissions.
    async fn admin_permissions(
        &self,
        realm: RealmContext,
    ) -> StorageResult<(Vec<Policy>, Vec<AdminPermission>)>;

    /// `user` acting through `client` at `at`: effective roles, groups and their ancestors.
    async fn identity(
        &self,
        realm: RealmContext,
        user: UserId,
        client: ClientId,
        at: Timestamp,
    ) -> StorageResult<Identity>;

    /// The groups of `user` by distance: the direct groups, then their parents, and so on.
    async fn lineage(
        &self,
        realm: RealmContext,
        user: UserId,
    ) -> StorageResult<Vec<BTreeSet<GroupId>>>;
}

/// The facts as a transaction's storage holds them.
#[derive(Debug, Clone, Copy)]
pub struct StoredFacts<'a>(pub &'a dyn TenantTransaction);

#[async_trait]
impl AuthorizationFacts for StoredFacts<'_> {
    async fn admin_permissions(
        &self,
        realm: RealmContext,
    ) -> StorageResult<(Vec<Policy>, Vec<AdminPermission>)> {
        let policies = self.0.policies().list(realm).await?;
        let permissions = self.0.admin_permissions().list(realm).await?;
        Ok((policies, permissions))
    }

    async fn identity(
        &self,
        realm: RealmContext,
        user: UserId,
        client: ClientId,
        at: Timestamp,
    ) -> StorageResult<Identity> {
        let roles = effective_roles(self.0, realm, user).await?;
        let lineage = self.lineage(realm, user).await?;
        let (groups, ancestors): (BTreeSet<GroupId>, BTreeSet<GroupId>) = lineage
            .split_first()
            .map(|(direct, above)| (direct.clone(), above.iter().flatten().copied().collect()))
            .unwrap_or_default();
        Ok(Identity::new(at)
            .with_user(user)
            .with_client(client)
            .with_roles(roles)
            .with_groups(groups, ancestors))
    }

    async fn lineage(
        &self,
        realm: RealmContext,
        user: UserId,
    ) -> StorageResult<Vec<BTreeSet<GroupId>>> {
        let direct = self.0.users().group_memberships(realm, user).await?;
        levels(self.0, realm, Vec::new(), direct).await
    }
}

/// `levels` followed by `frontier` and the groups above it, each group at its nearest level.
fn levels(
    tx: &dyn TenantTransaction,
    realm: RealmContext,
    levels: Vec<BTreeSet<GroupId>>,
    frontier: BTreeSet<GroupId>,
) -> BoxFuture<'_, StorageResult<Vec<BTreeSet<GroupId>>>> {
    Box::pin(async move {
        if frontier.is_empty() {
            return Ok(levels);
        }
        let seen: BTreeSet<GroupId> = levels.iter().flatten().chain(&frontier).copied().collect();
        let parents = tx
            .groups()
            .get_many(realm, &frontier)
            .await?
            .into_iter()
            .filter_map(|group| group.parent_id)
            .filter(|parent| !seen.contains(parent))
            .collect();
        let levels = levels.into_iter().chain([frontier]).collect();
        self::levels(tx, realm, levels, parents).await
    })
}
