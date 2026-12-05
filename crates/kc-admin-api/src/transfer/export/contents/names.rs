//! The part of a realm's contents that documents name other entities by: enough to write the
//! documents of users, without the realm's policies, providers, texts, components and modules.

use std::collections::BTreeMap;

use futures::future::try_join_all;
use futures::{TryStreamExt, stream};
use kc_core::Administration;
use kc_model::{Client, Group, Organization, Realm, RealmContext, Role, RoleContainer};
use kc_storage::{ClientQuery, Page, StorageResult, TenantTransaction};

use super::Contents;
use crate::transfer::snapshot::organization_groups;

impl Contents {
    /// What the documents of the realm's users name: client scopes, clients, roles, groups and
    /// organizations with their groups. Everything else is left empty and never read, so it is
    /// the source of user documents only.
    pub async fn naming_users(
        tx: &dyn TenantTransaction,
        realm: Realm,
        administration: Administration,
    ) -> StorageResult<Self> {
        let ctx = realm.context();
        let clients = clients(tx, ctx).await?;
        let roles = roles(tx, ctx, &clients).await?;
        let organizations = tx.organizations().search(ctx, None, Page::ALL).await?;
        let organization_groups = groups_of(tx, ctx, &organizations).await?;
        Ok(Self {
            scopes: tx.client_scopes().list(ctx).await?,
            groups: tx.groups().search(ctx, "", Page::ALL).await?,
            clients,
            roles,
            organizations,
            organization_groups,
            realm,
            administration,
            service_accounts: BTreeMap::new(),
            users: Vec::new(),
            policies: Vec::new(),
            permissions: Vec::new(),
            usernames: BTreeMap::new(),
            flows: BTreeMap::new(),
            identity_providers: Vec::new(),
            idp_mappers: Vec::new(),
            localization: Vec::new(),
            servers: BTreeMap::new(),
            extensions: Vec::new(),
            modules: Vec::new(),
        })
    }
}

pub(super) async fn clients(
    tx: &dyn TenantTransaction,
    ctx: RealmContext,
) -> StorageResult<Vec<Client>> {
    tx.clients()
        .search(ctx, &ClientQuery::default(), Page::ALL)
        .await
}

/// The realm's roles and those of `clients`.
pub(super) async fn roles(
    tx: &dyn TenantTransaction,
    ctx: RealmContext,
    clients: &[Client],
) -> StorageResult<Vec<Role>> {
    let containers: Vec<RoleContainer> = [RoleContainer::Realm]
        .into_iter()
        .chain(
            clients
                .iter()
                .map(|client| RoleContainer::Client(client.id)),
        )
        .collect();
    stream::iter(containers.into_iter().map(Ok))
        .and_then(|container| async move { tx.roles().list(ctx, container, None, Page::ALL).await })
        .try_fold(Vec::new(), |all: Vec<Role>, roles| async move {
            Ok(all.into_iter().chain(roles).collect())
        })
        .await
}

/// The groups of `organizations`.
pub(super) async fn groups_of(
    tx: &dyn TenantTransaction,
    ctx: RealmContext,
    organizations: &[Organization],
) -> StorageResult<Vec<Group>> {
    let groups = try_join_all(
        organizations
            .iter()
            .map(|organization| organization_groups(tx, ctx, organization.id)),
    )
    .await?;
    Ok(groups.into_iter().flatten().collect())
}
