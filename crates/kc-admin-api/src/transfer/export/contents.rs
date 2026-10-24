use std::collections::{BTreeMap, BTreeSet};

use futures::{TryStreamExt, stream};
use kc_core::Administration;
use kc_model::{
    Client, ClientId, ClientScope, CredentialData, GrantType, Group, GroupId, Realm, Role,
    RoleContainer, RoleId, SecretHash, User, UserOrigin,
};
use kc_storage::{ClientQuery, Page, StorageResult, TenantTransaction, UserQuery};

use super::{ExportOptions, Secrets, Users};

/// What a realm holds that its document shows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Contents {
    pub realm: Realm,
    /// What the realm's admins administer, which decides its built-in admin roles.
    pub administration: Administration,
    pub scopes: Vec<ClientScope>,
    pub clients: Vec<Client>,
    /// Realm roles and the clients' roles.
    pub roles: Vec<Role>,
    /// Realm groups.
    pub groups: Vec<Group>,
    /// The roles granted directly to the service accounts of clients using the client
    /// credentials grant.
    pub service_accounts: BTreeMap<ClientId, BTreeSet<RoleId>>,
    /// Local users, when exported.
    pub users: Vec<UserContents>,
}

/// A local user with what a document shows of them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserContents {
    pub user: User,
    /// Direct role mappings.
    pub roles: BTreeSet<RoleId>,
    /// Direct memberships.
    pub groups: BTreeSet<GroupId>,
    /// The password's hash, when secrets are exported.
    pub password: Option<SecretHash>,
}

impl Contents {
    pub async fn load(
        tx: &dyn TenantTransaction,
        realm: Realm,
        administration: Administration,
        options: ExportOptions,
    ) -> StorageResult<Self> {
        let ctx = realm.context();
        let clients = tx
            .clients()
            .search(ctx, &ClientQuery::default(), Page::ALL)
            .await?;
        let containers: Vec<RoleContainer> = [RoleContainer::Realm]
            .into_iter()
            .chain(
                clients
                    .iter()
                    .map(|client| RoleContainer::Client(client.id)),
            )
            .collect();
        let roles = stream::iter(containers.into_iter().map(Ok))
            .and_then(
                |container| async move { tx.roles().list(ctx, container, None, Page::ALL).await },
            )
            .try_fold(Vec::new(), |all: Vec<Role>, roles| async move {
                Ok(all.into_iter().chain(roles).collect())
            })
            .await?;
        let with_accounts: Vec<ClientId> = clients
            .iter()
            .filter(|client| {
                client
                    .oidc()
                    .is_some_and(|oidc| oidc.grant_types.contains(&GrantType::ClientCredentials))
            })
            .map(|client| client.id)
            .collect();
        let service_accounts = stream::iter(with_accounts.into_iter().map(Ok))
            .and_then(|client| async move {
                let Some(account) = tx.users().get_service_account(ctx, client).await? else {
                    return Ok(None);
                };
                let roles = tx.users().role_mappings(ctx, account.id).await?;
                Ok(Some((client, roles)))
            })
            .try_filter_map(|account| async move { Ok(account) })
            .try_collect()
            .await?;
        let users = match options.users {
            Users::Omitted => Vec::new(),
            Users::Included => load_users(tx, &realm, options.secrets).await?,
        };
        Ok(Self {
            scopes: tx.client_scopes().list(ctx).await?,
            groups: tx.groups().search(ctx, "", Page::ALL).await?,
            clients,
            roles,
            service_accounts,
            users,
            realm,
            administration,
        })
    }
}

async fn load_users(
    tx: &dyn TenantTransaction,
    realm: &Realm,
    secrets: Secrets,
) -> StorageResult<Vec<UserContents>> {
    let ctx = realm.context();
    let users: Vec<User> = tx
        .users()
        .search(ctx, &UserQuery::default(), Page::ALL)
        .await?
        .into_iter()
        .filter(|user| user.origin == UserOrigin::Local)
        .collect();
    stream::iter(users.into_iter().map(Ok))
        .and_then(|user| async move {
            let password = match secrets {
                Secrets::Omitted => None,
                Secrets::Hashed => tx
                    .credentials()
                    .list_for_user(ctx, user.id)
                    .await?
                    .into_iter()
                    .find_map(|credential| match credential.data {
                        CredentialData::Password(hash) => Some(hash),
                        _ => None,
                    }),
            };
            Ok(UserContents {
                roles: tx.users().role_mappings(ctx, user.id).await?,
                groups: tx.users().group_memberships(ctx, user.id).await?,
                password,
                user,
            })
        })
        .try_collect()
        .await
}
