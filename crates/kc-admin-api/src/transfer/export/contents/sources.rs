use std::collections::{BTreeMap, BTreeSet};

use futures::{TryStreamExt, stream};
use kc_model::authz::{AdminPermission, Grant, Policy, PolicyRule, Targets};
use kc_model::{Client, ClientId, LocalizedTexts, RealmContext, UserId, Username};
use kc_storage::{StorageResult, TenantTransaction};

use super::super::authorization::ServerContents;
use kc_model::resource_server::ServerContext;

/// The users the realm's policies and permissions and the resource servers' policies name,
/// by id.
pub(super) async fn usernames(
    tx: &dyn TenantTransaction,
    ctx: RealmContext,
    policies: &[Policy],
    permissions: &[AdminPermission],
    servers: &BTreeMap<ClientId, ServerContents>,
) -> StorageResult<BTreeMap<UserId, Username>> {
    let policies: Vec<Policy> = policies
        .iter()
        .chain(servers.values().flat_map(|held| &held.policies))
        .cloned()
        .collect();
    stream::iter(named_users(&policies, permissions).into_iter().map(Ok))
        .and_then(|id| async move {
            let user = tx.users().get(ctx, id).await?;
            Ok(user.map(|user| (user.id, user.username)))
        })
        .try_filter_map(|user| async move { Ok(user) })
        .try_collect()
        .await
}

/// What the resource servers among `clients` hold.
pub(super) async fn servers(
    tx: &dyn TenantTransaction,
    ctx: RealmContext,
    clients: &[Client],
) -> StorageResult<BTreeMap<ClientId, ServerContents>> {
    let serving: Vec<ClientId> = clients
        .iter()
        .filter(|client| {
            client
                .oidc()
                .is_some_and(|oidc| oidc.authorization.is_some())
        })
        .map(|client| client.id)
        .collect();
    stream::iter(serving.into_iter().map(Ok))
        .and_then(|client| async move {
            server_contents(tx, ServerContext::new(ctx, client))
                .await
                .map(|held| (client, held))
        })
        .try_collect()
        .await
}

/// What the resource server `server` holds.
async fn server_contents(
    tx: &dyn TenantTransaction,
    server: ServerContext,
) -> StorageResult<ServerContents> {
    Ok(ServerContents {
        scopes: tx.resource_scopes().list(server).await?,
        resources: tx.resources().list(server).await?,
        policies: tx.policies().list(server.realm(), server.owner()).await?,
        permissions: tx.resource_permissions().list(server).await?,
    })
}

/// The realm's texts, by locale.
pub(super) async fn localization(
    tx: &dyn TenantTransaction,
    ctx: RealmContext,
) -> StorageResult<Vec<LocalizedTexts>> {
    let locales = tx.localizations().locales(ctx).await?;
    stream::iter(locales.into_iter().map(Ok))
        .and_then(|locale| async move { tx.localizations().get(ctx, &locale).await })
        .try_filter_map(|texts| async move { Ok(texts) })
        .try_collect()
        .await
}

/// The users `policies` and `permissions` name.
fn named_users(policies: &[Policy], permissions: &[AdminPermission]) -> BTreeSet<UserId> {
    let ruled = policies.iter().filter_map(|policy| match &policy.rule {
        PolicyRule::Users(users) => Some(users),
        _ => None,
    });
    let granted = permissions
        .iter()
        .filter_map(|permission| match &permission.grant {
            Grant::Users {
                targets: Targets::Only(users),
                ..
            } => Some(users),
            _ => None,
        });
    ruled.chain(granted).flatten().copied().collect()
}
