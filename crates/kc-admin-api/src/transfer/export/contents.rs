use std::collections::{BTreeMap, BTreeSet};

use futures::future::BoxFuture;
use futures::future::try_join_all;
use futures::{TryStreamExt, stream};
use kc_core::Administration;
use kc_model::authz::{AdminPermission, Grant, Policy, PolicyOwner, PolicyRule, Targets};
use kc_model::{
    Alias, AuthenticationFlowId, Client, ClientId, ClientScope, CredentialData, ExtensionModule,
    FederatedIdentity, GrantType, Group, GroupId, IdentityProvider, IdentityProviderMapper,
    LocalizedTexts, Organization, OrganizationMember, Realm, RealmContext, RealmExtension, Role,
    RoleContainer, RoleId, SecretHash, User, UserConsent, UserId, UserOrigin, Username,
};
use kc_storage::{ClientQuery, Page, StorageResult, TenantTransaction, UserQuery};

use super::authorization::ServerContents;
use super::{ExportOptions, Secrets, Users};
use crate::transfer::snapshot::organization_groups;
use kc_model::resource_server::ServerContext;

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
    pub policies: Vec<Policy>,
    pub permissions: Vec<AdminPermission>,
    /// The users policies and permissions name, by id.
    pub usernames: BTreeMap<UserId, Username>,
    pub organizations: Vec<Organization>,
    /// The groups of the realm's organizations.
    pub organization_groups: Vec<Group>,
    /// The realm's flows, which identity providers name.
    pub flows: BTreeMap<AuthenticationFlowId, Alias>,
    pub identity_providers: Vec<IdentityProvider>,
    pub idp_mappers: Vec<IdentityProviderMapper>,
    pub localization: Vec<LocalizedTexts>,
    /// What the clients acting as resource servers hold.
    pub servers: BTreeMap<ClientId, ServerContents>,
    /// The WebAssembly components installed in the realm.
    pub extensions: Vec<RealmExtension>,
    /// The modules they run.
    pub modules: Vec<ExtensionModule>,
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
    /// Links to the user's accounts at identity providers.
    pub links: Vec<FederatedIdentity>,
    pub consents: Vec<UserConsent>,
    pub memberships: Vec<OrganizationMember>,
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
        let policies = tx.policies().list(ctx, PolicyOwner::Realm).await?;
        let permissions = tx.admin_permissions().list(ctx).await?;
        let servers = servers(tx, ctx, &clients).await?;
        let usernames = usernames(tx, ctx, &policies, &permissions, &servers).await?;
        let organizations = tx.organizations().search(ctx, None, Page::ALL).await?;
        let organization_groups = try_join_all(
            organizations
                .iter()
                .map(|organization| organization_groups(tx, ctx, organization.id)),
        )
        .await?
        .into_iter()
        .flatten()
        .collect();
        let (extensions, modules) = super::extensions::load(tx, ctx).await?;
        Ok(Self {
            flows: tx
                .authentication_flows()
                .list(ctx)
                .await?
                .into_iter()
                .map(|flow| (flow.id, flow.alias))
                .collect(),
            identity_providers: tx.identity_providers().list(ctx, None, Page::ALL).await?,
            idp_mappers: tx.identity_provider_mappers().list(ctx).await?,
            localization: localization(tx, ctx).await?,
            servers,
            policies,
            permissions,
            usernames,
            organizations,
            organization_groups,
            scopes: tx.client_scopes().list(ctx).await?,
            groups: tx.groups().search(ctx, "", Page::ALL).await?,
            clients,
            roles,
            service_accounts,
            users,
            extensions,
            modules,
            realm,
            administration,
        })
    }
}

/// The users the realm's policies and permissions and the resource servers' policies name,
/// by id.
async fn usernames(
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
async fn servers(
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
async fn localization(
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

/// Users read from storage per page while exporting.
const USER_PAGE: u32 = 500;

/// Every local user of `realm`, read page by page; boxed as `Send`, so the futures awaiting it
/// stay `Send` for every lifetime.
fn load_users<'a>(
    tx: &'a dyn TenantTransaction,
    realm: &'a Realm,
    secrets: Secrets,
) -> BoxFuture<'a, StorageResult<Vec<UserContents>>> {
    let start = Reading {
        tx,
        ctx: realm.context(),
        secrets,
        position: Position::Start,
    };
    Box::pin(stream::try_unfold(start, next_page).try_concat())
}

/// Where reading users page by page stands.
struct Reading<'a> {
    tx: &'a dyn TenantTransaction,
    ctx: RealmContext,
    secrets: Secrets,
    position: Position,
}

/// The page reading users goes on with.
#[derive(Debug, Clone)]
enum Position {
    Start,
    After(Username),
    /// The last page was read.
    End,
}

/// The users of the page `reading` stands at, and where reading goes on.
async fn next_page(
    reading: Reading<'_>,
) -> StorageResult<Option<(Vec<UserContents>, Reading<'_>)>> {
    let after = match &reading.position {
        Position::End => return Ok(None),
        Position::Start => None,
        Position::After(username) => Some(username.clone()),
    };
    let read = users_after(reading.tx, reading.ctx, after, Page::first(USER_PAGE)).await?;
    let position = read
        .last()
        .filter(|_| read.len() == USER_PAGE as usize)
        .map_or(Position::End, |last| Position::After(last.username.clone()));
    let users = UserContents::of_local(reading.tx, reading.ctx, read, reading.secrets).await?;
    Ok(Some((
        users,
        Reading {
            position,
            ..reading
        },
    )))
}

/// Up to `page` users of the realm after `after`, by username; service accounts are left out.
pub async fn users_after(
    tx: &dyn TenantTransaction,
    ctx: RealmContext,
    after: Option<Username>,
    page: Page,
) -> StorageResult<Vec<User>> {
    let query = UserQuery {
        after,
        ..UserQuery::default()
    };
    tx.users().search(ctx, &query, page).await
}

impl UserContents {
    /// What a document shows of the local users among `users`.
    pub async fn of_local(
        tx: &dyn TenantTransaction,
        ctx: RealmContext,
        users: Vec<User>,
        secrets: Secrets,
    ) -> StorageResult<Vec<Self>> {
        let local = users
            .into_iter()
            .filter(|user| user.origin == UserOrigin::Local);
        stream::iter(local.map(Ok))
            .and_then(|user| async move {
                let password = match secrets {
                    Secrets::Omitted => None,
                    Secrets::Included => tx
                        .credentials()
                        .list_for_user(ctx, user.id)
                        .await?
                        .into_iter()
                        .find_map(|credential| match credential.data {
                            CredentialData::Password(hash) => Some(hash),
                            _ => None,
                        }),
                };
                Ok(Self {
                    roles: tx.users().role_mappings(ctx, user.id).await?,
                    groups: tx.users().group_memberships(ctx, user.id).await?,
                    links: tx
                        .federated_identities()
                        .list_for_user(ctx, user.id)
                        .await?,
                    consents: tx.user_consents().list_for_user(ctx, user.id).await?,
                    memberships: tx.organizations().memberships_of(ctx, user.id).await?,
                    password,
                    user,
                })
            })
            .try_collect()
            .await
    }
}
