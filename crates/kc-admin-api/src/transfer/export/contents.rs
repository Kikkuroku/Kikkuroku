use std::collections::{BTreeMap, BTreeSet};

use futures::{TryStreamExt, stream};
use kc_core::Administration;
use kc_model::authz::{AdminPermission, Grant, Policy, PolicyRule, Targets};
use kc_model::{
    Alias, AuthenticationFlowId, Client, ClientId, ClientScope, CredentialData, FederatedIdentity,
    GrantType, Group, GroupId, IdentityProvider, IdentityProviderMapper, LocalizedTexts,
    OrganizationId, Realm, RealmContext, Role, RoleContainer, RoleId, SecretHash, User,
    UserConsent, UserId, UserOrigin, Username,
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
    pub policies: Vec<Policy>,
    pub permissions: Vec<AdminPermission>,
    /// The users policies and permissions name, by id.
    pub usernames: BTreeMap<UserId, Username>,
    /// The realm's organizations, which permissions may name.
    pub organizations: BTreeMap<OrganizationId, Alias>,
    /// The realm's flows, which identity providers name.
    pub flows: BTreeMap<AuthenticationFlowId, Alias>,
    pub identity_providers: Vec<IdentityProvider>,
    pub idp_mappers: Vec<IdentityProviderMapper>,
    pub localization: Vec<LocalizedTexts>,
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
        let policies = tx.policies().list(ctx).await?;
        let permissions = tx.admin_permissions().list(ctx).await?;
        let named = named_users(&policies, &permissions);
        let usernames = stream::iter(named.into_iter().map(Ok))
            .and_then(|id| async move {
                let user = tx.users().get(ctx, id).await?;
                Ok(user.map(|user| (user.id, user.username)))
            })
            .try_filter_map(|user| async move { Ok(user) })
            .try_collect()
            .await?;
        let organizations = tx
            .organizations()
            .search(ctx, None, Page::ALL)
            .await?
            .into_iter()
            .map(|organization| (organization.id, organization.alias))
            .collect();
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
            policies,
            permissions,
            usernames,
            organizations,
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
            Ok(UserContents {
                roles: tx.users().role_mappings(ctx, user.id).await?,
                groups: tx.users().group_memberships(ctx, user.id).await?,
                links: tx
                    .federated_identities()
                    .list_for_user(ctx, user.id)
                    .await?,
                consents: tx.user_consents().list_for_user(ctx, user.id).await?,
                password,
                user,
            })
        })
        .try_collect()
        .await
}
