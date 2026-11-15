mod sources;
mod users;

use std::collections::{BTreeMap, BTreeSet};

use futures::future::try_join_all;
use futures::{TryStreamExt, stream};
use kc_core::Administration;
use kc_model::authz::{AdminPermission, Policy, PolicyOwner};
use kc_model::{
    Alias, AuthenticationFlowId, Client, ClientId, ClientScope, ExtensionModule, FederatedIdentity,
    GrantType, Group, GroupId, IdentityProvider, IdentityProviderMapper, LocalizedTexts,
    Organization, OrganizationMember, Realm, RealmExtension, Role, RoleContainer, RoleId,
    SecretHash, User, UserConsent, UserId, Username,
};
use kc_storage::{ClientQuery, Page, StorageResult, TenantTransaction};

use super::authorization::ServerContents;
use super::{ExportOptions, Users};
use crate::transfer::snapshot::organization_groups;

use self::sources::{localization, servers, usernames};
use self::users::load_users;
pub use self::users::users_after;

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
