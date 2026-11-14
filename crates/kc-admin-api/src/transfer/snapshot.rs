use std::collections::{BTreeMap, BTreeSet};

use futures::future::{BoxFuture, try_join_all};
use futures::{TryFutureExt, TryStreamExt, stream};
mod servers;

use kc_model::authz::{AdminPermission, Policy, PolicyOwner, Targets};
use kc_model::vocabulary::separator::GROUP_PATH;
use kc_model::{
    Alias, AuthenticationFlowId, Client, ClientId, ClientIdentifier, ClientScope, Group, GroupName,
    IdentityProvider, IdentityProviderMapper, Locale, LocalizedTexts, MapperName, Organization,
    OrganizationId, PermissionName, PolicyName, Realm, RealmContext, Role, RoleContainer, RoleId,
    RoleName, ScopeName, UserId, Username,
};
use kc_storage::{ClientQuery, GroupParent, Page, StorageResult, TenantTransaction};

pub use self::servers::ServerSnapshot;
use self::servers::servers;
use super::document::{GrantDocument, RealmDocument, RuleDocument};

/// A group by the names from the root down to it.
pub type GroupPath = Vec<GroupName>;

/// A role by its client's `clientId` (none for realm roles) and its name.
pub type RoleKey = (Option<ClientIdentifier>, RoleName);

/// What a realm holds that a document can refer to, collide with or leave out, by natural key.
/// Users are only those a document names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Snapshot {
    pub realm: Realm,
    pub scopes: BTreeMap<ScopeName, ClientScope>,
    pub clients: BTreeMap<ClientIdentifier, Client>,
    pub roles: BTreeMap<RoleKey, Role>,
    /// Realm groups.
    pub groups: BTreeMap<GroupPath, Group>,
    pub users: BTreeMap<Username, UserId>,
    /// The service accounts of the clients a document names.
    pub service_accounts: BTreeMap<ClientId, ServiceAccount>,
    /// Aliases of the realm's enabled required actions.
    pub enabled_actions: BTreeSet<Alias>,
    pub organizations: BTreeMap<Alias, Organization>,
    /// The groups of the organizations a document names, by organization alias and path.
    pub organization_groups: BTreeMap<Alias, BTreeMap<GroupPath, Group>>,
    pub policies: BTreeMap<PolicyName, Policy>,
    pub permissions: BTreeMap<PermissionName, AdminPermission>,
    /// The realm's authentication flows, which identity providers name.
    pub flows: BTreeMap<Alias, AuthenticationFlowId>,
    pub identity_providers: BTreeMap<Alias, IdentityProvider>,
    /// The mappers of the realm's identity providers by provider alias and name.
    pub idp_mappers: BTreeMap<Alias, BTreeMap<MapperName, IdentityProviderMapper>>,
    pub localization: BTreeMap<Locale, LocalizedTexts>,
    /// What the resource servers among the clients a document names hold.
    pub servers: BTreeMap<ClientId, ServerSnapshot>,
}

/// A client's service account with the roles granted to it directly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceAccount {
    pub user: UserId,
    pub roles: BTreeSet<RoleId>,
}

impl Snapshot {
    /// Reads what `document` may refer to from `realm`.
    pub async fn load(
        tx: &dyn TenantTransaction,
        realm: Realm,
        document: &RealmDocument,
    ) -> StorageResult<Self> {
        let ctx = realm.context();
        let scopes = tx
            .client_scopes()
            .list(ctx)
            .await?
            .into_iter()
            .map(|scope| (scope.name.clone(), scope))
            .collect();
        let clients: BTreeMap<ClientIdentifier, Client> = tx
            .clients()
            .search(ctx, &ClientQuery::default(), Page::ALL)
            .await?
            .into_iter()
            .map(|client| (client.client_id.clone(), client))
            .collect();
        let containers = [(None, RoleContainer::Realm)]
            .into_iter()
            .chain(clients.iter().map(|(client_id, client)| {
                (Some(client_id.clone()), RoleContainer::Client(client.id))
            }));
        let roles = stream::iter(containers.map(Ok))
            .and_then(|(owner, container)| async move {
                let roles = tx.roles().list(ctx, container, None, Page::ALL).await?;
                Ok(roles
                    .into_iter()
                    .map(move |role| ((owner.clone(), role.name.clone()), role)))
            })
            .try_fold(BTreeMap::new(), |all, roles| async move {
                Ok(all.into_iter().chain(roles).collect())
            })
            .await?;
        let groups = group_paths(tx.groups().search(ctx, "", Page::ALL).await?);
        let users = stream::iter(named_users(document).map(Ok))
            .and_then(|username| async move {
                let user = tx.users().get_by_username(ctx, username).await?;
                Ok(user.map(|user| (user.username, user.id)))
            })
            .try_filter_map(|user| async move { Ok(user) })
            .try_collect()
            .await?;
        let named: Vec<ClientId> = document
            .clients
            .iter()
            .filter_map(|named| clients.get(&named.client_id).map(|client| client.id))
            .collect();
        let servers = servers(tx, ctx, named.iter().copied()).await?;
        let service_accounts = stream::iter(named.into_iter().map(Ok))
            .and_then(|client| async move {
                let Some(user) = tx.users().get_service_account(ctx, client).await? else {
                    return Ok(None);
                };
                let roles = tx.users().role_mappings(ctx, user.id).await?;
                Ok(Some((
                    client,
                    ServiceAccount {
                        user: user.id,
                        roles,
                    },
                )))
            })
            .try_filter_map(|account| async move { Ok(account) })
            .try_collect()
            .await?;
        let enabled_actions = enabled_actions(tx, ctx).await?;
        let (organizations, policies, permissions) = authorization(tx, ctx).await?;
        let named = named_organizations(document)
            .filter_map(|alias| organizations.get(alias))
            .map(|organization| {
                organization_groups(tx, ctx, organization.id)
                    .map_ok(|groups| (organization.alias.clone(), group_paths(groups)))
            });
        let organization_groups = try_join_all(named).await?.into_iter().collect();
        let (flows, identity_providers, idp_mappers) = brokering(tx, ctx).await?;
        Ok(Self {
            realm,
            scopes,
            clients,
            roles,
            groups,
            users,
            service_accounts,
            enabled_actions,
            organizations,
            organization_groups,
            policies,
            permissions,
            flows,
            identity_providers,
            idp_mappers,
            localization: localization(tx, ctx).await?,
            servers,
        })
    }
}

/// The aliases of the realm's enabled required actions.
async fn enabled_actions(
    tx: &dyn TenantTransaction,
    ctx: RealmContext,
) -> StorageResult<BTreeSet<Alias>> {
    Ok(tx
        .required_actions()
        .list(ctx)
        .await?
        .into_iter()
        .filter(|action| action.enabled)
        .map(|action| action.alias)
        .collect())
}

type Brokering = (
    BTreeMap<Alias, AuthenticationFlowId>,
    BTreeMap<Alias, IdentityProvider>,
    BTreeMap<Alias, BTreeMap<MapperName, IdentityProviderMapper>>,
);

/// The realm's flows by alias, and its identity providers and their mappers.
async fn brokering(tx: &dyn TenantTransaction, ctx: RealmContext) -> StorageResult<Brokering> {
    let flows = tx
        .authentication_flows()
        .list(ctx)
        .await?
        .into_iter()
        .map(|flow| (flow.alias, flow.id))
        .collect();
    let providers = tx
        .identity_providers()
        .list(ctx, None, Page::ALL)
        .await?
        .into_iter()
        .map(|provider| (provider.alias.clone(), provider))
        .collect();
    let mappers = tx
        .identity_provider_mappers()
        .list(ctx)
        .await?
        .into_iter()
        .fold(
            BTreeMap::new(),
            |mut by_provider: BTreeMap<Alias, BTreeMap<MapperName, IdentityProviderMapper>>,
             mapper| {
                by_provider
                    .entry(mapper.identity_provider.clone())
                    .or_default()
                    .insert(mapper.name.clone(), mapper);
                by_provider
            },
        );
    Ok((flows, providers, mappers))
}

/// The realm's texts by locale.
async fn localization(
    tx: &dyn TenantTransaction,
    ctx: RealmContext,
) -> StorageResult<BTreeMap<Locale, LocalizedTexts>> {
    let locales = tx.localizations().locales(ctx).await?;
    stream::iter(locales.into_iter().map(Ok))
        .and_then(|locale| async move { tx.localizations().get(ctx, &locale).await })
        .try_filter_map(|texts| async move { Ok(texts.map(|texts| (texts.locale.clone(), texts))) })
        .try_collect()
        .await
}

/// The realm's organizations by alias, and its policies and permissions by name.
async fn authorization(
    tx: &dyn TenantTransaction,
    ctx: RealmContext,
) -> StorageResult<(
    BTreeMap<Alias, Organization>,
    BTreeMap<PolicyName, Policy>,
    BTreeMap<PermissionName, AdminPermission>,
)> {
    let organizations = tx
        .organizations()
        .search(ctx, None, Page::ALL)
        .await?
        .into_iter()
        .map(|organization| (organization.alias.clone(), organization))
        .collect();
    let policies = tx
        .policies()
        .list(ctx, PolicyOwner::Realm)
        .await?
        .into_iter()
        .map(|policy| (policy.name.clone(), policy))
        .collect();
    let permissions = tx
        .admin_permissions()
        .list(ctx)
        .await?
        .into_iter()
        .map(|permission| (permission.name.clone(), permission))
        .collect();
    Ok((organizations, policies, permissions))
}

/// The users `document` names: its own and those its policies and permissions are about.
fn named_users(document: &RealmDocument) -> impl Iterator<Item = &Username> {
    let ruled = document
        .policies
        .iter()
        .filter_map(|policy| match &policy.rule {
            RuleDocument::Users(users) => Some(users),
            _ => None,
        })
        .flatten();
    let granted = document
        .permissions
        .iter()
        .filter_map(|permission| match &permission.grant {
            GrantDocument::Users {
                targets: Targets::Only(users),
                ..
            } => Some(users),
            _ => None,
        })
        .flatten();
    let served = document
        .clients
        .iter()
        .filter_map(|client| client.authorization.as_ref())
        .flat_map(|authorization| &authorization.policies)
        .filter_map(|policy| match &policy.rule {
            RuleDocument::Users(users) => Some(users),
            _ => None,
        })
        .flatten();
    let named: BTreeSet<&Username> = document
        .users
        .iter()
        .map(|user| &user.username)
        .chain(ruled)
        .chain(granted)
        .chain(served)
        .collect();
    named.into_iter()
}

/// The organizations `document` names: its own and those its users are members of.
fn named_organizations(document: &RealmDocument) -> impl Iterator<Item = &Alias> {
    let named: BTreeSet<&Alias> = document
        .organizations
        .iter()
        .map(|organization| &organization.alias)
        .chain(
            document
                .users
                .iter()
                .flat_map(|user| user.organizations.keys()),
        )
        .collect();
    named.into_iter()
}

/// Every group of `organization`, each before its subgroups.
pub(crate) fn organization_groups(
    tx: &dyn TenantTransaction,
    ctx: RealmContext,
    organization: OrganizationId,
) -> BoxFuture<'_, StorageResult<Vec<Group>>> {
    below(tx, ctx, GroupParent::Organization(organization))
}

/// The groups below `parent` at any depth, each before its subgroups; boxed as `Send` for the
/// recursion.
fn below(
    tx: &dyn TenantTransaction,
    ctx: RealmContext,
    parent: GroupParent,
) -> BoxFuture<'_, StorageResult<Vec<Group>>> {
    Box::pin(async move {
        let children = tx
            .groups()
            .list_children(ctx, parent, None, Page::ALL)
            .await?;
        let nested = try_join_all(
            children
                .iter()
                .map(|child| below(tx, ctx, GroupParent::Group(child.id))),
        )
        .await?;
        Ok(children
            .into_iter()
            .chain(nested.into_iter().flatten())
            .collect())
    })
}

/// `/a/b`.
pub(crate) fn display_path(path: &GroupPath) -> String {
    path.iter()
        .flat_map(|name| [GROUP_PATH.to_string(), name.to_string()])
        .collect()
}

/// Every group of `groups` whose ancestors are all among them, by path.
pub fn group_paths(groups: Vec<Group>) -> BTreeMap<GroupPath, Group> {
    let paths: Vec<Option<GroupPath>> = {
        let by_id: BTreeMap<_, &Group> = groups.iter().map(|group| (group.id, group)).collect();
        groups
            .iter()
            .map(|group| path_of(&by_id, group, groups.len()))
            .collect()
    };
    paths
        .into_iter()
        .zip(groups)
        .filter_map(|(path, group)| path.map(|path| (path, group)))
        .collect()
}

/// Names from the root to `group`; `None` when an ancestor is missing or the parents form a
/// cycle (more than `limit` steps).
fn path_of(
    by_id: &BTreeMap<kc_model::GroupId, &Group>,
    group: &Group,
    limit: usize,
) -> Option<GroupPath> {
    let ancestry = std::iter::successors(Some(Some(group)), |current| {
        current.and_then(|group| group.parent_id.map(|parent| by_id.get(&parent).copied()))
    })
    .take(limit.saturating_add(1))
    .collect::<Option<Vec<&Group>>>()?;
    let reaches_root = ancestry.last().is_some_and(|top| top.parent_id.is_none());
    reaches_root.then(|| {
        ancestry
            .iter()
            .rev()
            .map(|group| group.name.clone())
            .collect()
    })
}

#[cfg(test)]
mod tests {
    use kc_model::{GroupId, RealmId, TenantContext, TenantId};

    use super::*;

    fn group(name: &str, parent: Option<GroupId>) -> Group {
        let realm = TenantContext::new(TenantId::generate()).realm(RealmId::generate());
        Group {
            parent_id: parent,
            ..Group::new(GroupId::generate(), realm, name.parse().unwrap())
        }
    }

    fn names(path: &GroupPath) -> Vec<&str> {
        path.iter().map(GroupName::as_str).collect()
    }

    #[test]
    fn paths_follow_the_parents_up_to_the_root() {
        let staff = group("staff", None);
        let leads = group("leads", Some(staff.id));
        let orphan = group("orphan", Some(GroupId::generate()));
        let paths = group_paths(vec![leads.clone(), staff.clone(), orphan]);
        let found: Vec<(Vec<&str>, GroupId)> = paths
            .iter()
            .map(|(path, group)| (names(path), group.id))
            .collect();
        assert_eq!(
            found,
            [
                (vec!["staff"], staff.id),
                (vec!["staff", "leads"], leads.id)
            ]
        );
    }
}
