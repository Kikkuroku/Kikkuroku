//! Keycloak's realm import (`POST /admin/realms`) as a sequence of native calls.

mod representation;

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;

use axum::Json;
use axum::http::header::LOCATION;
use axum::http::{Method, StatusCode};
use axum::response::{IntoResponse, Response};
use futures::future::BoxFuture;
use futures::{TryStreamExt, stream};
use kc_admin_api::representation::{ClientScopeRepresentation, UserRepresentation};
use kc_model::GroupId;

use crate::clients::{KcClient, client_ids, create_client};
use crate::context::TenantCtx;
use crate::error::CompatError;
use crate::groups::create_group;
use crate::native::Native;
use crate::roles::{Owner, create_role, link_roles, parts, role_names, role_path_of};
use crate::users::create_user;
use crate::vocabulary::segment;
pub(crate) use representation::KcRealmImport;
use representation::{KcClientScope, KcGroupImport, KcRoleImport, KcUserImport, RoleNames};

const UNKNOWN_CLIENT: &str = "a reference names an unknown client";

/// Internal client ids by `clientId`.
type ClientIds = BTreeMap<String, String>;

/// Creates the realm, then moves in what the document holds; when a step fails, the realm is
/// deleted again.
pub(crate) async fn import(
    TenantCtx(tenant): TenantCtx,
    Json(document): Json<KcRealmImport>,
) -> Result<Response, CompatError> {
    let name = document.realm.clone();
    tenant
        .empty(Method::POST, &[], Some(&document.native_realm()?))
        .await?;
    if let Err(err) = fill(&tenant.realm(&name), document).await {
        if let Err(cleanup) = tenant.empty(Method::DELETE, &[&name], None::<&()>).await {
            tracing::warn!(?cleanup, realm = %name, "removing a failed realm import failed");
        }
        return Err(err);
    }
    Ok((StatusCode::CREATED, [(LOCATION, tenant.location(&[&name]))]).into_response())
}

async fn fill(native: &Native, document: KcRealmImport) -> Result<(), CompatError> {
    import_client_scopes(native, &document.client_scopes).await?;
    import_roles(native, &Owner::Realm, &document.roles.realm).await?;
    let existing = client_ids(native).await?;
    let clients = import_clients(native, document.clients, &existing).await?;
    let client_roles = imported_client_roles(&document.roles.client, &existing, &clients);
    each(&client_roles, |(owner, roles)| {
        import_roles(native, owner, roles)
    })
    .await?;
    import_composites(native, &Owner::Realm, &document.roles.realm, &clients).await?;
    each(&client_roles, |(owner, roles)| {
        import_composites(native, owner, roles, &clients)
    })
    .await?;
    import_groups(native, &document.groups, None, &clients).await?;
    each(document.users, |user| import_user(native, user, &clients)).await
}

/// Runs `step` for each item in order, stopping at the first failure.
async fn each<T, F, Fut>(items: impl IntoIterator<Item = T>, step: F) -> Result<(), CompatError>
where
    F: FnMut(T) -> Fut,
    Fut: Future<Output = Result<(), CompatError>>,
{
    stream::iter(items.into_iter().map(Ok))
        .try_for_each(step)
        .await
}

/// Creates the OpenID Connect scopes the realm lacks.
async fn import_client_scopes(
    native: &Native,
    scopes: &[KcClientScope],
) -> Result<(), CompatError> {
    let existing: Vec<ClientScopeRepresentation> = native
        .collect(&[segment::CLIENT_SCOPES], &[], 0, None)
        .await?;
    each(missing_scopes(scopes, &existing)?, |scope| async move {
        native
            .expect::<ClientScopeRepresentation>(
                Method::POST,
                &[segment::CLIENT_SCOPES],
                &[],
                Some(&scope),
            )
            .await
            .map(|_| ())
    })
    .await
}

/// The OpenID Connect scopes of `scopes` that `existing` lacks, as native scopes.
fn missing_scopes(
    scopes: &[KcClientScope],
    existing: &[ClientScopeRepresentation],
) -> Result<Vec<ClientScopeRepresentation>, CompatError> {
    let names: BTreeSet<String> = existing
        .iter()
        .map(|scope| scope.name.to_string())
        .collect();
    scopes
        .iter()
        .filter(|scope| scope.is_openid_connect() && !names.contains(&scope.name))
        .map(KcClientScope::to_native)
        .collect()
}

/// Creates the roles of `owner` the realm lacks, without composites.
async fn import_roles(
    native: &Native,
    owner: &Owner,
    roles: &[KcRoleImport],
) -> Result<(), CompatError> {
    let existing = role_names(native, owner).await?;
    each(missing_roles(roles, &existing), |role| async move {
        create_role(native, owner, role.role.clone())
            .await
            .map(|_| ())
    })
    .await
}

/// The roles of `roles` whose names `existing` lacks.
fn missing_roles<'a>(
    roles: &'a [KcRoleImport],
    existing: &BTreeSet<String>,
) -> Vec<&'a KcRoleImport> {
    roles
        .iter()
        .filter(|role| role.name().is_some_and(|name| !existing.contains(name)))
        .collect()
}

/// Creates the clients the realm lacks, Keycloak-only ones aside; the realm's clients after.
async fn import_clients(
    native: &Native,
    clients: Vec<KcClient>,
    existing: &ClientIds,
) -> Result<ClientIds, CompatError> {
    each(missing_clients(clients, existing), |client| async move {
        create_client(native, client).await.map(|_| ())
    })
    .await?;
    client_ids(native).await
}

/// The clients of `clients` that `existing` lacks, Keycloak's own aside.
fn missing_clients(clients: Vec<KcClient>, existing: &ClientIds) -> Vec<KcClient> {
    clients
        .into_iter()
        .filter(|client| {
            client
                .client_id()
                .is_some_and(|id| is_new_client(id, existing))
        })
        .collect()
}

/// Whether the client `client_id` is neither in the realm already nor one of Keycloak's own.
fn is_new_client(client_id: &str, existing: &ClientIds) -> bool {
    !existing.contains_key(client_id) && !representation::is_keycloak_only(client_id)
}

/// The roles of the clients the import created, each with its client as owner. Clients the
/// realm had before keep their own roles; Keycloak-only clients were not created.
fn imported_client_roles<'a>(
    roles: &'a BTreeMap<String, Vec<KcRoleImport>>,
    existing: &ClientIds,
    clients: &ClientIds,
) -> Vec<(Owner, &'a [KcRoleImport])> {
    roles
        .iter()
        .filter(|(client_id, _)| !existing.contains_key(*client_id))
        .filter_map(|(client_id, roles)| {
            Some((client_owner(clients, client_id)?, roles.as_slice()))
        })
        .collect()
}

/// The owner of the roles of the client `client_id`, when the realm has that client.
fn client_owner(clients: &ClientIds, client_id: &str) -> Option<Owner> {
    clients.get(client_id).cloned().map(Owner::Client)
}

/// The internal id of the client `client_id`, which the realm must have.
fn internal_client_id<'a>(clients: &'a ClientIds, client_id: &str) -> Result<&'a str, CompatError> {
    clients
        .get(client_id)
        .map(String::as_str)
        .ok_or_else(|| CompatError::status(StatusCode::BAD_REQUEST, UNKNOWN_CLIENT))
}

/// Links the composites of the roles of `owner`, which exist by now.
async fn import_composites(
    native: &Native,
    owner: &Owner,
    roles: &[KcRoleImport],
    clients: &ClientIds,
) -> Result<(), CompatError> {
    each(composite_roles(roles), |(name, composites)| async move {
        let path = role_path_of(native, owner, name, &[segment::COMPOSITES]).await?;
        link_names(native, &parts(&path), composites, clients).await
    })
    .await
}

/// The names of the composite roles of `roles`, each with its composites.
fn composite_roles(roles: &[KcRoleImport]) -> Vec<(&str, &RoleNames)> {
    roles
        .iter()
        .filter_map(|role| Some((role.name()?, role.composites.as_ref()?)))
        .collect()
}

/// Links the roles `names` names below `prefix`, one native call per role.
async fn link_names(
    native: &Native,
    prefix: &[&str],
    names: &RoleNames,
    clients: &ClientIds,
) -> Result<(), CompatError> {
    each(names.by_owner(clients)?, |(owner, roles)| async move {
        link_roles(native, prefix, &roles, &owner, Method::PUT)
            .await
            .map(|_| ())
    })
    .await
}

fn import_groups<'a>(
    native: &'a Native,
    groups: &'a [KcGroupImport],
    parent: Option<GroupId>,
    clients: &'a ClientIds,
) -> BoxFuture<'a, Result<(), CompatError>> {
    Box::pin(each(groups, move |group| {
        import_group(native, group, parent, clients)
    }))
}

/// Creates the group below `parent`, maps its roles and imports its subgroups below it.
async fn import_group(
    native: &Native,
    group: &KcGroupImport,
    parent: Option<GroupId>,
    clients: &ClientIds,
) -> Result<(), CompatError> {
    let id = create_group(native, group.group(), parent).await?;
    let mappings = RoleNames::from(group.roles.clone());
    link_names(
        native,
        &[segment::GROUPS, &id, segment::ROLE_MAPPINGS],
        &mappings,
        clients,
    )
    .await?;
    let id = id.parse::<GroupId>().map_err(CompatError::internal)?;
    import_groups(native, &group.sub_groups, Some(id), clients).await
}

/// Creates the user, or finds the service account it stands for, and maps its roles.
async fn import_user(
    native: &Native,
    user: KcUserImport,
    clients: &ClientIds,
) -> Result<(), CompatError> {
    let mappings = RoleNames::from(user.roles);
    let id = match user.service_account_client_id {
        Some(client_id) => service_account(native, clients, &client_id).await?,
        None => create_user(native, user.user).await?,
    };
    link_names(
        native,
        &[segment::USERS, &id, segment::ROLE_MAPPINGS],
        &mappings,
        clients,
    )
    .await
}

async fn service_account(
    native: &Native,
    clients: &ClientIds,
    client_id: &str,
) -> Result<String, CompatError> {
    let client = internal_client_id(clients, client_id)?;
    let account: UserRepresentation = native
        .expect(
            Method::GET,
            &[segment::CLIENTS, client, segment::SERVICE_ACCOUNT_USER],
            &[],
            None::<&()>,
        )
        .await?;
    Ok(account.id.map(|id| id.to_string()).unwrap_or_default())
}
