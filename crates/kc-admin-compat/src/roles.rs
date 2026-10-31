use std::collections::{BTreeMap, BTreeSet};

use axum::extract::{Path, Query};
use axum::http::header::LOCATION;
use axum::http::{Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use futures::{TryStreamExt, stream};
use kc_admin_api::representation::{RoleRepresentation, UserRepresentation};
use kc_admin_api::transfer::{RoleDocument, RoleRefs};
use kc_model::{Attributes, RoleName};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::context::Ctx;
use crate::error::CompatError;
use crate::json::{member, text};
use crate::native::Native;
use crate::users::{KcUser, realm_path};
use crate::vocabulary::{SEPARATOR, capture, param, segment};

const NO_ROLE: &str = "role not found";
const NO_NAME: &str = "a role needs a name";

/// Keycloak's `RoleRepresentation`. Unknown members are ignored.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct KcRole {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    description: Option<String>,
    #[serde(default)]
    composite: bool,
    #[serde(default)]
    client_role: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    container_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    attributes: Option<Attributes>,
}

impl KcRole {
    /// The role as a realm document holds it, with `composites`.
    pub(crate) fn into_document(self, composites: RoleRefs) -> Result<RoleDocument, CompatError> {
        let name = self
            .name
            .as_deref()
            .and_then(|name| RoleName::parse(name).ok())
            .ok_or_else(|| CompatError::status(StatusCode::BAD_REQUEST, NO_NAME))?;
        Ok(RoleDocument {
            name,
            description: self.description,
            attributes: self.attributes.unwrap_or_default(),
            composites,
            supervises: RoleRefs::default(),
        })
    }

    fn of(role: RoleRepresentation, realm: &str) -> Self {
        Self {
            id: role.id.map(|id| id.to_string()),
            name: Some(role.name.to_string()),
            description: role.description,
            composite: role.composite,
            client_role: role.client.is_some(),
            container_id: Some(
                role.client
                    .map_or_else(|| realm.to_owned(), |client| client.to_string()),
            ),
            attributes: Some(role.attributes),
        }
    }

    /// Where the role lives: the client or realm its body names, else `fallback`.
    fn owner_or(&self, fallback: &Owner) -> Owner {
        match (&self.container_id, self.client_role) {
            (None, _) => fallback.clone(),
            (Some(client), true) => Owner::Client(client.clone()),
            (Some(_), false) => Owner::Realm,
        }
    }
}

/// Who owns roles: the realm or a client (by internal id).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Owner {
    Realm,
    Client(String),
}

impl Owner {
    /// The realm, or the client the path names.
    pub(crate) fn of(params: &BTreeMap<String, String>) -> Self {
        params
            .get(param::CLIENT)
            .map_or(Self::Realm, |client| Self::Client(client.clone()))
    }

    /// The native path of the owner's roles.
    fn roles(&self) -> Vec<String> {
        match self {
            Self::Realm => vec![segment::ROLES.to_owned()],
            Self::Client(client) => vec![
                segment::CLIENTS.to_owned(),
                client.clone(),
                segment::ROLES.to_owned(),
            ],
        }
    }

    fn matches(&self, role: &RoleRepresentation) -> bool {
        match self {
            Self::Realm => role.client.is_none(),
            Self::Client(client) => role.client.is_some_and(|id| id.to_string() == *client),
        }
    }
}

pub(crate) fn parts(path: &[String]) -> Vec<&str> {
    path.iter().map(String::as_str).collect()
}

/// The owner's role named `name`.
pub(crate) async fn find_role(
    native: &Native,
    owner: &Owner,
    name: &str,
) -> Result<RoleRepresentation, CompatError> {
    let roles = owner.roles();
    let candidates: Vec<RoleRepresentation> = native
        .collect(&parts(&roles), &[(param::SEARCH, name.to_owned())], 0, None)
        .await?;
    candidates
        .into_iter()
        .find(|role| role.name.as_str() == name)
        .ok_or_else(|| CompatError::status(StatusCode::NOT_FOUND, NO_ROLE))
}

/// The internal id of a role a Keycloak client names in a body: its `id`, or its `name` within
/// its container (`owner` when the body does not say).
pub(crate) async fn role_id(
    native: &Native,
    role: &KcRole,
    owner: &Owner,
) -> Result<String, CompatError> {
    match (&role.id, &role.name) {
        (Some(id), _) => Ok(id.clone()),
        (None, Some(name)) => find_role(native, &role.owner_or(owner), name)
            .await
            .map(|found| found.id.map(|id| id.to_string()).unwrap_or_default()),
        (None, None) => Err(CompatError::status(StatusCode::BAD_REQUEST, NO_NAME)),
    }
}

/// Sends `method` to `prefix` followed by the id of each role, one role at a time as the native
/// API links roles.
pub(crate) async fn link_roles(
    native: &Native,
    prefix: &[&str],
    roles: &[KcRole],
    owner: &Owner,
    method: Method,
) -> Result<StatusCode, CompatError> {
    stream::iter(roles.iter().map(Ok))
        .try_for_each(|role| link_role(native, prefix, role, owner, method.clone()))
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn link_role(
    native: &Native,
    prefix: &[&str],
    role: &KcRole,
    owner: &Owner,
    method: Method,
) -> Result<(), CompatError> {
    let id = role_id(native, role, owner).await?;
    let path: Vec<&str> = prefix.iter().copied().chain([id.as_str()]).collect();
    native.empty(method, &path, None::<&()>).await.map(|_| ())
}

fn valid_name(name: &str) -> Result<RoleName, CompatError> {
    RoleName::parse(name).map_err(|_| CompatError::status(StatusCode::BAD_REQUEST, NO_NAME))
}

pub(crate) fn routes(prefix: &str) -> Router<Router> {
    let realm = [prefix, &realm_path()].concat();
    let at = |base: &[&str], rest: &[&str]| {
        base.iter().chain(rest).fold(realm.clone(), |path, part| {
            [&path, SEPARATOR, part].concat()
        })
    };
    let realm_roles = [segment::ROLES];
    let client_roles = [segment::CLIENTS, capture::CLIENT, segment::ROLES];
    [&realm_roles[..], &client_roles[..]]
        .into_iter()
        .fold(Router::new(), |router, base| {
            router
                .route(&at(base, &[]), get(list).post(create))
                .route(
                    &at(base, &[capture::ROLE_NAME]),
                    get(read).put(update).delete(remove),
                )
                .route(
                    &at(base, &[capture::ROLE_NAME, segment::COMPOSITES]),
                    get(composites)
                        .post(add_composites)
                        .delete(remove_composites),
                )
                .route(
                    &at(
                        base,
                        &[capture::ROLE_NAME, segment::COMPOSITES, segment::REALM],
                    ),
                    get(realm_composites),
                )
                .route(
                    &at(
                        base,
                        &[
                            capture::ROLE_NAME,
                            segment::COMPOSITES,
                            segment::CLIENTS,
                            capture::OTHER_CLIENT,
                        ],
                    ),
                    get(client_composites),
                )
                .route(&at(base, &[capture::ROLE_NAME, segment::USERS]), get(users))
        })
}

async fn list(
    Ctx(native): Ctx,
    Path(params): Path<BTreeMap<String, String>>,
    Query(query): Query<BTreeMap<String, String>>,
) -> Result<Json<Vec<KcRole>>, CompatError> {
    let realm = params.get(param::REALM).cloned().unwrap_or_default();
    let owner = Owner::of(&params);
    let filters: Vec<(&'static str, String)> = query
        .get(param::SEARCH)
        .map(|search| (param::SEARCH, search.clone()))
        .into_iter()
        .collect();
    let (first, max) = page(&query);
    let roles: Vec<RoleRepresentation> = native
        .collect(&parts(&owner.roles()), &filters, first, max)
        .await?;
    Ok(Json(
        roles
            .into_iter()
            .map(|role| KcRole::of(role, &realm))
            .collect(),
    ))
}

async fn create(
    Ctx(native): Ctx,
    Path(params): Path<BTreeMap<String, String>>,
    Json(body): Json<KcRole>,
) -> Result<Response, CompatError> {
    let owner = Owner::of(&params);
    let name = create_role(&native, &owner, body).await?;
    let location: Vec<String> = owner.roles().into_iter().chain([name]).collect();
    Ok((
        StatusCode::CREATED,
        [(LOCATION, native.location(&parts(&location)))],
    )
        .into_response())
}

/// Creates `role` of `owner`, without composites; the new role's name.
pub(crate) async fn create_role(
    native: &Native,
    owner: &Owner,
    role: KcRole,
) -> Result<String, CompatError> {
    let name = role
        .name
        .ok_or_else(|| CompatError::status(StatusCode::BAD_REQUEST, NO_NAME))?;
    let native_role = RoleRepresentation {
        id: None,
        name: valid_name(&name)?,
        description: role.description,
        attributes: role.attributes.unwrap_or_default(),
        client: None,
        composite: false,
    };
    native
        .expect::<RoleRepresentation>(
            Method::POST,
            &parts(&owner.roles()),
            &[],
            Some(&native_role),
        )
        .await?;
    Ok(name)
}

async fn read(
    Ctx(native): Ctx,
    Path(params): Path<BTreeMap<String, String>>,
) -> Result<Json<KcRole>, CompatError> {
    let realm = params.get(param::REALM).cloned().unwrap_or_default();
    let role = find_role(&native, &Owner::of(&params), role_name(&params)).await?;
    Ok(Json(KcRole::of(role, &realm)))
}

/// Keycloak's partial update: members left out keep their values.
async fn update(
    Ctx(native): Ctx,
    Path(params): Path<BTreeMap<String, String>>,
    Json(body): Json<KcRole>,
) -> Result<StatusCode, CompatError> {
    let owner = Owner::of(&params);
    let found = find_role(&native, &owner, role_name(&params)).await?;
    let id = found.id.map(|id| id.to_string()).unwrap_or_default();
    let path: Vec<String> = owner.roles().into_iter().chain([id]).collect();
    let read = native.read::<RoleRepresentation>(&parts(&path)).await?;
    let current = read.value;
    let name = body
        .name
        .as_deref()
        .map(valid_name)
        .transpose()?
        .unwrap_or(current.name);
    let updated = RoleRepresentation {
        id: None,
        name,
        description: body.description.or(current.description),
        attributes: body.attributes.unwrap_or(current.attributes),
        client: None,
        composite: false,
    };
    native
        .replace(&parts(&path), &updated, read.version.as_ref())
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn remove(
    Ctx(native): Ctx,
    Path(params): Path<BTreeMap<String, String>>,
) -> Result<StatusCode, CompatError> {
    let path = role_path(&native, &params, &[]).await?;
    native
        .empty(Method::DELETE, &parts(&path), None::<&()>)
        .await
}

/// The native path of the addressed role followed by `rest`.
async fn role_path(
    native: &Native,
    params: &BTreeMap<String, String>,
    rest: &[&str],
) -> Result<Vec<String>, CompatError> {
    role_path_of(native, &Owner::of(params), role_name(params), rest).await
}

/// The native path of `owner`'s role `name` followed by `rest`.
pub(crate) async fn role_path_of(
    native: &Native,
    owner: &Owner,
    name: &str,
    rest: &[&str],
) -> Result<Vec<String>, CompatError> {
    let role = find_role(native, owner, name).await?;
    Ok(owner
        .roles()
        .into_iter()
        .chain(role.id.map(|id| id.to_string()))
        .chain(rest.iter().map(|part| (*part).to_owned()))
        .collect())
}

fn role_name(params: &BTreeMap<String, String>) -> &str {
    params.get(param::ROLE_NAME).map_or("", String::as_str)
}

async fn composite_roles(
    native: &Native,
    params: &BTreeMap<String, String>,
) -> Result<Vec<RoleRepresentation>, CompatError> {
    let path = role_path(native, params, &[segment::COMPOSITES]).await?;
    native
        .expect(Method::GET, &parts(&path), &[], None::<&()>)
        .await
}

async fn composites(
    Ctx(native): Ctx,
    Path(params): Path<BTreeMap<String, String>>,
) -> Result<Json<Vec<KcRole>>, CompatError> {
    filtered_composites(&native, &params, |_| true).await
}

async fn realm_composites(
    Ctx(native): Ctx,
    Path(params): Path<BTreeMap<String, String>>,
) -> Result<Json<Vec<KcRole>>, CompatError> {
    filtered_composites(&native, &params, |role| Owner::Realm.matches(role)).await
}

async fn client_composites(
    Ctx(native): Ctx,
    Path(params): Path<BTreeMap<String, String>>,
) -> Result<Json<Vec<KcRole>>, CompatError> {
    let client = Owner::Client(params.get(param::OTHER_CLIENT).cloned().unwrap_or_default());
    filtered_composites(&native, &params, |role| client.matches(role)).await
}

async fn filtered_composites(
    native: &Native,
    params: &BTreeMap<String, String>,
    keep: impl Fn(&RoleRepresentation) -> bool,
) -> Result<Json<Vec<KcRole>>, CompatError> {
    let realm = params.get(param::REALM).cloned().unwrap_or_default();
    let roles = composite_roles(native, params).await?;
    Ok(Json(
        roles
            .into_iter()
            .filter(|role| keep(role))
            .map(|role| KcRole::of(role, &realm))
            .collect(),
    ))
}

async fn add_composites(
    Ctx(native): Ctx,
    Path(params): Path<BTreeMap<String, String>>,
    Json(body): Json<Vec<KcRole>>,
) -> Result<StatusCode, CompatError> {
    change_composites(&native, &params, &body, Method::PUT).await
}

async fn remove_composites(
    Ctx(native): Ctx,
    Path(params): Path<BTreeMap<String, String>>,
    Json(body): Json<Vec<KcRole>>,
) -> Result<StatusCode, CompatError> {
    change_composites(&native, &params, &body, Method::DELETE).await
}

/// One native call per role in the body, as the native API changes composites one at a time.
async fn change_composites(
    native: &Native,
    params: &BTreeMap<String, String>,
    roles: &[KcRole],
    method: Method,
) -> Result<StatusCode, CompatError> {
    let path = role_path(native, params, &[segment::COMPOSITES]).await?;
    link_roles(native, &parts(&path), roles, &Owner::of(params), method).await
}

async fn users(
    Ctx(native): Ctx,
    Path(params): Path<BTreeMap<String, String>>,
    Query(query): Query<BTreeMap<String, String>>,
) -> Result<Json<Vec<KcUser>>, CompatError> {
    let path = role_path(&native, &params, &[segment::USERS]).await?;
    let (first, max) = page(&query);
    let users: Vec<UserRepresentation> = native.collect(&parts(&path), &[], first, max).await?;
    Ok(Json(users.into_iter().map(KcUser::from).collect()))
}

/// `first` and `max` of a Keycloak listing; no `max` means everything.
pub(crate) fn page(query: &BTreeMap<String, String>) -> (u32, Option<u32>) {
    (
        query
            .get(param::FIRST)
            .and_then(|first| first.parse().ok())
            .unwrap_or_default(),
        query.get(param::MAX).and_then(|max| max.parse().ok()),
    )
}

/// Keycloak's `MappingsRepresentation`.
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct KcMappings {
    #[serde(skip_serializing_if = "Vec::is_empty")]
    realm_mappings: Vec<KcRole>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    client_mappings: BTreeMap<String, KcClientMappings>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct KcClientMappings {
    id: String,
    client: String,
    mappings: Vec<KcRole>,
}

/// `roles` grouped as Keycloak lists a user's role mappings.
pub(crate) async fn mappings(
    native: &Native,
    realm: &str,
    roles: Vec<RoleRepresentation>,
) -> Result<KcMappings, CompatError> {
    let clients: BTreeSet<String> = roles
        .iter()
        .filter_map(|role| role.client.map(|client| client.to_string()))
        .collect();
    let client_ids: BTreeMap<String, String> = stream::iter(clients.into_iter().map(Ok))
        .and_then(|client| async move {
            let client_id = client_id_of(native, &client).await?;
            Ok::<_, CompatError>((client, client_id))
        })
        .try_collect()
        .await?;
    let (realm_roles, client_roles): (Vec<_>, Vec<_>) =
        roles.into_iter().partition(|role| role.client.is_none());
    Ok(KcMappings {
        realm_mappings: of_owner(realm_roles, &Owner::Realm, realm),
        client_mappings: client_ids
            .into_iter()
            .map(|(client, client_id)| {
                let mappings =
                    KcClientMappings::of(client, client_id.clone(), &client_roles, realm);
                (client_id, mappings)
            })
            .collect(),
    })
}

/// The public `clientId` of the client with the internal id `client`.
async fn client_id_of(native: &Native, client: &str) -> Result<String, CompatError> {
    let found: Value = native
        .expect(Method::GET, &[segment::CLIENTS, client], &[], None::<&()>)
        .await?;
    Ok(text(member(&found, param::CLIENT_ID)).unwrap_or_default())
}

impl KcClientMappings {
    /// The roles of `client` among `roles`.
    fn of(client: String, client_id: String, roles: &[RoleRepresentation], realm: &str) -> Self {
        let owner = Owner::Client(client.clone());
        let mappings = roles
            .iter()
            .filter(|role| owner.matches(role))
            .cloned()
            .map(|role| KcRole::of(role, realm))
            .collect();
        Self {
            id: client,
            client: client_id,
            mappings,
        }
    }
}

/// Converts native roles of `owner` for Keycloak.
pub(crate) fn of_owner(roles: Vec<RoleRepresentation>, owner: &Owner, realm: &str) -> Vec<KcRole> {
    roles
        .into_iter()
        .filter(|role| owner.matches(role))
        .map(|role| KcRole::of(role, realm))
        .collect()
}
