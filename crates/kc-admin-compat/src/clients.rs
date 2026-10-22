use std::collections::BTreeMap;

use axum::extract::{Path, Query};
use axum::http::header::LOCATION;
use axum::http::{Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use kc_admin_api::representation::{ClientScopeRepresentation, UserRepresentation};
use kc_model::GrantType;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::context::Ctx;
use crate::error::CompatError;
use crate::native::Native;
use crate::roles::page;
use crate::users::{KcUser, realm_path};
use crate::vocabulary::{SEPARATOR, attribute, capture, client, param, segment};

const SECRETS_ARE_HASHED: &str =
    "client secrets are stored hashed; regenerate one with POST to read it once";

/// Keycloak's `ClientRepresentation`, with the members applications use. Unknown members are
/// ignored.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct KcClient {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    client_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    public_client: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    standard_flow_enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    service_accounts_enabled: Option<bool>,
    /// The password grant is not supported; accepted and reported as `false`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    direct_access_grants_enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    consent_required: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    full_scope_allowed: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    redirect_uris: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    web_origins: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    root_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    base_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    protocol: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    default_client_scopes: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    optional_client_scopes: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    attributes: Option<BTreeMap<String, String>>,
}

/// Keycloak's answer with a client secret.
#[derive(Debug, Serialize)]
struct KcSecret {
    #[serde(rename = "type")]
    kind: &'static str,
    value: String,
}

pub(crate) fn routes(prefix: &str) -> Router<Router> {
    let realm = [prefix, &realm_path()].concat();
    let at = |rest: &[&str]| {
        rest.iter().fold(realm.clone(), |path, part| {
            [&path, SEPARATOR, part].concat()
        })
    };
    Router::new()
        .route(&at(&[segment::CLIENTS]), get(list).post(create))
        .route(
            &at(&[segment::CLIENTS, capture::CLIENT]),
            get(read).put(update).delete(remove),
        )
        .route(
            &at(&[segment::CLIENTS, capture::CLIENT, segment::CLIENT_SECRET]),
            get(secret).post(regenerate_secret),
        )
        .route(
            &at(&[
                segment::CLIENTS,
                capture::CLIENT,
                segment::SERVICE_ACCOUNT_USER,
            ]),
            get(service_account_user),
        )
}

fn client_of(params: &BTreeMap<String, String>) -> &str {
    params.get(param::CLIENT).map_or("", String::as_str)
}

/// Client scope names by id, and ids by name.
async fn scopes(native: &Native) -> Result<BTreeMap<String, String>, CompatError> {
    let scopes: Vec<ClientScopeRepresentation> = native
        .collect(&[segment::CLIENT_SCOPES], &[], 0, None)
        .await?;
    Ok(scopes
        .into_iter()
        .filter_map(|scope| scope.id.map(|id| (id.to_string(), scope.name.to_string())))
        .collect())
}

fn strings(value: &Value) -> Vec<String> {
    value
        .as_array()
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

/// Keycloak's view of a native client.
fn to_keycloak(native: &Value, scope_names: &BTreeMap<String, String>) -> KcClient {
    let oidc = &native[client::OIDC];
    let grants = strings(&oidc[client::GRANT_TYPES]);
    let has = |grant: GrantType| grants.iter().any(|name| name == grant.as_str());
    let text = |value: &Value| value.as_str().map(str::to_owned);
    let bound = |binding: &str| {
        native[client::CLIENT_SCOPES]
            .as_object()
            .map(|scopes| {
                scopes
                    .iter()
                    .filter(|(_, kind)| kind.as_str() == Some(binding))
                    .filter_map(|(id, _)| scope_names.get(id).cloned())
                    .collect()
            })
            .unwrap_or_default()
    };
    let attributes = [
        (
            attribute::ACCESS_TOKEN_LIFESPAN,
            oidc[client::ACCESS_TOKEN_LIFESPAN]
                .as_u64()
                .map(|seconds| seconds.to_string()),
        ),
        (
            attribute::DEVICE_GRANT,
            Some(has(GrantType::DeviceCode).to_string()),
        ),
        (
            attribute::TOKEN_EXCHANGE,
            Some(has(GrantType::TokenExchange).to_string()),
        ),
        (
            attribute::POST_LOGOUT_REDIRECT_URIS,
            Some(post_logout_attribute(oidc)),
        ),
    ]
    .into_iter()
    .filter_map(|(name, value)| value.map(|value| (name.to_owned(), value)))
    .collect();
    KcClient {
        id: text(&native[client::ID]),
        client_id: text(&native[param::CLIENT_ID]),
        name: text(&native[client::NAME]),
        description: text(&native[client::DESCRIPTION]),
        enabled: native[client::ENABLED].as_bool(),
        public_client: Some(native[client::AUTHENTICATION][client::METHOD] == client::PUBLIC),
        standard_flow_enabled: Some(has(GrantType::AuthorizationCode)),
        service_accounts_enabled: Some(has(GrantType::ClientCredentials)),
        direct_access_grants_enabled: Some(false),
        consent_required: native[client::CONSENT_REQUIRED].as_bool(),
        full_scope_allowed: native[client::FULL_SCOPE_ALLOWED].as_bool(),
        redirect_uris: Some(strings(&oidc[client::REDIRECT_URIS])),
        web_origins: Some(strings(&oidc[client::WEB_ORIGINS])),
        root_url: text(&native[client::ROOT_URL]),
        base_url: text(&native[client::HOME_URL]),
        protocol: Some(client::OPENID_CONNECT.to_owned()),
        default_client_scopes: Some(bound(client::DEFAULT)),
        optional_client_scopes: Some(bound(client::OPTIONAL)),
        attributes: Some(attributes),
    }
}

/// Keycloak's `post.logout.redirect.uris`: `+` for the redirect URIs, then the listed ones.
fn post_logout_attribute(oidc: &Value) -> String {
    let also = (oidc[client::POST_LOGOUT_REDIRECTS] == client::ALSO_REDIRECT_URIS)
        .then(|| attribute::SAME_AS_REDIRECT_URIS.to_owned());
    also.into_iter()
        .chain(strings(&oidc[client::POST_LOGOUT_REDIRECT_URIS]))
        .collect::<Vec<_>>()
        .join(attribute::LIST_SEPARATOR)
}

/// `object` with each named member replaced by its value, when it has one (later members of
/// a collected map win).
fn with_members<'a>(
    object: Value,
    members: impl IntoIterator<Item = (&'a str, Option<Value>)>,
) -> Value {
    let updates: Map<String, Value> = members
        .into_iter()
        .filter_map(|(name, value)| value.map(|value| (name.to_owned(), value)))
        .collect();
    match object {
        Value::Object(current) => Value::Object(current.into_iter().chain(updates).collect()),
        _ => Value::Object(updates),
    }
}

/// `grants` with `kinds` added when `enabled` says so, removed when it says not.
fn toggled(grants: Vec<String>, kinds: &[GrantType], enabled: Option<bool>) -> Vec<String> {
    let names: Vec<&str> = kinds.iter().map(|kind| kind.as_str()).collect();
    let kept = grants
        .into_iter()
        .filter(|grant| enabled.is_none() || !names.contains(&grant.as_str()));
    let added = names
        .iter()
        .filter(|_| enabled == Some(true))
        .map(|name| (*name).to_owned());
    kept.chain(added).collect()
}

/// The native post-logout mode and URIs of Keycloak's `post.logout.redirect.uris`.
fn post_logout_members(listed: &str) -> (Value, Value) {
    let entries: Vec<&str> = listed
        .split(attribute::LIST_SEPARATOR)
        .filter(|entry| !entry.is_empty())
        .collect();
    let mode = if entries.contains(&attribute::SAME_AS_REDIRECT_URIS) {
        client::ALSO_REDIRECT_URIS
    } else {
        client::LISTED
    };
    let uris: Vec<&str> = entries
        .into_iter()
        .filter(|entry| *entry != attribute::SAME_AS_REDIRECT_URIS)
        .collect();
    (Value::from(mode), json!(uris))
}

/// Native scope bindings of Keycloak's default and optional client scope names.
fn scope_bindings(
    default: Option<Vec<String>>,
    optional: Option<Vec<String>>,
    scope_ids: &BTreeMap<String, String>,
) -> Map<String, Value> {
    [(default, client::DEFAULT), (optional, client::OPTIONAL)]
        .into_iter()
        .filter_map(|(names, binding)| names.map(|names| (names, binding)))
        .flat_map(|(names, binding)| {
            names
                .into_iter()
                .filter_map(|name| scope_ids.get(&name).cloned())
                .map(move |id| (id, Value::from(binding)))
        })
        .collect()
}

impl KcClient {
    /// `current` (or an empty native client) with the members this representation names.
    fn onto(self, current: Value, scope_ids: &BTreeMap<String, String>) -> Value {
        let oidc = current
            .get(client::OIDC)
            .cloned()
            .filter(Value::is_object)
            .unwrap_or_else(|| Value::Object(Map::new()));
        let attributes = self.attributes.unwrap_or_default();
        let flag = |name: &str| attributes.get(name).map(|value| value == attribute::TRUE);
        let grants = [
            (
                &[GrantType::AuthorizationCode, GrantType::RefreshToken][..],
                self.standard_flow_enabled,
            ),
            (
                &[GrantType::ClientCredentials][..],
                self.service_accounts_enabled,
            ),
            (&[GrantType::DeviceCode][..], flag(attribute::DEVICE_GRANT)),
            (
                &[GrantType::TokenExchange][..],
                flag(attribute::TOKEN_EXCHANGE),
            ),
        ]
        .into_iter()
        .fold(
            strings(&oidc[client::GRANT_TYPES]),
            |grants, (kinds, enabled)| toggled(grants, kinds, enabled),
        );
        let post_logout = attributes
            .get(attribute::POST_LOGOUT_REDIRECT_URIS)
            .map(|listed| post_logout_members(listed));
        let oidc = with_members(
            oidc,
            [
                (client::GRANT_TYPES, Some(json!(grants))),
                (client::REDIRECT_URIS, self.redirect_uris.map(Value::from)),
                (client::WEB_ORIGINS, self.web_origins.map(Value::from)),
                (
                    client::ACCESS_TOKEN_LIFESPAN,
                    attributes
                        .get(attribute::ACCESS_TOKEN_LIFESPAN)
                        .and_then(|seconds| seconds.parse::<u64>().ok())
                        .map(Value::from),
                ),
                (
                    client::POST_LOGOUT_REDIRECTS,
                    post_logout.as_ref().map(|(mode, _)| mode.clone()),
                ),
                (
                    client::POST_LOGOUT_REDIRECT_URIS,
                    post_logout.map(|(_, uris)| uris),
                ),
            ],
        );
        let bindings = scope_bindings(
            self.default_client_scopes,
            self.optional_client_scopes,
            scope_ids,
        );
        let authentication = self.public_client.map(|public| {
            json!({ client::METHOD: if public { client::PUBLIC } else { client::CLIENT_SECRET } })
        });
        with_members(
            current,
            [
                (param::CLIENT_ID, self.client_id.map(Value::from)),
                (client::NAME, self.name.map(Value::from)),
                (client::DESCRIPTION, self.description.map(Value::from)),
                (client::ENABLED, self.enabled.map(Value::from)),
                (
                    client::CONSENT_REQUIRED,
                    self.consent_required.map(Value::from),
                ),
                (
                    client::FULL_SCOPE_ALLOWED,
                    self.full_scope_allowed.map(Value::from),
                ),
                (client::ROOT_URL, self.root_url.map(Value::from)),
                (client::HOME_URL, self.base_url.map(Value::from)),
                (client::AUTHENTICATION, authentication),
                (client::OIDC, Some(oidc)),
                (
                    client::CLIENT_SCOPES,
                    (!bindings.is_empty()).then_some(Value::Object(bindings)),
                ),
            ],
        )
    }
}

fn inverted(names: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    names
        .iter()
        .map(|(id, name)| (name.clone(), id.clone()))
        .collect()
}

async fn list(
    Ctx(native): Ctx,
    Query(query): Query<BTreeMap<String, String>>,
) -> Result<Json<Vec<KcClient>>, CompatError> {
    let wanted = query.get(param::CLIENT_ID).cloned();
    let filters: Vec<(&'static str, String)> = wanted
        .iter()
        .map(|client_id| (param::CLIENT_ID, client_id.clone()))
        .collect();
    let (first, max) = page(&query);
    let clients: Vec<Value> = native
        .collect(&[segment::CLIENTS], &filters, first, max)
        .await?;
    let names = scopes(&native).await?;
    Ok(Json(
        clients
            .iter()
            .filter(|client| {
                wanted
                    .as_deref()
                    .is_none_or(|wanted| client[param::CLIENT_ID] == wanted)
            })
            .map(|client| to_keycloak(client, &names))
            .collect(),
    ))
}

async fn read(
    Ctx(native): Ctx,
    Path(params): Path<BTreeMap<String, String>>,
) -> Result<Json<KcClient>, CompatError> {
    let found: Value = native
        .expect(
            Method::GET,
            &[segment::CLIENTS, client_of(&params)],
            &[],
            None::<&()>,
        )
        .await?;
    Ok(Json(to_keycloak(&found, &scopes(&native).await?)))
}

async fn create(Ctx(native): Ctx, Json(body): Json<KcClient>) -> Result<Response, CompatError> {
    let names = scopes(&native).await?;
    let fresh = body.onto(Value::Object(Map::new()), &inverted(&names));
    let created: Value = native
        .expect(Method::POST, &[segment::CLIENTS], &[], Some(&fresh))
        .await?;
    let id = created[client::ID].as_str().unwrap_or_default().to_owned();
    Ok((
        StatusCode::CREATED,
        [(LOCATION, native.location(&[segment::CLIENTS, &id]))],
    )
        .into_response())
}

/// Keycloak's partial update: members left out keep their values.
async fn update(
    Ctx(native): Ctx,
    Path(params): Path<BTreeMap<String, String>>,
    Json(body): Json<KcClient>,
) -> Result<StatusCode, CompatError> {
    let path = [segment::CLIENTS, client_of(&params)];
    let current: Value = native.expect(Method::GET, &path, &[], None::<&()>).await?;
    let read_only = [client::ID, client::SECRET];
    let current = match current {
        Value::Object(members) => Value::Object(
            members
                .into_iter()
                .filter(|(name, _)| !read_only.contains(&name.as_str()))
                .collect(),
        ),
        other => other,
    };
    let names = scopes(&native).await?;
    let merged = body.onto(current, &inverted(&names));
    native
        .expect::<Value>(Method::PUT, &path, &[], Some(&merged))
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn remove(
    Ctx(native): Ctx,
    Path(params): Path<BTreeMap<String, String>>,
) -> Result<StatusCode, CompatError> {
    native
        .empty(
            Method::DELETE,
            &[segment::CLIENTS, client_of(&params)],
            None::<&()>,
        )
        .await
}

async fn secret() -> CompatError {
    CompatError::status(StatusCode::NOT_IMPLEMENTED, SECRETS_ARE_HASHED)
}

async fn regenerate_secret(
    Ctx(native): Ctx,
    Path(params): Path<BTreeMap<String, String>>,
) -> Result<Json<KcSecret>, CompatError> {
    let rotated: Value = native
        .expect(
            Method::POST,
            &[segment::CLIENTS, client_of(&params), segment::NATIVE_SECRET],
            &[],
            None::<&()>,
        )
        .await?;
    Ok(Json(KcSecret {
        kind: client::SECRET,
        value: rotated[client::SECRET]
            .as_str()
            .unwrap_or_default()
            .to_owned(),
    }))
}

async fn service_account_user(
    Ctx(native): Ctx,
    Path(params): Path<BTreeMap<String, String>>,
) -> Result<Json<KcUser>, CompatError> {
    let user: UserRepresentation = native
        .expect(
            Method::GET,
            &[
                segment::CLIENTS,
                client_of(&params),
                segment::SERVICE_ACCOUNT_USER,
            ],
            &[],
            None::<&()>,
        )
        .await?;
    Ok(Json(user.into()))
}
