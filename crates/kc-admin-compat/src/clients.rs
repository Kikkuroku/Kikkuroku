use std::collections::BTreeMap;

use axum::extract::{Path, Query};
use axum::http::header::LOCATION;
use axum::http::{Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use kc_admin_api::representation::{ClientScopeRepresentation, UserRepresentation};
use kc_admin_api::transfer::{ClientDocument, RoleDocument, RoleRefs};
use kc_model::GrantType;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::context::Ctx;
use crate::error::CompatError;
use crate::json::{
    into_members, members, present, reversed, strings, text, translated, with_members, without,
};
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
    /// Write-only: secrets are stored hashed.
    #[serde(default, skip_serializing)]
    secret: Option<String>,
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

/// Keycloak's view of a native client; SAML clients show their protocol and no OpenID
/// Connect settings.
fn to_keycloak(native: &Value, scope_names: &BTreeMap<String, String>) -> KcClient {
    if native[client::SAML].is_object() {
        return KcClient {
            id: text(&native[client::ID]),
            client_id: text(&native[param::CLIENT_ID]),
            name: text(&native[client::NAME]),
            description: text(&native[client::DESCRIPTION]),
            enabled: native[client::ENABLED].as_bool(),
            protocol: Some(client::SAML_PROTOCOL.to_owned()),
            ..KcClient::default()
        };
    }
    let oidc = &native[client::OIDC];
    let grants = strings(&oidc[client::GRANT_TYPES]);
    let has = |grant: GrantType| granted(&grants, grant);
    KcClient {
        id: text(&native[client::ID]),
        client_id: text(&native[param::CLIENT_ID]),
        name: text(&native[client::NAME]),
        description: text(&native[client::DESCRIPTION]),
        enabled: native[client::ENABLED].as_bool(),
        public_client: Some(native[client::AUTHENTICATION][client::METHOD] == client::PUBLIC),
        secret: None,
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
        default_client_scopes: Some(bound_scopes(native, client::DEFAULT, scope_names)),
        optional_client_scopes: Some(bound_scopes(native, client::OPTIONAL, scope_names)),
        attributes: Some(keycloak_attributes(oidc, &grants)),
    }
}

fn granted(grants: &[String], grant: GrantType) -> bool {
    grants.iter().any(|name| name == grant.as_str())
}

/// The names of the client scopes bound to `native` as `binding`.
fn bound_scopes(
    native: &Value,
    binding: &str,
    scope_names: &BTreeMap<String, String>,
) -> Vec<String> {
    members(&native[client::CLIENT_SCOPES])
        .into_iter()
        .filter(|(_, kind)| kind.as_str() == Some(binding))
        .filter_map(|(id, _)| scope_names.get(&id).cloned())
        .collect()
}

/// The Keycloak client attributes standing for native OIDC settings.
fn keycloak_attributes(oidc: &Value, grants: &[String]) -> BTreeMap<String, String> {
    let lifespan = oidc[client::ACCESS_TOKEN_LIFESPAN]
        .as_u64()
        .map(|seconds| seconds.to_string());
    let exchanged_refresh_tokens = oidc[client::EXCHANGED_REFRESH_TOKENS]
        .as_str()
        .and_then(|native| translated(&reversed(&attribute::EXCHANGED_REFRESH_TOKEN_MODES), native))
        .map(str::to_owned);
    present([
        (attribute::ACCESS_TOKEN_LIFESPAN, lifespan),
        (
            attribute::EXCHANGED_REFRESH_TOKENS,
            exchanged_refresh_tokens,
        ),
        (
            attribute::DEVICE_GRANT,
            Some(granted(grants, GrantType::DeviceCode).to_string()),
        ),
        (
            attribute::DPOP_BOUND_ACCESS_TOKENS,
            oidc[client::REQUIRE_DPOP]
                .as_bool()
                .map(|required| required.to_string()),
        ),
        (
            attribute::CERTIFICATE_BOUND_ACCESS_TOKENS,
            oidc[client::REQUIRE_CERTIFICATE_BINDING]
                .as_bool()
                .map(|required| required.to_string()),
        ),
        (
            attribute::REQUEST_OBJECT_REQUIRED,
            oidc[client::REQUEST_OBJECTS][client::REQUIRED]
                .as_bool()
                .map(|required| {
                    if required {
                        attribute::REQUEST_OR_REQUEST_URI
                    } else {
                        attribute::NOT_REQUIRED
                    }
                    .to_owned()
                }),
        ),
        (
            attribute::AUTHORIZATION_SIGNED_RESPONSE_ALG,
            oidc[client::AUTHORIZATION_RESPONSE_ALGORITHM]
                .as_str()
                .map(str::to_owned),
        ),
        (
            attribute::REQUEST_OBJECT_SIGNATURE_ALG,
            Some(
                oidc[client::REQUEST_OBJECTS][client::SIGNING_ALGORITHM]
                    .as_str()
                    .unwrap_or(attribute::ANY_ALGORITHM)
                    .to_owned(),
            ),
        ),
        (
            attribute::TOKEN_EXCHANGE,
            Some(granted(grants, GrantType::TokenExchange).to_string()),
        ),
        (
            attribute::CIBA_GRANT,
            Some(granted(grants, GrantType::Ciba).to_string()),
        ),
        (
            attribute::CIBA_DELIVERY_MODE,
            oidc[client::CIBA][client::DELIVERY_MODE]
                .as_str()
                .map(str::to_owned),
        ),
        (
            attribute::CIBA_NOTIFICATION_ENDPOINT,
            oidc[client::CIBA][client::NOTIFICATION_ENDPOINT]
                .as_str()
                .map(str::to_owned),
        ),
        (
            attribute::JWT_AUTHORIZATION_GRANT,
            Some(granted(grants, GrantType::JwtBearer).to_string()),
        ),
        (
            attribute::JWT_AUTHORIZATION_GRANT_PROVIDERS,
            Some(strings(&oidc[client::ASSERTION_PROVIDERS]))
                .filter(|aliases| !aliases.is_empty())
                .map(|aliases| aliases.join(attribute::LIST_SEPARATOR)),
        ),
        (
            attribute::POST_LOGOUT_REDIRECT_URIS,
            Some(post_logout_attribute(oidc)),
        ),
    ])
    .map(|(name, value)| (name.to_owned(), value))
    .collect()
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
    present([(client::DEFAULT, default), (client::OPTIONAL, optional)])
        .flat_map(|(binding, names)| {
            names
                .into_iter()
                .filter_map(|name| scope_ids.get(&name).cloned())
                .map(move |id| (id, Value::from(binding)))
        })
        .collect()
}

impl KcClient {
    pub(crate) fn client_id(&self) -> Option<&str> {
        self.client_id.as_deref()
    }

    /// Refused unless the client speaks OpenID Connect: SAML clients are not mapped yet.
    pub(crate) fn openid_connect(&self) -> Result<(), CompatError> {
        match self.protocol.as_deref() {
            None | Some(client::OPENID_CONNECT) => Ok(()),
            Some(_) => Err(CompatError::status(
                StatusCode::BAD_REQUEST,
                client::OPENID_CONNECT_ONLY,
            )),
        }
    }

    /// The client as a realm document holds it, with its `roles` and the roles of its service
    /// account; client scopes are named, not resolved.
    pub(crate) fn into_document(
        self,
        roles: Vec<RoleDocument>,
        service_account_roles: RoleRefs,
    ) -> Result<ClientDocument, CompatError> {
        self.openid_connect()?;
        let scope_names = self
            .default_client_scopes
            .iter()
            .chain(&self.optional_client_scopes)
            .flatten()
            .map(|name| (name.clone(), name.clone()))
            .collect();
        let native = self.onto(Value::Object(Map::new()), &scope_names);
        let client: ClientDocument = serde_json::from_value(native)
            .map_err(|err| CompatError::status(StatusCode::BAD_REQUEST, &err.to_string()))?;
        Ok(ClientDocument {
            roles,
            service_account_roles,
            ..client
        })
    }

    /// `current` (or an empty native client) with the members this representation names.
    fn onto(self, current: Value, scope_ids: &BTreeMap<String, String>) -> Value {
        let oidc = self.oidc_onto(current[client::OIDC].clone());
        let authentication = self.authentication();
        let bindings = scope_bindings(
            self.default_client_scopes,
            self.optional_client_scopes,
            scope_ids,
        );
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

    /// The native OIDC settings `oidc` with the members this representation names.
    fn oidc_onto(&self, oidc: Value) -> Value {
        let grants = self.grants_onto(strings(&oidc[client::GRANT_TYPES]));
        let lifespan = self
            .attribute(attribute::ACCESS_TOKEN_LIFESPAN)
            .and_then(|seconds| seconds.parse::<u64>().ok())
            .map(Value::from);
        let post_logout = self
            .attribute(attribute::POST_LOGOUT_REDIRECT_URIS)
            .map(post_logout_members);
        let exchanged_refresh_tokens = self
            .attribute(attribute::EXCHANGED_REFRESH_TOKENS)
            .and_then(|keycloak| translated(&attribute::EXCHANGED_REFRESH_TOKEN_MODES, keycloak))
            .map(Value::from);
        let require_dpop = self
            .attribute(attribute::DPOP_BOUND_ACCESS_TOKENS)
            .map(|value| Value::Bool(value == attribute::TRUE));
        let require_certificate_binding = self
            .attribute(attribute::CERTIFICATE_BOUND_ACCESS_TOKENS)
            .map(|value| Value::Bool(value == attribute::TRUE));
        let request_objects = self.request_objects_onto(&oidc[client::REQUEST_OBJECTS]);
        let ciba = self.ciba_onto(&oidc[client::CIBA]);
        let response_algorithm = self
            .attribute(attribute::AUTHORIZATION_SIGNED_RESPONSE_ALG)
            .map(Value::from);
        let assertion_providers = self
            .attribute(attribute::JWT_AUTHORIZATION_GRANT_PROVIDERS)
            .map(|aliases| {
                aliases
                    .split(attribute::LIST_SEPARATOR)
                    .filter(|alias| !alias.is_empty())
                    .collect::<Vec<_>>()
            })
            .map(|aliases| json!(aliases));
        with_members(
            oidc,
            [
                (client::GRANT_TYPES, Some(json!(grants))),
                (client::ASSERTION_PROVIDERS, assertion_providers),
                (client::EXCHANGED_REFRESH_TOKENS, exchanged_refresh_tokens),
                (client::REQUIRE_DPOP, require_dpop),
                (
                    client::REQUIRE_CERTIFICATE_BINDING,
                    require_certificate_binding,
                ),
                (client::REQUEST_OBJECTS, request_objects),
                (client::CIBA, ciba),
                (client::AUTHORIZATION_RESPONSE_ALGORITHM, response_algorithm),
                (
                    client::REDIRECT_URIS,
                    self.redirect_uris.clone().map(Value::from),
                ),
                (
                    client::WEB_ORIGINS,
                    self.web_origins.clone().map(Value::from),
                ),
                (client::ACCESS_TOKEN_LIFESPAN, lifespan),
                (
                    client::POST_LOGOUT_REDIRECTS,
                    post_logout.as_ref().map(|(mode, _)| mode.clone()),
                ),
                (
                    client::POST_LOGOUT_REDIRECT_URIS,
                    post_logout.map(|(_, uris)| uris),
                ),
            ],
        )
    }

    /// The native request object settings `current` with what this representation's attributes
    /// say, when they say anything; `any` and `none` leave the algorithm open.
    fn request_objects_onto(&self, current: &Value) -> Option<Value> {
        let required = self
            .attribute(attribute::REQUEST_OBJECT_REQUIRED)
            .map(|value| Value::Bool(value != attribute::NOT_REQUIRED));
        let algorithm = self
            .attribute(attribute::REQUEST_OBJECT_SIGNATURE_ALG)
            .map(|value| match value {
                attribute::ANY_ALGORITHM | attribute::NO_ALGORITHM => Value::Null,
                named => Value::from(named),
            });
        (required.is_some() || algorithm.is_some()).then(|| {
            with_members(
                current.clone(),
                [
                    (client::REQUIRED, required),
                    (client::SIGNING_ALGORITHM, algorithm),
                ],
            )
        })
    }

    /// The native CIBA settings `current` with what this representation's attributes say, when
    /// they say anything; an empty value clears the setting.
    fn ciba_onto(&self, current: &Value) -> Option<Value> {
        let setting = |name| {
            self.attribute(name).map(|value| {
                Some(value)
                    .filter(|value| !value.is_empty())
                    .map_or(Value::Null, Value::from)
            })
        };
        let mode = setting(attribute::CIBA_DELIVERY_MODE);
        let endpoint = setting(attribute::CIBA_NOTIFICATION_ENDPOINT);
        (mode.is_some() || endpoint.is_some()).then(|| {
            with_members(
                current.clone(),
                [
                    (client::DELIVERY_MODE, mode),
                    (client::NOTIFICATION_ENDPOINT, endpoint),
                ],
            )
        })
    }

    /// `grants` with the grant types this representation turns on or off.
    fn grants_onto(&self, grants: Vec<String>) -> Vec<String> {
        let flag = |name: &str| self.attribute(name).map(|value| value == attribute::TRUE);
        [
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
            (&[GrantType::Ciba][..], flag(attribute::CIBA_GRANT)),
            (
                &[GrantType::JwtBearer][..],
                flag(attribute::JWT_AUTHORIZATION_GRANT),
            ),
        ]
        .into_iter()
        .fold(grants, |grants, (kinds, enabled)| {
            toggled(grants, kinds, enabled)
        })
    }

    /// Public, or by secret: a given secret replaces the stored one.
    fn authentication(&self) -> Option<Value> {
        match (self.public_client, &self.secret) {
            (Some(true), _) => Some(json!({ client::METHOD: client::PUBLIC })),
            (_, Some(secret)) => Some(json!({
                client::METHOD: client::CLIENT_SECRET,
                client::SECRET: secret,
            })),
            (Some(false), None) => Some(json!({ client::METHOD: client::CLIENT_SECRET })),
            (None, None) => None,
        }
    }

    fn attribute(&self, name: &str) -> Option<&str> {
        self.attributes.as_ref()?.get(name).map(String::as_str)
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
    let id = create_client(&native, body).await?;
    Ok((
        StatusCode::CREATED,
        [(LOCATION, native.location(&[segment::CLIENTS, &id]))],
    )
        .into_response())
}

/// Creates the client `body` describes; its internal id.
pub(crate) async fn create_client(native: &Native, body: KcClient) -> Result<String, CompatError> {
    body.openid_connect()?;
    let names = scopes(native).await?;
    let fresh = body.onto(Value::Object(Map::new()), &inverted(&names));
    let created: Value = native
        .expect(Method::POST, &[segment::CLIENTS], &[], Some(&fresh))
        .await?;
    Ok(text(&created[client::ID]).unwrap_or_default())
}

/// Keycloak's partial update: members left out keep their values.
async fn update(
    Ctx(native): Ctx,
    Path(params): Path<BTreeMap<String, String>>,
    Json(body): Json<KcClient>,
) -> Result<StatusCode, CompatError> {
    body.openid_connect()?;
    let path = [segment::CLIENTS, client_of(&params)];
    let read = native.read::<Value>(&path).await?;
    let current = Value::Object(without(
        into_members(read.value),
        &[client::ID, client::SECRET],
    ));
    let names = scopes(&native).await?;
    let merged = body.onto(current, &inverted(&names));
    native
        .replace(&path, &merged, read.version.as_ref())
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
        value: text(&rotated[client::SECRET]).unwrap_or_default(),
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
