mod encryption;
mod scope_names;
mod settings;
mod view;

use std::collections::BTreeMap;

use axum::extract::{Path, Query};
use axum::http::header::LOCATION;
use axum::http::{Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use kc_admin_api::representation::{ClientScopeRepresentation, UserRepresentation};
use kc_admin_api::transfer::{ClientDocument, RoleDocument, RoleRefs};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use self::scope_names::keycloak_scope;
pub(crate) use self::scope_names::native_scope;
use self::view::to_keycloak;
use crate::context::Ctx;
use crate::error::CompatError;
use crate::import::mappers::{self, KcProtocolMapper};
use crate::json::{into_members, member, present, text, with_members, without};
use crate::native::Native;
use crate::roles::page;
use crate::users::{KcUser, realm_path};
use crate::vocabulary::{SEPARATOR, capture, client, param, segment};

const SECRETS_ARE_HASHED: &str =
    "client secrets are stored hashed; regenerate one with POST to read it once";

/// Keycloak's `ClientRepresentation`, with the members applications use. Unknown members are
/// ignored.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct KcClient {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    id: Option<String>,
    /// Read from realm exports only.
    #[serde(default, skip_serializing)]
    protocol_mappers: Vec<KcProtocolMapper>,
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
        .filter_map(|scope| {
            scope.id.map(|id| {
                (
                    id.to_string(),
                    keycloak_scope(scope.name.as_str()).to_owned(),
                )
            })
        })
        .collect())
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

    /// The representation of a client to create, with Keycloak's defaults where they differ
    /// from the native ones: full scope unless it says otherwise.
    fn new_client(self) -> Self {
        Self {
            full_scope_allowed: self.full_scope_allowed.or(Some(true)),
            ..self
        }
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
        let mappers = self.protocol_mappers.clone();
        let scope_names = self
            .default_client_scopes
            .iter()
            .chain(&self.optional_client_scopes)
            .flatten()
            .map(|name| (name.clone(), native_scope(name).to_owned()))
            .collect();
        let native = self
            .new_client()
            .onto(Value::Object(Map::new()), &scope_names);
        let client: ClientDocument = serde_json::from_value(native)
            .map_err(|err| CompatError::status(StatusCode::BAD_REQUEST, &err.to_string()))?;
        Ok(ClientDocument {
            roles,
            service_account_roles,
            protocol_mappers: mappers::documents(&mappers)?,
            ..client
        })
    }

    /// `current` (or an empty native client) with the members this representation names.
    fn onto(self, current: Value, scope_ids: &BTreeMap<String, String>) -> Value {
        let oidc = self.oidc_onto(member(&current, client::OIDC).clone());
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
                    .is_none_or(|wanted| member(client, param::CLIENT_ID) == wanted)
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
    let fresh = body
        .new_client()
        .onto(Value::Object(Map::new()), &inverted(&names));
    let created: Value = native
        .expect(Method::POST, &[segment::CLIENTS], &[], Some(&fresh))
        .await?;
    Ok(text(member(&created, client::ID)).unwrap_or_default())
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
        value: text(member(&rotated, client::SECRET)).unwrap_or_default(),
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
