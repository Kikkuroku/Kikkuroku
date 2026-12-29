use std::collections::BTreeMap;
use std::sync::Arc;

use axum::Router;
use axum::http::StatusCode;
use axum::http::header::{CONTENT_SECURITY_POLICY, CONTENT_TYPE};
use axum::response::Html;
use axum::routing::{MethodRouter, get};
use kc_admin_api::{AdminState, Tenancy};
use kc_core::AdminUi;
use kc_media::MediaType;
use kc_model::{DomainName, RealmName, Tenant, TenantAddress, TenantName};
use serde::Serialize;
use serde_json::Value;

use crate::bootstrap::MASTER_REALM;
use crate::config::{PublicUrl, ServerConfig};
use crate::invitations::MailedInvitations;
use crate::paths::{self, param};
use crate::state::AppState;
use crate::tenancy::{TenantResolution, UrlTemplate};
use crate::user_mails::MailedUserNotices;

/// The server's tenant resolution and issuers, as the admin API sees them; every tenant's
/// `master` realm administers the tenant, the system tenant's administers all of them.
#[derive(Debug)]
struct ServerTenancy {
    resolution: TenantResolution,
    public_url: PublicUrl,
    system_tenant: TenantName,
    admin_realm: RealmName,
    admin_ui: AdminUi,
}

impl Tenancy for ServerTenancy {
    fn tenant_address(
        &self,
        host: Option<&str>,
        path: &BTreeMap<String, String>,
    ) -> Option<TenantAddress> {
        self.resolution
            .address(host, path.get(param::TENANT).map(String::as_str))
    }

    fn issuer(&self, tenant: &Tenant, realm: &RealmName) -> String {
        self.resolution.issuer(&self.public_url, tenant, realm)
    }

    fn reserves(&self, domain: &DomainName) -> bool {
        self.resolution.reserves(&self.public_url, domain)
    }

    fn system_tenant(&self) -> &TenantName {
        &self.system_tenant
    }

    fn admin_realm(&self) -> &RealmName {
        &self.admin_realm
    }

    fn admin_ui(&self) -> AdminUi {
        self.admin_ui.clone()
    }
}

/// The tenancy `config` describes.
pub(crate) fn tenancy(config: &ServerConfig) -> impl Tenancy + 'static {
    ServerTenancy {
        resolution: config.tenancy.resolution.clone(),
        public_url: config.http.public_url.clone(),
        system_tenant: config.tenancy.system_tenant.clone(),
        admin_realm: RealmName::from_builtin(MASTER_REALM),
        admin_ui: config.admin.ui.admin_ui(),
    }
}

/// The admin API routes, sharing the store and key rings of `state`.
pub(crate) fn routes(state: &AppState) -> Router<AppState> {
    let config = state.config();
    let tenancy = tenancy(config);
    let scanner = crate::malware::configured(config);
    let admin = AdminState::new(
        state.shared_store(),
        Arc::new(tenancy),
        Arc::clone(&state.oidc().keys),
    )
    .with_mappers(state.oidc().mappers.clone())
    .with_backchannel(Arc::clone(&state.oidc().backchannel))
    .with_authenticators(state.oidc().login.engine().registry().clone())
    .with_required_actions(state.oidc().login.actions().clone())
    .with_presets(state.extensions().presets())
    .with_validators(state.validators())
    .with_federations(state.oidc().login.federations().clone())
    .with_password_verifiers(state.oidc().login.password_verifiers().clone())
    .with_breached_passwords(state.oidc().login.breached_passwords().clone())
    .with_events(state.events().clone())
    .with_invitations(Arc::new(MailedInvitations::new(state.clone())))
    .with_user_mails(Arc::new(MailedUserNotices::new(state.clone())))
    .with_components(state.realm_components())
    .with_providers(state.provider_catalog())
    .with_default_limits(state.config().limits)
    .with_recipient_limit(state.config().mail_limits.recipient_limit())
    .with_invitation_limits(state.config().mail_limits.invitation_limits())
    .with_document_limit(state.config().admin.document_max_bytes);
    let admin = match scanner {
        Some(scanner) => admin.with_scanner(scanner),
        None => admin,
    };
    kc_admin_api::router(match state.extensions().authorizer() {
        Some(authorizer) => admin.with_authorizer(authorizer),
        None => admin,
    })
}

/// Where an OpenAPI document's operations are served.
const SERVERS: &str = "servers";

/// An OpenAPI server: every tenant's routes, the tenant a variable.
#[derive(Debug, Serialize)]
struct Server {
    url: UrlTemplate,
    variables: BTreeMap<&'static str, Variable>,
}

#[derive(Debug, Serialize)]
struct Variable {
    default: String,
}

/// `document` with every tenant's routes as its server: the tenant a variable defaulting to
/// the system tenant.
/// A `GET` route answering `document`; when it could not be written, an error, logged once.
pub(crate) fn served_document(
    document: Result<String, serde_json::Error>,
) -> MethodRouter<AppState> {
    match document {
        Ok(document) => {
            get(move || async move { ([(CONTENT_TYPE, MediaType::Json.as_str())], document) })
        }
        Err(err) => {
            tracing::error!(error = %err, "the OpenAPI document could not be written");
            get(|| async { StatusCode::INTERNAL_SERVER_ERROR })
        }
    }
}

pub(crate) fn with_servers(document: Value, config: &ServerConfig) -> String {
    let server = Server {
        url: config
            .tenancy
            .resolution
            .tenant_url_template(&config.http.public_url),
        variables: BTreeMap::from([(
            param::TENANT,
            Variable {
                default: config.tenancy.system_tenant.to_string(),
            },
        )]),
    };
    match document {
        Value::Object(members) => Value::Object(
            members
                .into_iter()
                .chain([(SERVERS.to_owned(), serde_json::json!([server]))])
                .collect(),
        ),
        other => other,
    }
    .to_string()
}

/// The admin API's OpenAPI document with the realm documents' JSON Schema, and Swagger UI, as
/// far as the configuration asks for them.
pub(crate) fn docs(state: &AppState) -> Router<AppState> {
    let config = state.config();
    if !(config.admin.openapi || config.admin.swagger_ui) {
        return Router::new();
    }
    let schema = kc_admin_api::transfer::document_schema().to_string();
    let openapi = Router::new()
        .route(
            paths::OPENAPI,
            served_document(kc_admin_api::openapi().map(|document| with_servers(document, config))),
        )
        .route(
            paths::DOCUMENT_SCHEMA,
            get(move || async move { ([(CONTENT_TYPE, MediaType::Json.as_str())], schema) }),
        );
    if config.admin.swagger_ui {
        let page = kc_admin_api::swagger_ui(paths::SWAGGER_UI_INIT);
        let policy = kc_admin_api::swagger_ui_policy();
        let init = kc_admin_api::swagger_ui_init(paths::OPENAPI);
        openapi
            .route(
                paths::SWAGGER_UI,
                get(move || async move { ([(CONTENT_SECURITY_POLICY, policy)], Html(page)) }),
            )
            .route(
                paths::SWAGGER_UI_INIT,
                get(
                    move || async move { ([(CONTENT_TYPE, MediaType::JavaScript.as_str())], init) },
                ),
            )
    } else {
        openapi
    }
}
