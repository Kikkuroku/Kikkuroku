use std::collections::BTreeMap;
use std::sync::Arc;

use axum::Router;
use axum::http::header::CONTENT_TYPE;
use axum::routing::get;
use kc_account_api::{AccountState, Realms};
use kc_admin_api::vocabulary::media_type;
use kc_model::{RealmName, Tenant, TenantAddress};
use url::Url;

use crate::admin::with_servers;
use crate::paths::{self, param};
use crate::state::AppState;
use crate::tenancy::TenantResolution;

/// The server's tenant resolution and issuers, as the account API sees them.
#[derive(Debug)]
struct ServerRealms {
    resolution: TenantResolution,
    public_url: Url,
}

impl Realms for ServerRealms {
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
}

/// The account API routes on the services of `state`.
pub(crate) fn routes(state: &AppState) -> Router<AppState> {
    let config = state.config();
    let realms = ServerRealms {
        resolution: config.tenancy.resolution.clone(),
        public_url: config.http.public_url.clone(),
    };
    kc_account_api::router(
        AccountState::new(
            state.shared_store(),
            Arc::new(realms),
            Arc::clone(&state.oidc().keys),
            state.oidc().mappers.clone(),
        )
        .with_events(state.events().clone())
        .with_authenticators(state.oidc().login.engine().registry().clone())
        .with_required_actions(state.oidc().login.actions().clone())
        .with_backchannel(Arc::clone(&state.oidc().backchannel))
        .with_validators(state.extensions().validators())
        .with_federations(state.oidc().login.federations().clone()),
    )
}

/// The account API's OpenAPI document, when the configuration asks for it.
pub(crate) fn docs(state: &AppState) -> Router<AppState> {
    let config = state.config();
    if !config.account.openapi {
        return Router::new();
    }
    let document = with_servers(kc_account_api::openapi(), config);
    Router::new().route(
        paths::ACCOUNT_OPENAPI,
        get(move || async move { ([(CONTENT_TYPE, media_type::JSON)], document) }),
    )
}
