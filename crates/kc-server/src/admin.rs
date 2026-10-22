use std::collections::BTreeMap;
use std::sync::Arc;

use axum::Router;
use kc_admin_api::{AdminState, Tenancy};
use kc_model::{RealmName, TenantName};
use url::Url;

use crate::bootstrap::MASTER_REALM;
use crate::paths::param;
use crate::state::AppState;
use crate::tenancy::TenantResolution;

/// The server's tenant resolution and issuers, as the admin API sees them; every tenant's
/// `master` realm administers the tenant, the system tenant's administers all of them.
#[derive(Debug)]
struct ServerTenancy {
    resolution: TenantResolution,
    public_url: Url,
    system_tenant: TenantName,
    admin_realm: RealmName,
}

impl Tenancy for ServerTenancy {
    fn tenant_name(
        &self,
        host: Option<&str>,
        path: &BTreeMap<String, String>,
    ) -> Option<TenantName> {
        self.resolution
            .tenant_name(host, path.get(param::TENANT).map(String::as_str))
    }

    fn issuer(&self, tenant: &TenantName, realm: &RealmName) -> String {
        self.resolution.issuer(&self.public_url, tenant, realm)
    }

    fn system_tenant(&self) -> &TenantName {
        &self.system_tenant
    }

    fn admin_realm(&self) -> &RealmName {
        &self.admin_realm
    }
}

/// The admin API routes, sharing the store and key rings of `state`.
pub(crate) fn routes(state: &AppState) -> Router<AppState> {
    let config = state.config();
    let tenancy = ServerTenancy {
        resolution: config.tenancy.resolution.clone(),
        public_url: config.http.public_url.clone(),
        system_tenant: config.tenancy.system_tenant.clone(),
        admin_realm: RealmName::parse(MASTER_REALM).expect("valid realm name"),
    };
    kc_admin_api::router(
        AdminState::new(
            state.shared_store(),
            Arc::new(tenancy),
            Arc::clone(&state.oidc().keys),
        )
        .with_backchannel(Arc::clone(&state.oidc().backchannel)),
    )
}
