use std::fmt;
use std::sync::Arc;

use kc_model::{Tenant, TenantName};
use kc_storage::Store;

use crate::config::ServerConfig;
use crate::error::ApiError;

#[derive(Clone)]
pub struct AppState {
    store: Arc<dyn Store>,
    config: Arc<ServerConfig>,
}

impl AppState {
    pub fn new(store: Arc<dyn Store>, config: ServerConfig) -> Self {
        Self {
            store,
            config: Arc::new(config),
        }
    }

    pub fn store(&self) -> &dyn Store {
        self.store.as_ref()
    }

    pub fn config(&self) -> &ServerConfig {
        &self.config
    }

    /// The enabled tenant called `name`.
    pub(crate) async fn tenant(&self, name: &TenantName) -> Result<Tenant, ApiError> {
        let sys = self.store.begin_system().await?;
        let tenant = sys.tenants().get_by_name(name).await?;
        sys.rollback().await?;
        tenant
            .filter(|tenant| tenant.enabled)
            .ok_or_else(ApiError::not_found)
    }
}

impl fmt::Debug for AppState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AppState")
            .field("store", &self.store)
            .finish_non_exhaustive()
    }
}
