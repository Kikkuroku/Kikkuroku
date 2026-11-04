//! WebAssembly components: the operator's, each `<name>.wasm` file of `components.directory` an
//! extension named `<name>` set up from `[extensions.<name>]` like compiled-in ones, and those
//! realms install through the admin API.

use std::fmt;
use std::sync::Arc;

use kc_admin_api::components::{NoRealmComponents, RealmComponents};
use kc_oidc::{MapperRegistry, RealmMappers};

#[cfg(not(feature = "wasm"))]
use crate::config::ComponentsConfig;
#[cfg(not(feature = "wasm"))]
use crate::extension::{Extension, ExtensionError, Extensions};

#[cfg(feature = "wasm")]
mod operator;
#[cfg(feature = "wasm")]
mod realm;

#[cfg(feature = "wasm")]
pub use self::operator::load;
#[cfg(feature = "wasm")]
pub use self::realm::realms;

#[cfg(feature = "wasm")]
const MIB: usize = 1 << 20;

#[cfg(not(feature = "wasm"))]
const NOT_BUILT_IN: &str =
    "components.directory is set, but this server was built without the `wasm` feature";
#[cfg(not(feature = "wasm"))]
const REALMS_NOT_BUILT_IN: &str =
    "components.realms.enabled is set, but this server was built without the `wasm` feature";

/// The components realms install, as the admin API and the server's registries reach them; by
/// default none.
#[derive(Clone)]
pub struct RealmProviders {
    admin: Arc<dyn RealmComponents>,
    mappers: Option<Arc<dyn RealmMappers>>,
}

impl Default for RealmProviders {
    fn default() -> Self {
        Self {
            admin: Arc::new(NoRealmComponents),
            mappers: None,
        }
    }
}

impl RealmProviders {
    pub fn admin(&self) -> Arc<dyn RealmComponents> {
        Arc::clone(&self.admin)
    }

    /// `registry`, also running the protocol mappers realms install.
    pub fn protocol_mappers(&self, registry: MapperRegistry) -> MapperRegistry {
        match &self.mappers {
            Some(mappers) => registry.with_realms(Arc::clone(mappers)),
            None => registry,
        }
    }
}

impl fmt::Debug for RealmProviders {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RealmProviders")
            .field("mappers", &self.mappers.is_some())
            .finish_non_exhaustive()
    }
}

/// The components realms install: none unless `components.realms.enabled`.
#[cfg(not(feature = "wasm"))]
pub fn realms(config: &ComponentsConfig, _: &Extensions) -> Result<RealmProviders, ExtensionError> {
    if config.realms.enabled {
        Err(ExtensionError::new(REALMS_NOT_BUILT_IN))
    } else {
        Ok(RealmProviders::default())
    }
}

/// The components of the configured directory, compiled; none without a directory.
#[cfg(not(feature = "wasm"))]
pub fn load(
    config: &ComponentsConfig,
) -> std::future::Ready<Result<Vec<Box<dyn Extension>>, ExtensionError>> {
    std::future::ready(match config.directory {
        Some(_) => Err(ExtensionError::new(NOT_BUILT_IN)),
        None => Ok(Vec::new()),
    })
}
