//! WebAssembly components: the operator's, each `<name>.wasm` file of `components.directory` and
//! each component `[components.install]` pulls by reference an extension named `<name>` set up
//! from `[extensions.<name>]` like compiled-in ones, and those realms install through the admin
//! API.

use std::fmt;
use std::sync::Arc;

use kc_admin_api::components::{NoRealmComponents, RealmComponents};
use kc_authn::component::{RealmActions, RealmSteps};
use kc_broker::RealmIdpMappers;
use kc_core::user_profile::{RealmValidators, ValidatorRegistry};
use kc_core::{EventPublisher, RealmSinks};
use kc_login::LoginService;
use kc_model::{ProviderId, RealmContext};
use kc_oidc::{MapperRegistry, RealmMappers};
use kc_storage::TenantTransaction;

#[cfg(not(feature = "wasm"))]
use crate::ServerConfig;
#[cfg(not(feature = "wasm"))]
use crate::extension::{Extension, ExtensionError, Extensions};
use crate::transfer::ImportProviders;

#[cfg(feature = "wasm")]
mod answering;
mod calls;
#[cfg(feature = "wasm")]
mod observed;
#[cfg(feature = "wasm")]
mod operator;
#[cfg(feature = "wasm")]
mod pull;
#[cfg(feature = "wasm")]
mod realm;
mod routes;
mod shares;
#[cfg(feature = "wasm")]
mod tenant_runtimes;

pub use self::calls::ComponentCalls;
pub(crate) use self::calls::{CallCounts, ComponentOrigin};
#[cfg(feature = "wasm")]
pub use self::operator::load;
#[cfg(feature = "wasm")]
pub use self::realm::realms;
pub use self::routes::{RealmRoutes, RouteFailure, RouteHandler, RouteRequest, RouteResponse};
pub use self::shares::{DefaultShares, StoredShares, TenantShares};

#[cfg(feature = "wasm")]
const MIB: usize = 1 << 20;

#[cfg(not(feature = "wasm"))]
const NOT_BUILT_IN: &str = "components.directory or components.install is set, but this server \
                            was built without the `wasm` feature";
#[cfg(not(feature = "wasm"))]
const REALMS_NOT_BUILT_IN: &str =
    "components.realms.enabled is set, but this server was built without the `wasm` feature";

/// Every extension point the components realms install run at.
trait RealmPoints:
    RealmMappers
    + RealmIdpMappers
    + RealmValidators
    + RealmSinks
    + RealmRoutes
    + RealmSteps
    + RealmActions
{
}

impl<T> RealmPoints for T where
    T: RealmMappers
        + RealmIdpMappers
        + RealmValidators
        + RealmSinks
        + RealmRoutes
        + RealmSteps
        + RealmActions
{
}

/// The components realms install, as the admin API and the server's registries reach them; by
/// default none.
#[derive(Clone)]
pub struct RealmProviders {
    admin: Arc<dyn RealmComponents>,
    points: Option<Arc<dyn RealmPoints>>,
}

impl Default for RealmProviders {
    fn default() -> Self {
        Self {
            admin: Arc::new(NoRealmComponents),
            points: None,
        }
    }
}

impl RealmProviders {
    pub fn admin(&self) -> Arc<dyn RealmComponents> {
        Arc::clone(&self.admin)
    }

    /// `registry`, also running the protocol mappers realms install.
    pub fn protocol_mappers(&self, registry: MapperRegistry) -> MapperRegistry {
        match &self.points {
            Some(points) => registry.with_realms(Arc::clone(points) as Arc<dyn RealmMappers>),
            None => registry,
        }
    }

    /// `login`, also running the identity provider mappers, flow steps and required actions
    /// realms install.
    pub fn login(&self, login: LoginService) -> LoginService {
        match &self.points {
            Some(points) => login
                .with_realm_idp_mappers(Arc::clone(points) as Arc<dyn RealmIdpMappers>)
                .with_realm_steps(Arc::clone(points) as Arc<dyn RealmSteps>)
                .with_realm_actions(Arc::clone(points) as Arc<dyn RealmActions>),
            None => login,
        }
    }

    /// `registry`, also asking the profile validators realms install.
    pub fn validators(&self, registry: ValidatorRegistry) -> ValidatorRegistry {
        match &self.points {
            Some(points) => registry.with_realms(Arc::clone(points) as Arc<dyn RealmValidators>),
            None => registry,
        }
    }

    pub async fn routes(
        &self,
        tx: &dyn TenantTransaction,
        realm: RealmContext,
        name: &ProviderId,
    ) -> Result<Option<Arc<dyn RouteHandler>>, RouteFailure> {
        match &self.points {
            Some(points) => points.routes(tx, realm, name).await,
            None => Ok(None),
        }
    }

    /// `providers`, also compiling the modules of realms' components and asking the profile
    /// validators realms install.
    pub fn imports(&self, providers: ImportProviders) -> ImportProviders {
        ImportProviders {
            validators: self.validators(providers.validators),
            components: self.admin(),
            ..providers
        }
    }

    /// `events`, also queueing events for the sinks realms install.
    pub fn events(&self, events: EventPublisher) -> EventPublisher {
        match &self.points {
            Some(points) => events.with_realm_sinks(Arc::clone(points) as Arc<dyn RealmSinks>),
            None => events,
        }
    }
}

impl fmt::Debug for RealmProviders {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RealmProviders")
            .field("points", &self.points.is_some())
            .finish_non_exhaustive()
    }
}

/// The components realms install: none unless `components.realms.enabled`.
#[cfg(not(feature = "wasm"))]
pub fn realms(
    config: &ServerConfig,
    _: &Extensions,
    _: Arc<dyn TenantShares>,
) -> Result<RealmProviders, ExtensionError> {
    if config.components.realms.enabled {
        Err(ExtensionError::new(REALMS_NOT_BUILT_IN))
    } else {
        Ok(RealmProviders::default())
    }
}

/// The components of the configured directory and those installed by reference, compiled;
/// none without either.
#[cfg(not(feature = "wasm"))]
pub fn load(
    config: &ServerConfig,
    _: &ComponentCalls,
) -> std::future::Ready<Result<Vec<Box<dyn Extension>>, ExtensionError>> {
    let components = &config.components;
    std::future::ready(
        if components.directory.is_some() || !components.install.is_empty() {
            Err(ExtensionError::new(NOT_BUILT_IN))
        } else {
            Ok(Vec::new())
        },
    )
}
