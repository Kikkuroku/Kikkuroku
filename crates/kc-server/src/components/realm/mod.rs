mod actions;
mod steps;

use std::collections::BTreeSet;
use std::fmt;
use std::future::{Future, ready};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use kc_admin_api::components::{ComponentDescription, InspectedComponent, RealmComponents};
use kc_broker::{BrokerError, BrokerResult, CustomIdpMapper, RealmIdpMappers};
use kc_core::user_profile::{AsyncValidator, CustomViolation, RealmValidators};
use kc_core::{EventSink, RealmSinks, SinkError};
use kc_crypto::fingerprint;
use kc_model::{ModuleHash, ProviderId, RealmContext, RealmExtension, StringMap};
use kc_oidc::{CustomMapper, MapperError, RealmMappers};
use kc_storage::{StorageResult, TenantTransaction};
use kc_wasm::{
    Component, ComponentIdpMapper, ComponentMapper, ComponentRoute, ComponentSink,
    ComponentValidator, HttpLimits, Limits, Runtime,
};
use moka::future::Cache;
use serde_json::Value;
use tokio::sync::Semaphore;

use super::answering::{ComponentRoutes, failure};
use super::observed::Observed;
use super::operator::{ComponentEvents, limits};
use super::shares::TenantShares;
use super::tenant_runtimes::TenantRuntimes;
use super::{ComponentOrigin, MIB, RealmProviders, RealmRoutes, RouteFailure, RouteHandler};
use crate::ServerConfig;
use crate::email_events::EMAIL_LISTENER;
use crate::extension::{ExtensionError, Extensions};
use crate::state::LOG_LISTENER;
use crate::webhook::WEBHOOK_SINK;

const MISMATCHED: &str = "the module's bytes do not hash to its name";
const MISSING: &str = "the module of the installation is missing";

/// The components realms install: none unless `components.realms.enabled`. They run with the
/// realms' limits, within the share of their tenant `shares` tells, and never reach private
/// networks; they cannot take the ids the server provides, its flow steps' and required
/// actions' included.
pub fn realms(
    server: &ServerConfig,
    extensions: &Extensions,
    shares: Arc<dyn TenantShares>,
) -> Result<RealmProviders, ExtensionError> {
    let config = &server.components;
    let realms = &config.realms;
    if !realms.enabled {
        return Ok(RealmProviders::default());
    }
    let observed = Observed {
        origin: ComponentOrigin::Realm,
        realm_labels: server.telemetry.realm_labels,
        calls: extensions.component_calls().clone(),
    };
    let realm_limits = Limits {
        cpu: Duration::from_millis(realms.cpu_millis.get()),
        wall: Duration::from_millis(realms.wall_millis.get()),
        memory: usize::try_from(realms.memory_mib.get())
            .unwrap_or(usize::MAX)
            .saturating_mul(MIB),
        concurrency: realms.concurrency.get(),
        http: HttpLimits {
            private_networks: false,
            ..limits(config).http
        },
    };
    let runtime =
        Runtime::observed(realm_limits, Arc::new(observed)).map_err(ExtensionError::new)?;
    let steps = extensions.flow_steps();
    let actions = extensions.all_required_actions();
    let provided = extensions
        .provider_ids()
        .into_iter()
        .chain(steps.providers().map(|(id, _)| id.clone()))
        .chain(actions.ids().cloned())
        .chain(
            [EMAIL_LISTENER, LOG_LISTENER, WEBHOOK_SINK]
                .into_iter()
                .map(ProviderId::from_builtin),
        )
        .collect();
    let components = Arc::new(Realms {
        runtimes: TenantRuntimes::new(runtime, shares),
        module_limit: realms.module_max_bytes,
        provided,
        compiling: Semaphore::new(usize::try_from(realms.concurrency.get()).unwrap_or(usize::MAX)),
        compiled: Cache::new(realms.compiled_modules.get()),
    });
    Ok(RealmProviders {
        admin: Arc::clone(&components) as Arc<dyn RealmComponents>,
        points: Some(components),
    })
}

/// Why a realm's component cannot be had: its storage failed, which may pass, or its module or
/// settings do not run.
#[derive(Debug, Clone)]
enum Unresolved {
    Storage(String),
    Module(String),
}

impl fmt::Display for Unresolved {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Storage(message) | Self::Module(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for Unresolved {}

fn storage(error: impl fmt::Display) -> Unresolved {
    Unresolved::Storage(error.to_string())
}

fn module(error: impl fmt::Display) -> Unresolved {
    Unresolved::Module(error.to_string())
}

/// The runtime of the components realms install. A module compiles once per instance while it
/// stays among the most recently used, whichever realms install it; as many compile at once as
/// calls run.
struct Realms {
    runtimes: TenantRuntimes,
    module_limit: usize,
    provided: BTreeSet<ProviderId>,
    compiling: Semaphore,
    compiled: Cache<ModuleHash, Component>,
}

impl Realms {
    /// The component of the module `hash`, compiled from what `bytes` reads unless it already
    /// is; bytes that do not hash to `hash` are refused.
    async fn compiled(
        &self,
        hash: &ModuleHash,
        bytes: impl Future<Output = Result<Vec<u8>, Unresolved>>,
    ) -> Result<Component, Unresolved> {
        self.compiled
            .try_get_with_by_ref(hash, async {
                let bytes = bytes.await?;
                if fingerprint(&bytes) != hash.as_str() {
                    return Err(module(MISMATCHED));
                }
                let _slot = self.compiling.acquire().await.map_err(module)?;
                Component::load(self.runtimes.whole(), hash.as_str(), bytes)
                    .await
                    .map_err(module)
            })
            .await
            .map_err(|error| error.as_ref().clone())
    }

    async fn extension(
        tx: &dyn TenantTransaction,
        realm: RealmContext,
        name: &ProviderId,
    ) -> Result<Option<RealmExtension>, Unresolved> {
        tx.extensions()
            .get_by_name(realm, name)
            .await
            .map_err(storage)
    }

    /// The component `extension` of `realm` runs, under the installation's name.
    async fn component(
        &self,
        tx: &dyn TenantTransaction,
        realm: RealmContext,
        extension: &RealmExtension,
    ) -> Result<Component, Unresolved> {
        let bytes = async {
            tx.extensions()
                .get_module(realm, &extension.module)
                .await
                .map_err(storage)?
                .map(|module| module.bytes)
                .ok_or_else(|| module(MISSING))
        };
        let component = self.compiled(&extension.module, bytes).await?;
        Ok(component.named(extension.name.as_str()))
    }

    /// The enabled installation `name` of `realm`: its component and its settings.
    async fn installed(
        &self,
        tx: &dyn TenantTransaction,
        realm: RealmContext,
        name: &ProviderId,
    ) -> Result<Option<(Arc<Component>, Value)>, Unresolved> {
        let Some(extension) = Self::extension(tx, realm, name)
            .await?
            .filter(|extension| extension.enabled)
        else {
            return Ok(None);
        };
        let component = self.component(tx, realm, &extension).await?;
        Ok(Some((Arc::new(component), extension.settings.exposed())))
    }
}

#[async_trait]
impl RealmComponents for Realms {
    fn module_limit(&self) -> Option<usize> {
        Some(self.module_limit)
    }

    fn provides(&self, name: &ProviderId) -> bool {
        self.provided.contains(name)
    }

    async fn inspect(
        &self,
        hash: &ModuleHash,
        bytes: Vec<u8>,
    ) -> Result<Arc<dyn InspectedComponent>, String> {
        self.compiled(hash, ready(Ok(bytes)))
            .await
            .map(|component| Arc::new(Inspected(component)) as Arc<dyn InspectedComponent>)
            .map_err(|error| error.to_string())
    }
}

#[async_trait]
impl RealmMappers for Realms {
    async fn mapper(
        &self,
        tx: &dyn TenantTransaction,
        realm: RealmContext,
        name: &ProviderId,
    ) -> Result<Option<Arc<dyn CustomMapper>>, MapperError> {
        let Some((component, settings)) = self
            .installed(tx, realm, name)
            .await
            .map_err(MapperError::new)?
            .filter(|(component, _)| component.maps_claims())
        else {
            return Ok(None);
        };
        ComponentMapper::new(
            self.runtimes.of(realm.tenant_id()).await,
            component,
            &settings,
        )
        .map(|mapper| Some(Arc::new(mapper) as Arc<dyn CustomMapper>))
        .map_err(MapperError::new)
    }
}

#[async_trait]
impl RealmIdpMappers for Realms {
    async fn mapper(
        &self,
        tx: &dyn TenantTransaction,
        realm: RealmContext,
        name: &ProviderId,
    ) -> BrokerResult<Option<Arc<dyn CustomIdpMapper>>> {
        let Some((component, settings)) = self
            .installed(tx, realm, name)
            .await
            .map_err(|error| match error {
                Unresolved::Storage(_) => BrokerError::unavailable(error),
                Unresolved::Module(_) => BrokerError::misconfigured(error),
            })?
            .filter(|(component, _)| component.maps_identities())
        else {
            return Ok(None);
        };
        ComponentIdpMapper::new(
            self.runtimes.of(realm.tenant_id()).await,
            component,
            &settings,
        )
        .map(|mapper| Some(Arc::new(mapper) as Arc<dyn CustomIdpMapper>))
        .map_err(BrokerError::misconfigured)
    }
}

/// What a disabled installation checks: nothing.
struct Accepting;

#[async_trait]
impl AsyncValidator for Accepting {
    async fn check(&self, _: RealmContext, _: &StringMap, _: &str) -> Result<(), CustomViolation> {
        Ok(())
    }
}

#[async_trait]
impl RealmValidators for Realms {
    async fn validator(
        &self,
        tx: &dyn TenantTransaction,
        realm: RealmContext,
        name: &ProviderId,
    ) -> Result<Option<Arc<dyn AsyncValidator>>, CustomViolation> {
        let refused = |error: &dyn fmt::Display| {
            tracing::error!(validator = %name, %error, "a realm's profile validator cannot run");
            CustomViolation::invalid_value()
        };
        let Some(extension) = Self::extension(tx, realm, name)
            .await
            .map_err(|error| refused(&error))?
        else {
            return Ok(None);
        };
        if !extension.enabled {
            return Ok(Some(Arc::new(Accepting)));
        }
        let component = self
            .component(tx, realm, &extension)
            .await
            .map_err(|error| refused(&error))?;
        if !component.validates_values() {
            return Ok(None);
        }
        ComponentValidator::new(
            self.runtimes.of(realm.tenant_id()).await,
            Arc::new(component),
            &extension.settings.exposed(),
        )
        .map(|validator| Some(Arc::new(validator) as Arc<dyn AsyncValidator>))
        .map_err(|error| refused(&error))
    }
}

#[async_trait]
impl RealmSinks for Realms {
    async fn installed(
        &self,
        tx: &dyn TenantTransaction,
        realm: RealmContext,
        name: &ProviderId,
    ) -> StorageResult<bool> {
        Ok(tx
            .extensions()
            .get_by_name(realm, name)
            .await?
            .is_some_and(|extension| extension.enabled))
    }

    async fn sink(
        &self,
        tx: &dyn TenantTransaction,
        realm: RealmContext,
        name: &ProviderId,
    ) -> Result<Option<Arc<dyn EventSink>>, SinkError> {
        let Some((component, settings)) = Realms::installed(self, tx, realm, name)
            .await
            .map_err(|error| match error {
                Unresolved::Storage(_) => SinkError::retryable(error),
                Unresolved::Module(_) => SinkError::permanent(error),
            })?
            .filter(|(component, _)| component.delivers_events())
        else {
            return Ok(None);
        };
        ComponentSink::new(
            self.runtimes.of(realm.tenant_id()).await,
            component,
            &settings,
        )
        .map(|sink| Some(Arc::new(ComponentEvents(sink)) as Arc<dyn EventSink>))
        .map_err(SinkError::permanent)
    }
}

#[async_trait]
impl RealmRoutes for Realms {
    async fn routes(
        &self,
        tx: &dyn TenantTransaction,
        realm: RealmContext,
        name: &ProviderId,
    ) -> Result<Option<Arc<dyn RouteHandler>>, RouteFailure> {
        let Some((component, settings)) = self
            .installed(tx, realm, name)
            .await
            .map_err(|error| match error {
                Unresolved::Storage(reason) => RouteFailure::Unavailable(reason),
                Unresolved::Module(reason) => RouteFailure::Failed(reason),
            })?
            .filter(|(component, _)| component.answers_requests())
        else {
            return Ok(None);
        };
        ComponentRoute::new(
            self.runtimes.of(realm.tenant_id()).await,
            component,
            &settings,
        )
        .map(|route| Some(Arc::new(ComponentRoutes(route)) as Arc<dyn RouteHandler>))
        .map_err(|error| failure(&error))
    }
}

struct Inspected(Component);

impl InspectedComponent for Inspected {
    fn description(&self) -> ComponentDescription {
        let component = &self.0;
        ComponentDescription {
            name: component.declared_name().to_owned(),
            version: component.version().to_owned(),
            points: component
                .points()
                .iter()
                .map(|point| point.as_str().to_owned())
                .collect(),
            hosts: component.hosts().to_vec(),
            installation_schema: component.installation_schema().cloned(),
            usage_schema: component.usage_schema().cloned(),
            secret_settings: component.secret_settings(),
        }
    }

    fn installation_settings(&self, settings: Value) -> Value {
        self.0.installation_settings(settings)
    }

    fn check_installation(&self, settings: &Value) -> Result<(), String> {
        self.0
            .check_installation(settings)
            .map_err(|error| error.to_string())
    }

    fn check_usage(&self, settings: &StringMap) -> Result<(), String> {
        self.0
            .check_usage(settings)
            .map_err(|error| error.to_string())
    }
}

#[cfg(test)]
mod tests {
    use crate::components::DefaultShares;
    use crate::config::{ComponentsConfig, RealmComponentsConfig};

    use super::*;

    const FIXTURE: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../kc-wasm/tests/fixtures/test-mapper.wasm"
    );

    fn runtime() -> Arc<dyn RealmComponents> {
        let config = ServerConfig {
            components: ComponentsConfig {
                realms: RealmComponentsConfig {
                    enabled: true,
                    ..RealmComponentsConfig::default()
                },
                ..ComponentsConfig::default()
            },
            ..ServerConfig::default()
        };
        realms(
            &config,
            &Extensions::default(),
            Arc::new(DefaultShares::default()),
        )
        .unwrap()
        .admin()
    }

    #[tokio::test]
    async fn modules_compile_once_by_hash_and_only_from_bytes_of_that_hash() {
        let components = runtime();
        let bytes = tokio::fs::read(FIXTURE).await.unwrap();
        let hash: ModuleHash = fingerprint(&bytes).parse().unwrap();

        let first = components.inspect(&hash, bytes.clone()).await.unwrap();
        let cached = components
            .inspect(&hash, b"not read".to_vec())
            .await
            .unwrap();
        assert_eq!(cached.description(), first.description());

        let other: ModuleHash = fingerprint(b"other").parse().unwrap();
        let refused = components.inspect(&other, bytes).await.err().unwrap();
        assert_eq!(refused, MISMATCHED);
    }
}
