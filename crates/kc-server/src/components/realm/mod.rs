mod actions;
mod compiling;
mod modules;
mod steps;

use std::collections::BTreeSet;
use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use kc_admin_api::components::{ComponentDescription, InspectedComponent, RealmComponents};
use kc_broker::{BrokerError, BrokerResult, CustomIdpMapper, RealmIdpMappers};
use kc_core::user_profile::{AsyncValidator, CustomViolation, RealmValidators};
use kc_core::{EventSink, RealmSinks, SinkError};
use kc_model::{ModuleHash, ProviderId, RealmContext, RealmExtension, StringMap, TenantId};
use kc_oidc::{CustomMapper, MapperError, RealmMappers};
use kc_storage::{StorageResult, TenantTransaction};
use kc_wasm::{
    Component, ComponentIdpMapper, ComponentMapper, ComponentRoute, ComponentSink,
    ComponentValidator, HttpLimits, Limits, Runtime,
};
use serde_json::Value;

use self::modules::Modules;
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
    let realms = &server.components.realms;
    if !realms.enabled {
        return Ok(RealmProviders::default());
    }
    let components = Arc::new(Realms::new(server, extensions, shares)?);
    Ok(RealmProviders {
        admin: Arc::clone(&components) as Arc<dyn RealmComponents>,
        points: Some(components),
    })
}

impl Realms {
    fn new(
        server: &ServerConfig,
        extensions: &Extensions,
        shares: Arc<dyn TenantShares>,
    ) -> Result<Self, ExtensionError> {
        let config = &server.components;
        let realms = &config.realms;
        let observed = Observed {
            origin: ComponentOrigin::Realm,
            realm_labels: server.telemetry.realm_labels,
            calls: extensions.component_calls().clone(),
        };
        let realm_limits = Limits {
            cpu: Duration::from_millis(realms.cpu_millis.get()),
            wall: Duration::from_millis(realms.wall_millis.get()),
            mapping_wall: Duration::from_millis(realms.mapping_wall_millis.get()),
            queue: Duration::from_millis(realms.queue_millis.get()),
            memory: usize::try_from(realms.memory_mib.get())
                .unwrap_or(usize::MAX)
                .saturating_mul(MIB),
            concurrency: realms.concurrency.get(),
            waiting: realms.waiting,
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
        Ok(Self {
            runtimes: TenantRuntimes::new(runtime, shares),
            module_limit: realms.module_max_bytes,
            provided,
            modules: Modules::new(
                realms.concurrency.get(),
                Duration::from_millis(realms.wall_millis.get()),
                realms.compiled_modules.get(),
            ),
        })
    }
}

/// Why a realm's component cannot be had: its storage failed or no slot to compile it came
/// free, which may pass, or its module or settings do not run.
#[derive(Debug, Clone)]
enum Unresolved {
    Unavailable(String),
    Module(String),
}

impl fmt::Display for Unresolved {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unavailable(message) | Self::Module(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for Unresolved {}

fn unavailable(error: impl fmt::Display) -> Unresolved {
    Unresolved::Unavailable(error.to_string())
}

fn module(error: impl fmt::Display) -> Unresolved {
    Unresolved::Module(error.to_string())
}

/// The runtime of the components realms install, and their compiled modules.
struct Realms {
    runtimes: TenantRuntimes,
    module_limit: usize,
    provided: BTreeSet<ProviderId>,
    modules: Modules,
}

impl Realms {
    async fn extension(
        tx: &dyn TenantTransaction,
        realm: RealmContext,
        name: &ProviderId,
    ) -> Result<Option<RealmExtension>, Unresolved> {
        tx.extensions()
            .get_by_name(realm, name)
            .await
            .map_err(unavailable)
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
                .map_err(unavailable)?
                .map(|module| module.bytes)
                .ok_or_else(|| module(MISSING))
        };
        let tenant = realm.tenant_id();
        let runtime = self.runtimes.of(tenant).await;
        let component = self
            .modules
            .running(runtime, tenant, &extension.module, bytes)
            .await?;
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
        tenant: TenantId,
        hash: &ModuleHash,
        bytes: Vec<u8>,
    ) -> Result<Arc<dyn InspectedComponent>, String> {
        let runtime = self.runtimes.of(tenant).await;
        self.modules
            .inspected(runtime, tenant, hash, bytes)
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
                Unresolved::Unavailable(_) => BrokerError::unavailable(error),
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
                Unresolved::Unavailable(_) => SinkError::retryable(error),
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
                Unresolved::Unavailable(reason) => RouteFailure::Unavailable(reason),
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
    use kc_crypto::fingerprint;

    use crate::components::DefaultShares;
    use crate::config::{ComponentsConfig, RealmComponentsConfig};

    use super::modules::MISMATCHED;
    use super::*;

    const FIXTURE: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../kc-wasm/tests/fixtures/test-mapper.wasm"
    );

    fn configured() -> Realms {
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
        Realms::new(
            &config,
            &Extensions::default(),
            Arc::new(DefaultShares::default()),
        )
        .unwrap()
    }

    async fn fixture(path: &str) -> (ModuleHash, Vec<u8>) {
        let bytes = tokio::fs::read(path).await.unwrap();
        (fingerprint(&bytes).parse().unwrap(), bytes)
    }

    #[tokio::test]
    async fn modules_compile_once_by_hash_and_only_from_bytes_of_that_hash() {
        let components = configured();
        let tenant = TenantId::generate();
        let (hash, bytes) = fixture(FIXTURE).await;

        let first = components
            .inspect(tenant, &hash, bytes.clone())
            .await
            .unwrap();
        let cached = components
            .inspect(tenant, &hash, b"not read".to_vec())
            .await
            .unwrap();
        assert_eq!(cached.description(), first.description());

        let other: ModuleHash = fingerprint(b"other").parse().unwrap();
        let refused = components
            .inspect(tenant, &other, bytes)
            .await
            .err()
            .unwrap();
        assert_eq!(refused, MISMATCHED);
    }
}
