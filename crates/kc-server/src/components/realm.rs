use std::collections::BTreeSet;
use std::future::{Future, ready};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use kc_admin_api::components::{ComponentDescription, InspectedComponent, RealmComponents};
use kc_crypto::fingerprint;
use kc_model::{ModuleHash, ProviderId, RealmContext, RealmExtension};
use kc_oidc::{CustomMapper, MapperError, RealmMappers};
use kc_storage::TenantTransaction;
use kc_wasm::{Component, ComponentMapper, HttpLimits, Limits, Runtime};
use moka::future::Cache;
use serde_json::Value;
use tokio::sync::Semaphore;

use super::operator::limits;
use super::{MIB, RealmProviders};
use crate::config::ComponentsConfig;
use crate::email_events::EMAIL_LISTENER;
use crate::extension::{ExtensionError, Extensions};
use crate::state::LOG_LISTENER;
use crate::webhook::WEBHOOK_SINK;

const MISMATCHED: &str = "the module's bytes do not hash to its name";
const MISSING: &str = "the module of the installation is missing";

/// The components realms install: none unless `components.realms.enabled`. They run with the
/// realms' limits and never reach private networks; they cannot take the ids the server
/// provides.
pub fn realms(
    config: &ComponentsConfig,
    extensions: &Extensions,
) -> Result<RealmProviders, ExtensionError> {
    let realms = &config.realms;
    if !realms.enabled {
        return Ok(RealmProviders::default());
    }
    let runtime = Runtime::new(Limits {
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
    })
    .map_err(ExtensionError::new)?;
    let provided = extensions
        .provider_ids()
        .into_iter()
        .chain(
            [EMAIL_LISTENER, LOG_LISTENER, WEBHOOK_SINK]
                .into_iter()
                .map(ProviderId::from_builtin),
        )
        .collect();
    let components = Arc::new(Realms {
        runtime,
        module_limit: realms.module_max_bytes,
        provided,
        compiling: Semaphore::new(usize::try_from(realms.concurrency.get()).unwrap_or(usize::MAX)),
        compiled: Cache::new(realms.compiled_modules.get()),
    });
    Ok(RealmProviders {
        admin: Arc::clone(&components) as Arc<dyn RealmComponents>,
        mappers: Some(components),
    })
}

/// The runtime of the components realms install. A module compiles once per instance while it
/// stays among the most recently used, whichever realms install it; as many compile at once as
/// calls run.
struct Realms {
    runtime: Arc<Runtime>,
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
        bytes: impl Future<Output = Result<Vec<u8>, String>>,
    ) -> Result<Component, String> {
        self.compiled
            .try_get_with_by_ref(hash, async {
                let bytes = bytes.await?;
                if fingerprint(&bytes) != hash.as_str() {
                    return Err(MISMATCHED.to_owned());
                }
                let _slot = self
                    .compiling
                    .acquire()
                    .await
                    .map_err(|error| error.to_string())?;
                Component::load(&self.runtime, hash.as_str(), bytes)
                    .await
                    .map_err(|error| error.to_string())
            })
            .await
            .map_err(|error| error.as_ref().clone())
    }

    /// The installation `name` of `realm`, when enabled, and its component under that name.
    async fn installed(
        &self,
        tx: &dyn TenantTransaction,
        realm: RealmContext,
        name: &ProviderId,
    ) -> Result<Option<(Component, RealmExtension)>, String> {
        let Some(extension) = tx
            .extensions()
            .get_by_name(realm, name)
            .await
            .map_err(|error| error.to_string())?
            .filter(|extension| extension.enabled)
        else {
            return Ok(None);
        };
        let module = async {
            tx.extensions()
                .get_module(realm, &extension.module)
                .await
                .map_err(|error| error.to_string())?
                .map(|module| module.bytes)
                .ok_or_else(|| MISSING.to_owned())
        };
        let component = self.compiled(&extension.module, module).await?;
        Ok(Some((component.named(name.as_str()), extension)))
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
        let Some((component, extension)) = self
            .installed(tx, realm, name)
            .await
            .map_err(MapperError::new)?
            .filter(|(component, _)| component.maps_claims())
        else {
            return Ok(None);
        };
        ComponentMapper::new(
            Arc::clone(&self.runtime),
            Arc::new(component),
            &extension.settings.exposed(),
        )
        .map(|mapper| Some(Arc::new(mapper) as Arc<dyn CustomMapper>))
        .map_err(MapperError::new)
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
}

#[cfg(test)]
mod tests {
    use crate::config::RealmComponentsConfig;

    use super::*;

    const FIXTURE: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../kc-wasm/tests/fixtures/test-mapper.wasm"
    );

    fn runtime() -> Arc<dyn RealmComponents> {
        let config = ComponentsConfig {
            realms: RealmComponentsConfig {
                enabled: true,
                ..RealmComponentsConfig::default()
            },
            ..ComponentsConfig::default()
        };
        realms(&config, &Extensions::default()).unwrap().admin()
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
