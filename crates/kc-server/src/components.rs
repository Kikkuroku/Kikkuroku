//! The operator's WebAssembly components: each `<name>.wasm` file of `components.directory` is
//! an extension named `<name>`, set up from `[extensions.<name>]` like compiled-in ones.

use std::sync::Arc;

use kc_admin_api::components::{NoRealmComponents, RealmComponents};

use crate::config::ComponentsConfig;
use crate::extension::{Extension, ExtensionError, Extensions};

#[cfg(not(feature = "wasm"))]
const NOT_BUILT_IN: &str =
    "components.directory is set, but this server was built without the `wasm` feature";
#[cfg(not(feature = "wasm"))]
const REALMS_NOT_BUILT_IN: &str =
    "components.realms.enabled is set, but this server was built without the `wasm` feature";

/// What the admin API runs the components realms install with: nothing unless
/// `components.realms.enabled`.
#[cfg(not(feature = "wasm"))]
pub fn realms(
    config: &ComponentsConfig,
    _: &Extensions,
) -> Result<Arc<dyn RealmComponents>, ExtensionError> {
    if config.realms.enabled {
        Err(ExtensionError::new(REALMS_NOT_BUILT_IN))
    } else {
        Ok(Arc::new(NoRealmComponents))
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

#[cfg(feature = "wasm")]
pub use self::wasm::{load, realms};

#[cfg(feature = "wasm")]
mod wasm {
    use std::collections::BTreeSet;
    use std::ffi::OsStr;
    use std::path::{Path, PathBuf};
    use std::time::Duration;

    use async_trait::async_trait;
    use futures::{StreamExt, TryStreamExt, stream};
    use kc_admin_api::components::{ComponentDescription, InspectedComponent};
    use kc_core::{EventSink, SinkError};
    use kc_model::{Event, ProviderId};
    use kc_wasm::{
        Component, ComponentIdpMapper, ComponentMapper, ComponentSink, ComponentValidator,
        HttpLimits, Limits, Runtime, WasmErrorKind,
    };
    use serde_json::Value;
    use tokio::fs;
    use tokio::sync::Semaphore;
    use tokio_stream::wrappers::ReadDirStream;

    use super::{
        Arc, ComponentsConfig, Extension, ExtensionError, Extensions, NoRealmComponents,
        RealmComponents,
    };
    use crate::config::resolve_reference;
    use crate::email_events::EMAIL_LISTENER;
    use crate::event_payload::EventPayload;
    use crate::extension::ExtensionConfig;
    use crate::state::LOG_LISTENER;
    use crate::webhook::WEBHOOK_SINK;

    const COMPONENT_EXTENSION: &str = "wasm";
    const HIDDEN_PREFIX: &str = ".";
    const MIB: usize = 1 << 20;
    const POINT_SEPARATOR: &str = ",";
    const INSPECTED: &str = "uploaded";

    /// What the admin API runs the components realms install with: nothing unless
    /// `components.realms.enabled`. They run with the realms' limits and never reach private
    /// networks; they cannot take the ids the server provides.
    pub fn realms(
        config: &ComponentsConfig,
        extensions: &Extensions,
    ) -> Result<Arc<dyn RealmComponents>, ExtensionError> {
        let realms = &config.realms;
        if !realms.enabled {
            return Ok(Arc::new(NoRealmComponents));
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
        Ok(Arc::new(RealmRuntime {
            runtime,
            module_limit: realms.module_max_bytes,
            provided,
            compiling: Semaphore::new(
                usize::try_from(realms.concurrency.get()).unwrap_or(usize::MAX),
            ),
        }))
    }

    /// The runtime of the components realms install; it compiles as many modules at once as
    /// it runs calls.
    struct RealmRuntime {
        runtime: Arc<Runtime>,
        module_limit: usize,
        provided: BTreeSet<ProviderId>,
        compiling: Semaphore,
    }

    #[async_trait]
    impl RealmComponents for RealmRuntime {
        fn module_limit(&self) -> Option<usize> {
            Some(self.module_limit)
        }

        fn provides(&self, name: &ProviderId) -> bool {
            self.provided.contains(name)
        }

        async fn inspect(&self, bytes: Vec<u8>) -> Result<Arc<dyn InspectedComponent>, String> {
            let _slot = self
                .compiling
                .acquire()
                .await
                .map_err(|error| error.to_string())?;
            Component::load(&self.runtime, INSPECTED, bytes)
                .await
                .map(|component| Arc::new(Inspected(component)) as Arc<dyn InspectedComponent>)
                .map_err(|error| error.to_string())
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

    /// The components of the configured directory, by file name, compiled; none without a
    /// directory.
    pub async fn load(
        config: &ComponentsConfig,
    ) -> Result<Vec<Box<dyn Extension>>, ExtensionError> {
        let Some(directory) = &config.directory else {
            return Ok(Vec::new());
        };
        let runtime = Runtime::new(limits(config)).map_err(ExtensionError::new)?;
        let files = files(directory).await?;
        stream::iter(files)
            .then(|path| {
                let runtime = Arc::clone(&runtime);
                async move { component(runtime, &path).await }
            })
            .try_collect()
            .await
    }

    fn limits(config: &ComponentsConfig) -> Limits {
        Limits {
            cpu: Duration::from_millis(config.cpu_millis.get()),
            wall: Duration::from_millis(config.wall_millis.get()),
            memory: usize::try_from(config.memory_mib.get())
                .unwrap_or(usize::MAX)
                .saturating_mul(MIB),
            concurrency: config.concurrency.get(),
            http: HttpLimits {
                requests: config.http_requests.get(),
                response_bytes: config.http_max_bytes,
                timeout: Duration::from_secs(config.http_timeout_secs.get()),
                allow_http: config.allow_http,
                private_networks: config.private_networks,
            },
        }
    }

    /// The `*.wasm` files of `directory`, by name; links are followed.
    async fn files(directory: &Path) -> Result<Vec<PathBuf>, ExtensionError> {
        let unreadable = |error: std::io::Error| {
            ExtensionError::new(format!(
                "cannot read the components of {}: {error}",
                directory.display()
            ))
        };
        let read = fs::read_dir(directory).await.map_err(unreadable)?;
        let paths: BTreeSet<PathBuf> = ReadDirStream::new(read)
            .map_ok(|entry| entry.path())
            .try_filter(|path| std::future::ready(is_component(path)))
            .try_collect()
            .await
            .map_err(unreadable)?;
        Ok(paths.into_iter().collect())
    }

    fn is_component(path: &Path) -> bool {
        let hidden = path
            .file_name()
            .is_some_and(|name| name.to_string_lossy().starts_with(HIDDEN_PREFIX));
        !hidden && path.extension() == Some(OsStr::new(COMPONENT_EXTENSION))
    }

    async fn component(
        runtime: Arc<Runtime>,
        path: &Path,
    ) -> Result<Box<dyn Extension>, ExtensionError> {
        let name = path
            .file_stem()
            .map(|stem| stem.to_string_lossy().into_owned())
            .unwrap_or_default();
        let failed = |error: &dyn std::fmt::Display| {
            ExtensionError::new(format!("component {}: {error}", path.display()))
        };
        let bytes = fs::read(path).await.map_err(|error| failed(&error))?;
        let component = Component::load(&runtime, &name, bytes)
            .await
            .map_err(|error| failed(&error))?;
        let points: Vec<&str> = component
            .points()
            .iter()
            .map(|point| point.as_str())
            .collect();
        tracing::info!(
            component = component.name(),
            version = component.version(),
            points = points.join(POINT_SEPARATOR),
            "loaded a component"
        );
        Ok(Box::new(ComponentExtension {
            runtime,
            component: Arc::new(component),
        }))
    }

    /// A component as an extension: it provides the protocol mapper, identity provider mapper,
    /// profile validator and event sink named like it, those of them it implements.
    struct ComponentExtension {
        runtime: Arc<Runtime>,
        component: Arc<Component>,
    }

    impl Extension for ComponentExtension {
        fn name(&self) -> &str {
            self.component.name()
        }

        fn register(
            &self,
            extensions: Extensions,
            config: &ExtensionConfig,
        ) -> Result<Extensions, ExtensionError> {
            let settings = with_secrets(
                self.component.installation_settings(config.parse()?),
                &self.component.secret_settings(),
            )?;
            let id = ProviderId::parse(self.component.name()).map_err(ExtensionError::new)?;
            let (runtime, component) = (&self.runtime, &self.component);
            let extensions = if component.maps_claims() {
                let mapper =
                    ComponentMapper::new(Arc::clone(runtime), Arc::clone(component), &settings)
                        .map_err(ExtensionError::new)?;
                extensions.with_protocol_mapper(id.clone(), Arc::new(mapper))
            } else {
                extensions
            };
            let extensions = if component.maps_identities() {
                let mapper =
                    ComponentIdpMapper::new(Arc::clone(runtime), Arc::clone(component), &settings)
                        .map_err(ExtensionError::new)?;
                extensions.with_idp_mapper(id.clone(), Arc::new(mapper))
            } else {
                extensions
            };
            let extensions = if component.validates_values() {
                let validator =
                    ComponentValidator::new(Arc::clone(runtime), Arc::clone(component), &settings)
                        .map_err(ExtensionError::new)?;
                extensions.with_awaited_validator(id.clone(), Arc::new(validator))
            } else {
                extensions
            };
            Ok(if component.delivers_events() {
                let sink =
                    ComponentSink::new(Arc::clone(runtime), Arc::clone(component), &settings)
                        .map_err(ExtensionError::new)?;
                extensions.with_event_sink(id, Arc::new(ComponentEvents(sink)))
            } else {
                extensions
            })
        }
    }

    /// An event sink a component implements: it receives events as webhooks do. Answers that
    /// may pass later are retried, the others given up.
    struct ComponentEvents(ComponentSink);

    #[async_trait]
    impl EventSink for ComponentEvents {
        async fn deliver(&self, event: &Event) -> Result<(), SinkError> {
            let payload =
                serde_json::to_string(&EventPayload::from(event)).map_err(SinkError::permanent)?;
            self.0
                .deliver(event.realm(), payload)
                .await
                .map_err(|error| match error.kind() {
                    WasmErrorKind::Unavailable | WasmErrorKind::TimedOut | WasmErrorKind::Host => {
                        SinkError::retryable(error)
                    }
                    _ => SinkError::permanent(error),
                })
        }
    }

    /// `settings` with the `env:` and `file:` references of the secret ones resolved.
    fn with_secrets(settings: Value, secrets: &BTreeSet<String>) -> Result<Value, ExtensionError> {
        let Value::Object(entries) = settings else {
            return Ok(settings);
        };
        entries
            .into_iter()
            .map(|(name, value)| match value {
                Value::String(text) if secrets.contains(&name) => resolve_reference(text)
                    .map(|resolved| (name.clone(), Value::String(resolved)))
                    .map_err(|error| ExtensionError::new(format!("setting {name}: {error}"))),
                value => Ok((name, value)),
            })
            .collect::<Result<_, _>>()
            .map(Value::Object)
    }
}
