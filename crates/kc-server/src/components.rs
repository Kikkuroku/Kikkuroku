//! The operator's WebAssembly components: each `<name>.wasm` file of `components.directory` is
//! an extension named `<name>`, set up from `[extensions.<name>]` like compiled-in ones.

use crate::config::ComponentsConfig;
use crate::extension::{Extension, ExtensionError};

#[cfg(not(feature = "wasm"))]
const NOT_BUILT_IN: &str =
    "components.directory is set, but this server was built without the `wasm` feature";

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
pub use self::wasm::load;

#[cfg(feature = "wasm")]
mod wasm {
    use std::collections::BTreeSet;
    use std::ffi::OsStr;
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::time::Duration;

    use async_trait::async_trait;
    use futures::{StreamExt, TryStreamExt, stream};
    use kc_core::{EventSink, SinkError};
    use kc_model::Event;
    use kc_model::ProviderId;
    use kc_wasm::{
        Component, ComponentIdpMapper, ComponentMapper, ComponentSink, ComponentValidator,
        HttpLimits, Limits, Runtime, WasmErrorKind,
    };
    use serde_json::Value;
    use tokio::fs;
    use tokio_stream::wrappers::ReadDirStream;

    use super::{ComponentsConfig, Extension, ExtensionError};
    use crate::config::resolve_reference;
    use crate::event_payload::EventPayload;
    use crate::extension::{ExtensionConfig, Extensions};

    const COMPONENT_EXTENSION: &str = "wasm";
    const HIDDEN_PREFIX: &str = ".";
    const MIB: usize = 1 << 20;
    const POINT_SEPARATOR: &str = ",";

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
