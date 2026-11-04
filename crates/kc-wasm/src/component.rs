use std::collections::BTreeSet;
use std::fmt;
use std::future::Future;
use std::sync::Arc;

use kc_model::StringMap;
use serde_json::{Map, Value};
use wasmtime::{Store, Trap};

use crate::bindings::exports::kikkuroku::extension::protocol_mapper::{Failure, Mapping, Token};
use crate::bindings::{ProtocolMapperComponent, ProtocolMapperComponentPre};
use crate::error::{WasmError, WasmErrorKind, WasmResult};
use crate::host::HostState;
use crate::runtime::Runtime;
use crate::settings::{self, Schema};

/// The tenant of calls made while the component is installed.
const INSTALLING: &str = "";

/// A compiled component that implements a world the server knows, with what it told about
/// itself when it was loaded.
pub struct Component {
    name: Arc<str>,
    version: String,
    pre: ProtocolMapperComponentPre<HostState>,
    installation: Option<Schema>,
    usage: Option<Schema>,
}

impl Component {
    /// Compiles `bytes` off the async threads, links them to what the server offers, and asks
    /// the component to describe itself.
    pub async fn load(runtime: &Runtime, name: &str, bytes: Vec<u8>) -> WasmResult<Self> {
        let invalid = |error: wasmtime::Error| WasmError::new(WasmErrorKind::Invalid, error);
        let engine = runtime.engine().clone();
        let compiled = tokio::task::spawn_blocking(move || {
            wasmtime::component::Component::new(&engine, &bytes)
        })
        .await
        .map_err(|error| WasmError::new(WasmErrorKind::Host, error))?
        .map_err(invalid)?;
        let pre = runtime
            .linker()
            .instantiate_pre(&compiled)
            .map_err(invalid)?;
        let pre = ProtocolMapperComponentPre::new(pre).map_err(invalid)?;
        let name: Arc<str> = Arc::from(name);
        let metadata = within(runtime, async {
            let (mut store, instance) = instance(runtime, &pre, &name, INSTALLING).await?;
            instance
                .kikkuroku_extension_plugin()
                .call_describe(&mut store)
                .await
                .map_err(|error| trapped(&error, &store))
        })
        .await?;
        let schema = |text: Option<String>| text.as_deref().map(Schema::parse).transpose();
        Ok(Self {
            installation: schema(metadata.installation_schema)?,
            usage: schema(metadata.usage_schema)?,
            name,
            version: metadata.version,
            pre,
        })
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn version(&self) -> &str {
        &self.version
    }

    /// The installation settings the component marks secret.
    pub fn secret_settings(&self) -> BTreeSet<String> {
        self.installation
            .as_ref()
            .map(|schema| schema.secrets().clone())
            .unwrap_or_default()
    }

    /// `settings` with their keys spelt as the component's installation schema names them,
    /// matched ignoring case, `_` and `-`, as environment variables are read in lower case.
    pub fn installation_settings(&self, settings: Value) -> Value {
        match &self.installation {
            Some(schema) => schema.named(settings),
            None => settings,
        }
    }

    /// Whether `settings` are installation settings the component takes.
    pub fn check_installation(&self, settings: &Value) -> WasmResult<()> {
        settings::check(self.installation.as_ref(), settings)
    }

    /// Whether `settings` are settings of one use the component takes.
    pub fn check_usage(&self, settings: &StringMap) -> WasmResult<()> {
        let object: Map<String, Value> = settings
            .iter()
            .map(|(key, value)| (key.clone(), Value::String(value.clone())))
            .collect();
        settings::check(self.usage.as_ref(), &Value::Object(object))
    }

    pub(crate) async fn map_claims(
        &self,
        runtime: &Runtime,
        tenant: &str,
        mapping: &Mapping,
    ) -> WasmResult<Result<Token, Failure>> {
        within(runtime, async {
            let (mut store, instance) = instance(runtime, &self.pre, &self.name, tenant).await?;
            instance
                .kikkuroku_extension_protocol_mapper()
                .call_map_claims(&mut store, mapping)
                .await
                .map_err(|error| trapped(&error, &store))
        })
        .await
    }
}

impl fmt::Debug for Component {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Component")
            .field("name", &self.name)
            .field("version", &self.version)
            .finish_non_exhaustive()
    }
}

/// `call` in a free slot, given up once it took longer than the wall time.
async fn within<R>(runtime: &Runtime, call: impl Future<Output = WasmResult<R>>) -> WasmResult<R> {
    let wall = runtime.limits().wall;
    tokio::time::timeout(wall, async {
        let _slot = runtime.slot().await?;
        call.await
    })
    .await
    .map_err(|_| {
        WasmError::new(
            WasmErrorKind::TimedOut,
            format!("the call took longer than {} ms", wall.as_millis()),
        )
    })?
}

async fn instance(
    runtime: &Runtime,
    pre: &ProtocolMapperComponentPre<HostState>,
    name: &Arc<str>,
    tenant: &str,
) -> WasmResult<(Store<HostState>, ProtocolMapperComponent)> {
    let mut store = runtime.store(HostState::new(
        Arc::clone(name),
        tenant.to_owned(),
        runtime.limits().memory,
    ));
    let instance = pre
        .instantiate_async(&mut store)
        .await
        .map_err(|error| trapped(&error, &store))?;
    Ok((store, instance))
}

/// A trap, with what the call wrote to standard error.
fn trapped(error: &wasmtime::Error, store: &Store<HostState>) -> WasmError {
    let cause = error
        .downcast_ref::<Trap>()
        .map_or_else(|| error.root_cause().to_string(), ToString::to_string);
    let stderr = store.data().stderr();
    let message = if stderr.trim().is_empty() {
        cause
    } else {
        format!("{cause}: {}", stderr.trim_end())
    };
    WasmError::new(WasmErrorKind::Trapped, message)
}
