use std::collections::BTreeSet;
use std::fmt;
use std::future::Future;
use std::sync::Arc;
use std::time::Instant;

use kc_model::StringMap;
use serde_json::{Map, Value};
use wasmtime::component::{Instance, InstancePre};
use wasmtime::{Store, Trap};

use crate::bindings::event_sink::EventSinkComponentIndices;
use crate::bindings::event_sink::exports::kikkuroku::extension::event_sink::Delivery;
use crate::bindings::idp_mapper::IdpMapperComponentIndices;
use crate::bindings::idp_mapper::exports::kikkuroku::extension::idp_mapper::{
    Account, Mapping as IdentityMapping,
};
use crate::bindings::plugin::PluginComponentIndices;
use crate::bindings::plugin::kikkuroku::extension::types::Failure;
use crate::bindings::profile_validator::ProfileValidatorComponentIndices;
use crate::bindings::profile_validator::exports::kikkuroku::extension::profile_validator::{
    ValueCheck, Violation,
};
use crate::bindings::protocol_mapper::ProtocolMapperComponentIndices;
use crate::bindings::protocol_mapper::exports::kikkuroku::extension::protocol_mapper::{
    Mapping, Token,
};
use crate::bindings::route::RouteComponentIndices;
use crate::bindings::route::exports::kikkuroku::extension::route::{
    Request as RouteRequest, Response as RouteResponse,
};
use crate::described;
use crate::error::{WasmError, WasmErrorKind, WasmResult};
use crate::host::HostState;
use crate::hosts;
use crate::observer::Call;
use crate::outbound::Calls;
use crate::point::ExtensionPoint;
use crate::runtime::Runtime;
use crate::settings::{self, SettingsSchema};
use crate::text;

/// The tenant of calls made while the component is installed.
const INSTALLING: &str = "";

/// A compiled component that implements at least one world the server knows, with what it
/// told about itself when it was loaded. Clones share the compiled code; each may go by
/// another name.
#[derive(Clone)]
pub struct Component {
    name: Arc<str>,
    loaded: Arc<Loaded>,
}

struct Loaded {
    declared_name: String,
    version: String,
    pre: InstancePre<HostState>,
    claims: Option<ProtocolMapperComponentIndices>,
    identities: Option<IdpMapperComponentIndices>,
    values: Option<ProfileValidatorComponentIndices>,
    events: Option<EventSinkComponentIndices>,
    routes: Option<RouteComponentIndices>,
    /// The hosts it declared it sends HTTP requests to.
    hosts: Arc<[String]>,
    points: BTreeSet<ExtensionPoint>,
    installation: Option<SettingsSchema>,
    usage: Option<SettingsSchema>,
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
        let plugin = PluginComponentIndices::new(&pre).map_err(invalid)?;
        let claims = ProtocolMapperComponentIndices::new(&pre);
        let identities = IdpMapperComponentIndices::new(&pre);
        let values = ProfileValidatorComponentIndices::new(&pre);
        let events = EventSinkComponentIndices::new(&pre);
        let routes = RouteComponentIndices::new(&pre);
        let name: Arc<str> = Arc::from(name);
        let metadata = within(runtime, async {
            let (mut store, instance) = instance(runtime, &pre, &name, INSTALLING, None).await?;
            plugin
                .load(&mut store, &instance)
                .map_err(|error| trapped(&error, &store))?
                .kikkuroku_extension_plugin()
                .call_describe(&mut store)
                .await
                .map_err(|error| trapped(&error, &store))
        })
        .await?;
        described::checked(&metadata)?;
        let declared: BTreeSet<ExtensionPoint> =
            metadata.points.iter().copied().map(Into::into).collect();
        let exports = |point: ExtensionPoint| match point {
            ExtensionPoint::ProtocolMapper => claims.as_ref().err(),
            ExtensionPoint::IdpMapper => identities.as_ref().err(),
            ExtensionPoint::ProfileValidator => values.as_ref().err(),
            ExtensionPoint::EventSink => events.as_ref().err(),
            ExtensionPoint::Route => routes.as_ref().err(),
        };
        matching(&declared, exports)?;
        let schema = |text: Option<String>| text.as_deref().map(SettingsSchema::parse).transpose();
        let installation = schema(metadata.installation_schema)?;
        hosts::checked(&metadata.hosts, installation.as_ref())?;
        Ok(Self {
            name,
            loaded: Arc::new(Loaded {
                installation,
                usage: schema(metadata.usage_schema)?,
                declared_name: metadata.name,
                version: metadata.version,
                pre,
                claims: claims.ok(),
                identities: identities.ok(),
                values: values.ok(),
                events: events.ok(),
                routes: routes.ok(),
                hosts: metadata.hosts.into(),
                points: declared,
            }),
        })
    }

    pub(crate) fn report<T>(
        &self,
        runtime: &Runtime,
        (tenant, realm): (&str, &str),
        point: ExtensionPoint,
        started: Instant,
        result: &WasmResult<T>,
    ) {
        runtime.observer().called(&Call {
            component: &self.name,
            tenant,
            realm,
            point,
            failure: result.as_ref().err().map(WasmError::kind),
            elapsed: started.elapsed(),
        });
    }

    /// The component under `name`, sharing its compiled code.
    #[must_use]
    pub fn named(&self, name: &str) -> Self {
        Self {
            name: Arc::from(name),
            loaded: Arc::clone(&self.loaded),
        }
    }

    /// The extension points the component declared, and exports.
    pub fn points(&self) -> &BTreeSet<ExtensionPoint> {
        &self.loaded.points
    }

    /// Whether the component maps claims (`protocol-mapper`).
    pub fn maps_claims(&self) -> bool {
        self.loaded.claims.is_some()
    }

    /// Whether the component maps brokered identities (`idp-mapper`).
    pub fn maps_identities(&self) -> bool {
        self.loaded.identities.is_some()
    }

    /// Whether the component checks values of the user profile (`profile-validator`).
    pub fn validates_values(&self) -> bool {
        self.loaded.values.is_some()
    }

    /// Whether the component receives events (`event-sink`).
    pub fn delivers_events(&self) -> bool {
        self.loaded.events.is_some()
    }

    /// Whether the component answers HTTP requests (`route`).
    pub fn answers_requests(&self) -> bool {
        self.loaded.routes.is_some()
    }

    /// The hosts the component declared it sends HTTP requests to; `{setting}` stands for the
    /// host of the URL in that installation setting.
    pub fn hosts(&self) -> &[String] {
        &self.loaded.hosts
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn version(&self) -> &str {
        &self.loaded.version
    }

    /// The name the component gives itself.
    pub fn declared_name(&self) -> &str {
        &self.loaded.declared_name
    }

    /// The JSON Schema of its installation settings, as it declared it.
    pub fn installation_schema(&self) -> Option<&Value> {
        self.loaded
            .installation
            .as_ref()
            .map(SettingsSchema::document)
    }

    /// The JSON Schema of the settings of each use, as it declared it.
    pub fn usage_schema(&self) -> Option<&Value> {
        self.loaded.usage.as_ref().map(SettingsSchema::document)
    }

    /// The installation settings the component marks secret.
    pub fn secret_settings(&self) -> BTreeSet<String> {
        self.loaded
            .installation
            .as_ref()
            .map(|schema| schema.secrets().clone())
            .unwrap_or_default()
    }

    /// `settings` with their keys spelt as the component's installation schema names them,
    /// matched ignoring case, `_` and `-`, as environment variables are read in lower case.
    pub fn installation_settings(&self, settings: Value) -> Value {
        match &self.loaded.installation {
            Some(schema) => schema.named(settings),
            None => settings,
        }
    }

    /// Whether `settings` are installation settings the component takes, the hosts it names
    /// among them included.
    pub fn check_installation(&self, settings: &Value) -> WasmResult<()> {
        settings::check(self.loaded.installation.as_ref(), settings)?;
        self.granted_hosts(settings).map(drop)
    }

    /// The hosts the component may send HTTP requests to when installed with `installation`.
    pub(crate) fn granted_hosts(&self, installation: &Value) -> WasmResult<Arc<[String]>> {
        hosts::granted(&self.loaded.hosts, installation)
    }

    /// Whether `settings` are settings of one use the component takes.
    pub fn check_usage(&self, settings: &StringMap) -> WasmResult<()> {
        let object: Map<String, Value> = settings
            .iter()
            .map(|(key, value)| (key.clone(), Value::String(value.clone())))
            .collect();
        settings::check(self.loaded.usage.as_ref(), &Value::Object(object))
    }

    pub(crate) async fn map_claims(
        &self,
        runtime: &Runtime,
        tenant: &str,
        mapping: &Mapping,
    ) -> WasmResult<Result<Token, Failure>> {
        let indices = self
            .loaded
            .claims
            .as_ref()
            .ok_or_else(|| absent("protocol mapper"))?;
        within(runtime, async {
            let (mut store, instance) =
                instance(runtime, &self.loaded.pre, &self.name, tenant, None).await?;
            indices
                .load(&mut store, &instance)
                .map_err(|error| trapped(&error, &store))?
                .kikkuroku_extension_protocol_mapper()
                .call_map_claims(&mut store, mapping)
                .await
                .map_err(|error| trapped(&error, &store))
        })
        .await
    }

    pub(crate) async fn check_value(
        &self,
        runtime: &Runtime,
        tenant: &str,
        check: &ValueCheck,
    ) -> WasmResult<Result<Option<Violation>, Failure>> {
        let indices = self
            .loaded
            .values
            .as_ref()
            .ok_or_else(|| absent("profile validator"))?;
        within(runtime, async {
            let (mut store, instance) =
                instance(runtime, &self.loaded.pre, &self.name, tenant, None).await?;
            indices
                .load(&mut store, &instance)
                .map_err(|error| trapped(&error, &store))?
                .kikkuroku_extension_profile_validator()
                .call_check_value(&mut store, check)
                .await
                .map_err(|error| trapped(&error, &store))
        })
        .await
    }

    pub(crate) async fn deliver(
        &self,
        runtime: &Runtime,
        (tenant, hosts): (&str, &Arc<[String]>),
        delivery: &Delivery,
    ) -> WasmResult<Result<(), Failure>> {
        let indices = self
            .loaded
            .events
            .as_ref()
            .ok_or_else(|| absent("event sink"))?;
        let calls = Calls::new(
            runtime.client().clone(),
            Arc::clone(hosts),
            runtime.limits().http,
        );
        within(runtime, async {
            let (mut store, instance) =
                instance(runtime, &self.loaded.pre, &self.name, tenant, Some(calls)).await?;
            indices
                .load(&mut store, &instance)
                .map_err(|error| trapped(&error, &store))?
                .kikkuroku_extension_event_sink()
                .call_deliver(&mut store, delivery)
                .await
                .map_err(|error| trapped(&error, &store))
        })
        .await
    }

    pub(crate) async fn handle(
        &self,
        runtime: &Runtime,
        (tenant, hosts): (&str, &Arc<[String]>),
        request: &RouteRequest,
    ) -> WasmResult<Result<RouteResponse, Failure>> {
        let indices = self.loaded.routes.as_ref().ok_or_else(|| absent("route"))?;
        let calls = Calls::new(
            runtime.client().clone(),
            Arc::clone(hosts),
            runtime.limits().http,
        );
        within(runtime, async {
            let (mut store, instance) =
                instance(runtime, &self.loaded.pre, &self.name, tenant, Some(calls)).await?;
            indices
                .load(&mut store, &instance)
                .map_err(|error| trapped(&error, &store))?
                .kikkuroku_extension_route()
                .call_handle(&mut store, request)
                .await
                .map_err(|error| trapped(&error, &store))
        })
        .await
    }

    pub(crate) async fn map_identity(
        &self,
        runtime: &Runtime,
        tenant: &str,
        mapping: &IdentityMapping,
    ) -> WasmResult<Result<Account, Failure>> {
        let indices = self
            .loaded
            .identities
            .as_ref()
            .ok_or_else(|| absent("identity provider mapper"))?;
        within(runtime, async {
            let (mut store, instance) =
                instance(runtime, &self.loaded.pre, &self.name, tenant, None).await?;
            indices
                .load(&mut store, &instance)
                .map_err(|error| trapped(&error, &store))?
                .kikkuroku_extension_idp_mapper()
                .call_map_identity(&mut store, mapping)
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
            .field("version", &self.loaded.version)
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

/// Whether the component exports exactly the extension points it `declared`; `missing` tells
/// why a point's interface is not exported as the server expects.
fn matching<'e>(
    declared: &BTreeSet<ExtensionPoint>,
    missing: impl Fn(ExtensionPoint) -> Option<&'e wasmtime::Error>,
) -> WasmResult<()> {
    let invalid = |message: String| WasmError::new(WasmErrorKind::Invalid, message);
    if declared.is_empty() {
        return Err(invalid(
            "the component declares no extension point".to_owned(),
        ));
    }
    let problems: Vec<String> = ExtensionPoint::ALL
        .into_iter()
        .filter_map(|point| match (declared.contains(&point), missing(point)) {
            (true, Some(error)) => Some(format!(
                "it declares {point} but does not export it as the server expects: {error}"
            )),
            (false, None) => Some(format!("it exports {point} without declaring it")),
            _ => None,
        })
        .collect();
    if problems.is_empty() {
        Ok(())
    } else {
        Err(invalid(format!(
            "the component's extension points do not match its exports: {}",
            problems.join("; ")
        )))
    }
}

fn absent(point: &str) -> WasmError {
    WasmError::new(
        WasmErrorKind::Invalid,
        format!("the component implements no {point}"),
    )
}

/// A store for one call and the component instantiated in it; `http` is what the call may send.
async fn instance(
    runtime: &Runtime,
    pre: &InstancePre<HostState>,
    name: &Arc<str>,
    tenant: &str,
    http: Option<Calls>,
) -> WasmResult<(Store<HostState>, Instance)> {
    let mut store = runtime.store(HostState::new(
        Arc::clone(name),
        tenant.to_owned(),
        runtime.limits().memory,
        http,
    ));
    let instance = pre
        .instantiate_async(&mut store)
        .await
        .map_err(|error| trapped(&error, &store))?;
    Ok((store, instance))
}

/// What the component's own failure says, as an error: `unavailable` ones may pass later.
pub(crate) fn declined(failure: &Failure) -> WasmError {
    match failure {
        Failure::Invalid(message) => WasmError::new(
            WasmErrorKind::Declined,
            format!("invalid: {}", text::line(message)),
        ),
        Failure::Unavailable(message) => WasmError::new(
            WasmErrorKind::Unavailable,
            format!("unavailable: {}", text::line(message)),
        ),
        Failure::Refused(message) => WasmError::new(
            WasmErrorKind::Declined,
            format!("refused: {}", text::line(message)),
        ),
    }
}

/// A trap, with what the call wrote to standard error.
fn trapped(error: &wasmtime::Error, store: &Store<HostState>) -> WasmError {
    let cause = error
        .downcast_ref::<Trap>()
        .map_or_else(|| error.root_cause().to_string(), ToString::to_string);
    let stderr = store.data().stderr();
    let message = if stderr.trim().is_empty() {
        text::line(&cause)
    } else {
        format!("{}: {}", text::line(&cause), text::line(stderr.trim_end()))
    };
    WasmError::new(WasmErrorKind::Trapped, message)
}
