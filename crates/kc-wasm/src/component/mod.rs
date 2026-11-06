mod actions;
mod calls;
mod io;
mod load;
mod run;
mod schemas;
mod steps;

use std::collections::BTreeSet;
use std::fmt;
use std::sync::Arc;
use std::time::Instant;

use wasmtime::component::InstancePre;

pub(crate) use self::actions::ActionQuestion;
use self::actions::Actions;
pub(crate) use self::run::declined;
pub(crate) use self::steps::StepQuestion;
use self::steps::Steps;
use crate::bindings::event_sink::EventSinkComponentIndices;
use crate::bindings::idp_mapper::IdpMapperComponentIndices;
use crate::bindings::profile_validator::ProfileValidatorComponentIndices;
use crate::bindings::protocol_mapper::ProtocolMapperComponentIndices;
use crate::bindings::route::RouteComponentIndices;
use crate::error::{WasmError, WasmResult};
use crate::host::HostState;
use crate::observer::Call;
use crate::point::ExtensionPoint;
use crate::runtime::Runtime;
use crate::settings::SettingsSchema;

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
    steps: Option<Steps>,
    actions: Option<Actions>,
    /// The hosts it declared it sends HTTP requests to.
    hosts: Arc<[String]>,
    points: BTreeSet<ExtensionPoint>,
    installation: Option<SettingsSchema>,
    usage: Option<SettingsSchema>,
}

impl Component {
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
}

impl fmt::Debug for Component {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Component")
            .field("name", &self.name)
            .field("version", &self.loaded.version)
            .finish_non_exhaustive()
    }
}
