use std::fmt;
use std::sync::Arc;
use std::time::Instant;

use kc_model::RealmContext;
use serde_json::Value;

use crate::bindings::event_sink::exports::kikkuroku::extension::event_sink::Delivery;
use crate::bindings::plugin::kikkuroku::extension::types::CallContext;
use crate::component::{Component, declined};
use crate::error::WasmResult;
use crate::point::ExtensionPoint;
use crate::runtime::Runtime;

/// An event sink a component implements, run with its installation settings; it may send HTTP
/// requests to the hosts it declared.
pub struct ComponentSink {
    runtime: Arc<Runtime>,
    component: Arc<Component>,
    installation: String,
    hosts: Arc<[String]>,
}

impl ComponentSink {
    /// Fails when `installation` are not settings the component takes.
    pub fn new(
        runtime: Arc<Runtime>,
        component: Arc<Component>,
        installation: &Value,
    ) -> WasmResult<Self> {
        component.check_installation(installation)?;
        Ok(Self {
            runtime,
            hosts: component.granted_hosts(installation)?,
            component,
            installation: installation.to_string(),
        })
    }

    /// Delivers `event`, an event of `realm` as JSON; an error of kind `Unavailable` or
    /// `TimedOut` may pass on a later attempt.
    pub async fn deliver(&self, realm: RealmContext, event: String) -> WasmResult<()> {
        let tenant = realm.tenant_id().to_string();
        let delivery = Delivery {
            context: CallContext {
                tenant: tenant.clone(),
                realm: realm.realm_id().to_string(),
            },
            installation: self.installation.clone(),
            event,
        };
        let started = Instant::now();
        let delivered = self
            .component
            .deliver(&self.runtime, (&tenant, &self.hosts), &delivery)
            .await
            .and_then(|answer| answer.map_err(|failure| declined(&failure)));
        self.component.report(
            &self.runtime,
            (&tenant, &delivery.context.realm),
            ExtensionPoint::EventSink,
            started,
            &delivered,
        );
        delivered
    }
}

impl fmt::Debug for ComponentSink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ComponentSink")
            .field("component", &self.component)
            .finish_non_exhaustive()
    }
}
