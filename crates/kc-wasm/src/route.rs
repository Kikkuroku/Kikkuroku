use std::fmt;
use std::sync::Arc;
use std::time::Instant;

use kc_model::RealmContext;
use serde_json::Value;

use crate::bindings::plugin::kikkuroku::extension::types::CallContext;
use crate::bindings::route::exports::kikkuroku::extension::route::{Request, Response};
use crate::component::{Component, declined};
use crate::error::{WasmError, WasmErrorKind, WasmResult};
use crate::point::ExtensionPoint;
use crate::runtime::Runtime;

const STATUSES: std::ops::RangeInclusive<u16> = 100..=599;

/// An HTTP request to a component's routes; `path` is below the component's prefix.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteRequest {
    pub method: String,
    pub path: String,
    pub query: Option<String>,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub subject: Option<Value>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

/// The routes a component answers, run with its installation settings.
pub struct ComponentRoute {
    runtime: Arc<Runtime>,
    component: Arc<Component>,
    installation: String,
}

impl ComponentRoute {
    /// Fails when `installation` are not settings the component takes.
    pub fn new(
        runtime: Arc<Runtime>,
        component: Arc<Component>,
        installation: &Value,
    ) -> WasmResult<Self> {
        component.check_installation(installation)?;
        Ok(Self {
            runtime,
            component,
            installation: installation.to_string(),
        })
    }

    /// The component's answer to `request` in `realm`; one with a status outside 100–599 or
    /// a body larger than the runtime's HTTP answers is refused.
    pub async fn handle(
        &self,
        realm: RealmContext,
        request: RouteRequest,
    ) -> WasmResult<RouteResponse> {
        let tenant = realm.tenant_id().to_string();
        let call = Request {
            context: CallContext {
                tenant: tenant.clone(),
                realm: realm.realm_id().to_string(),
            },
            installation: self.installation.clone(),
            method: request.method,
            path: request.path,
            query: request.query,
            headers: request.headers,
            body: request.body,
            subject: request.subject.map(|subject| subject.to_string()),
        };
        let started = Instant::now();
        let limit = self.runtime.limits().http.response_bytes;
        let answered = self
            .component
            .handle(&self.runtime, &tenant, &call)
            .await
            .and_then(|answer| answer.map_err(|failure| declined(&failure)))
            .and_then(|response| answered(response, limit));
        self.component.report(
            &self.runtime,
            (&tenant, &call.context.realm),
            ExtensionPoint::Route,
            started,
            &answered,
        );
        answered
    }
}

fn answered(response: Response, limit: usize) -> WasmResult<RouteResponse> {
    if !STATUSES.contains(&response.status) {
        return Err(WasmError::new(
            WasmErrorKind::Answer,
            format!("{} is no HTTP status", response.status),
        ));
    }
    if response.body.len() > limit {
        return Err(WasmError::new(
            WasmErrorKind::Answer,
            format!("the body is larger than {limit} bytes"),
        ));
    }
    Ok(RouteResponse {
        status: response.status,
        headers: response.headers,
        body: response.body,
    })
}

impl fmt::Debug for ComponentRoute {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ComponentRoute")
            .field("component", &self.component)
            .finish_non_exhaustive()
    }
}
