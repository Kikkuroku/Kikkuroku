use kc_wasm::{Call, CallObserver, WasmErrorKind};

use crate::telemetry::{self, ComponentCall, ComponentOrigin};

/// Counts the calls of the components a runtime runs; a realm's component is named, and
/// calls carry their tenant and realm, only with `realm_labels`.
pub(super) struct Observed {
    pub(super) origin: ComponentOrigin,
    pub(super) realm_labels: bool,
}

impl CallObserver for Observed {
    fn called(&self, call: &Call<'_>) {
        let named = self.origin == ComponentOrigin::Operator || self.realm_labels;
        telemetry::component_call(&ComponentCall {
            origin: self.origin,
            point: call.point.as_str(),
            component: named.then_some(call.component),
            failure: call.failure.map(WasmErrorKind::as_str),
            realm: self.realm_labels.then_some((call.tenant, call.realm)),
            elapsed: call.elapsed,
        });
    }
}
