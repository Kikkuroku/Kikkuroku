use std::sync::Arc;

use crate::bindings::event_sink::exports::kikkuroku::extension::event_sink::Delivery;
use crate::bindings::plugin::kikkuroku::extension::types::Failure;
use crate::bindings::route::exports::kikkuroku::extension::route::{
    Request as RouteRequest, Response as RouteResponse,
};
use crate::error::WasmResult;
use crate::outbound::Calls;
use crate::runtime::Runtime;

use super::Component;
use super::run::{absent, instance, trapped, within};

impl Component {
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
}
