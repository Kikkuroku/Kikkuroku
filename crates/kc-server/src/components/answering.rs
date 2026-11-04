use async_trait::async_trait;
use kc_model::RealmContext;
use kc_wasm::{ComponentRoute, WasmError, WasmErrorKind};

use super::{RouteFailure, RouteHandler, RouteRequest, RouteResponse};

pub(super) struct ComponentRoutes(pub(super) ComponentRoute);

pub(super) fn failure(error: &WasmError) -> RouteFailure {
    match error.kind() {
        WasmErrorKind::Unavailable => RouteFailure::Unavailable(error.to_string()),
        WasmErrorKind::TimedOut => RouteFailure::TimedOut(error.to_string()),
        _ => RouteFailure::Failed(error.to_string()),
    }
}

#[async_trait]
impl RouteHandler for ComponentRoutes {
    async fn handle(
        &self,
        realm: RealmContext,
        request: RouteRequest,
    ) -> Result<RouteResponse, RouteFailure> {
        self.0
            .handle(
                realm,
                kc_wasm::RouteRequest {
                    method: request.method,
                    path: request.path,
                    query: request.query,
                    headers: request.headers,
                    body: request.body,
                    subject: request.subject,
                },
            )
            .await
            .map(|response| RouteResponse {
                status: response.status,
                headers: response.headers,
                body: response.body,
            })
            .map_err(|error| failure(&error))
    }
}
