use std::sync::Arc;

use wasmtime::component::ResourceTable;
use wasmtime::{StoreLimits, StoreLimitsBuilder};
use wasmtime_wasi::p2::pipe::MemoryOutputPipe;
use wasmtime_wasi::{WasiCtx, WasiCtxBuilder, WasiCtxView, WasiView};

use crate::bindings::event_sink::kikkuroku::extension::http::{
    Host as Http, HttpError, Request, Response,
};
use crate::bindings::plugin::kikkuroku::extension::log::{Host as Log, Level};
use crate::bindings::plugin::kikkuroku::extension::types::Host as Types;
use crate::outbound::Calls;
use crate::text;

/// Lines a call may write to the log.
const LOG_LINES: u32 = 32;
/// What a call's standard error keeps, e.g. a panic's message.
const STDERR_BYTES: usize = 4096;
const NO_HTTP: &str = "this extension point sends no HTTP requests";

/// What one call of a component sees: WASI without files, environment or network, its memory
/// limit, where its log lines and standard error go, and the HTTP requests it may send, if
/// any.
pub(crate) struct HostState {
    wasi: WasiCtx,
    table: ResourceTable,
    limits: StoreLimits,
    stderr: MemoryOutputPipe,
    component: Arc<str>,
    tenant: String,
    lines: u32,
    http: Option<Calls>,
}

impl HostState {
    pub(crate) fn new(
        component: Arc<str>,
        tenant: String,
        memory: usize,
        http: Option<Calls>,
    ) -> Self {
        let stderr = MemoryOutputPipe::new(STDERR_BYTES);
        let wasi = WasiCtxBuilder::new()
            .stderr(stderr.clone())
            .allow_tcp(false)
            .allow_udp(false)
            .allow_ip_name_lookup(false)
            .build();
        Self {
            wasi,
            table: ResourceTable::new(),
            limits: StoreLimitsBuilder::new()
                .memory_size(memory)
                .trap_on_grow_failure(true)
                .build(),
            stderr,
            component,
            tenant,
            lines: LOG_LINES,
            http,
        }
    }

    pub(crate) fn limits(&mut self) -> &mut StoreLimits {
        &mut self.limits
    }

    /// What the call wrote to standard error.
    pub(crate) fn stderr(&self) -> String {
        String::from_utf8_lossy(&self.stderr.contents()).into_owned()
    }
}

impl WasiView for HostState {
    fn ctx(&mut self) -> WasiCtxView<'_> {
        WasiCtxView {
            ctx: &mut self.wasi,
            table: &mut self.table,
        }
    }
}

impl Types for HostState {}

impl Http for HostState {
    async fn send(&mut self, request: Request) -> Result<Response, HttpError> {
        match self.http.as_mut() {
            Some(calls) => calls.send(request).await,
            None => Err(HttpError::Refused(NO_HTTP.to_owned())),
        }
    }
}

impl Log for HostState {
    fn log(&mut self, level: Level, message: String) {
        if self.lines == 0 {
            return;
        }
        self.lines = self.lines.saturating_sub(1);
        let message = text::line(&message);
        let (component, tenant) = (&*self.component, self.tenant.as_str());
        match level {
            Level::Trace => tracing::trace!(component, tenant, "{message}"),
            Level::Debug => tracing::debug!(component, tenant, "{message}"),
            Level::Info => tracing::info!(component, tenant, "{message}"),
            Level::Warn => tracing::warn!(component, tenant, "{message}"),
            Level::Error => tracing::error!(component, tenant, "{message}"),
        }
    }
}
