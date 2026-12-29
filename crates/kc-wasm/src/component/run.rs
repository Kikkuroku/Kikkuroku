use std::collections::BTreeSet;
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use wasmtime::component::{Instance, InstancePre};
use wasmtime::{Store, Trap};

use crate::bindings::plugin::kikkuroku::extension::types::Failure;
use crate::error::{WasmError, WasmErrorKind, WasmResult};
use crate::host::HostState;
use crate::outbound::Calls;
use crate::point::ExtensionPoint;
use crate::runtime::Runtime;
use crate::text;

/// `call` in a free slot, given up once it took longer than the wall time; the slot is waited
/// for at most the queue time.
pub(super) async fn within<R>(
    runtime: &Runtime,
    call: impl Future<Output = WasmResult<R>>,
) -> WasmResult<R> {
    timed(runtime.limits().wall, async {
        let _slot = runtime.slot().await?;
        call.await
    })
    .await
}

/// `call` of a point that has no HTTP: [`within`] the runtime's limits, and given up once it
/// ran longer than such calls may.
pub(super) async fn mapping_within<R>(
    runtime: &Runtime,
    call: impl Future<Output = WasmResult<R>>,
) -> WasmResult<R> {
    within(runtime, timed(runtime.limits().mapping_wall, call)).await
}

async fn timed<R>(limit: Duration, call: impl Future<Output = WasmResult<R>>) -> WasmResult<R> {
    tokio::time::timeout(limit, call).await.map_err(|_| {
        WasmError::new(
            WasmErrorKind::TimedOut,
            format!("the call took longer than {} ms", limit.as_millis()),
        )
    })?
}

/// Whether the component exports exactly the extension points it `declared`; `missing` tells
/// why a point's interface is not exported as the server expects.
pub(super) fn matching<'e>(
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

pub(super) fn absent(point: &str) -> WasmError {
    WasmError::new(
        WasmErrorKind::Invalid,
        format!("the component implements no {point}"),
    )
}

/// A store for one call and the component instantiated in it; `http` is what the call may send.
pub(super) async fn instance(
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
pub(super) fn trapped(error: &wasmtime::Error, store: &Store<HostState>) -> WasmError {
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
