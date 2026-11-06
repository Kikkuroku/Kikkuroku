mod engine;
mod slots;

use std::sync::Arc;
use std::thread;
use std::time::Duration;

use tokio::sync::Semaphore;
use wasmtime::component::Linker;
use wasmtime::{Engine, Store, UpdateDeadline};

use self::engine::{TICKER_THREAD, config, tick};
pub use self::slots::Share;
use crate::bindings::event_sink::kikkuroku::extension::http;
use crate::bindings::plugin::PluginComponent;
use crate::error::{WasmError, WasmErrorKind, WasmResult};
use crate::host::HostState;
use crate::observer::{CallObserver, Unobserved};
use crate::outbound::{self, HttpLimits};

const MIB: usize = 1 << 20;

/// What a call of a component may use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Time the call may run, counted in ticks of the engine's epoch while it runs.
    pub cpu: Duration,
    /// Time the call may take in all, waiting for a free slot included.
    pub wall: Duration,
    /// Linear memory of each instance, in bytes; `concurrency` times this is what calls may
    /// hold at once.
    pub memory: usize,
    /// Calls running at once; more wait for a free slot.
    pub concurrency: u32,
    /// HTTP requests of the extension points that do I/O.
    pub http: HttpLimits,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            cpu: Duration::from_millis(50),
            wall: Duration::from_secs(30),
            memory: 64 * MIB,
            concurrency: 16,
            http: HttpLimits::default(),
        }
    }
}

/// One engine for every component: compiled code, a pool of instance slots sized by the
/// limits, and a thread that advances the epoch while the engine lives. Views of it for one
/// tenant ([`Runtime::share`]) share all of that.
pub struct Runtime {
    shared: Arc<Shared>,
    limits: Limits,
    /// The slots of the share this view is for, held besides the runtime's.
    share: Option<Arc<Semaphore>>,
}

struct Shared {
    engine: Engine,
    linker: Linker<HostState>,
    client: reqwest::Client,
    slots: Arc<Semaphore>,
    observer: Arc<dyn CallObserver>,
}

impl Runtime {
    pub fn new(limits: Limits) -> WasmResult<Arc<Self>> {
        Self::observed(limits, Arc::new(Unobserved))
    }

    /// A runtime telling `observer` about every call of its components.
    pub fn observed(limits: Limits, observer: Arc<dyn CallObserver>) -> WasmResult<Arc<Self>> {
        let engine = Engine::new(&config(limits)).map_err(host)?;
        let mut linker = Linker::new(&engine);
        wasmtime_wasi::p2::add_to_linker_async(&mut linker).map_err(host)?;
        PluginComponent::add_to_linker::<_, wasmtime::component::HasSelf<_>>(
            &mut linker,
            |state| state,
        )
        .map_err(host)?;
        http::add_to_linker::<_, wasmtime::component::HasSelf<_>>(&mut linker, |state| state)
            .map_err(host)?;
        let client = outbound::client(&limits.http)?;
        let ticking = engine.weak();
        thread::Builder::new()
            .name(TICKER_THREAD.to_owned())
            .spawn(move || tick(&ticking))
            .map_err(host)?;
        let slots = Arc::new(Semaphore::new(
            usize::try_from(limits.concurrency).unwrap_or(usize::MAX),
        ));
        Ok(Arc::new(Self {
            shared: Arc::new(Shared {
                engine,
                linker,
                client,
                slots,
                observer,
            }),
            limits,
            share: None,
        }))
    }

    /// This runtime as `share` allows it: calls hold one of its slots too, and run with its CPU
    /// and memory where they are below the runtime's.
    #[must_use]
    pub fn share(&self, share: Share) -> Arc<Self> {
        Arc::new(Self {
            shared: Arc::clone(&self.shared),
            limits: Limits {
                cpu: share
                    .cpu
                    .map_or(self.limits.cpu, |cpu| cpu.min(self.limits.cpu)),
                memory: share
                    .memory
                    .map_or(self.limits.memory, |memory| memory.min(self.limits.memory)),
                ..self.limits
            },
            share: share.slots,
        })
    }

    pub(crate) fn observer(&self) -> &dyn CallObserver {
        self.shared.observer.as_ref()
    }

    pub fn limits(&self) -> Limits {
        self.limits
    }

    pub(crate) fn engine(&self) -> &Engine {
        &self.shared.engine
    }

    pub(crate) fn linker(&self) -> &Linker<HostState> {
        &self.shared.linker
    }

    /// The client HTTP requests of components go out with.
    pub(crate) fn client(&self) -> &reqwest::Client {
        &self.shared.client
    }

    /// A store for one call: its memory limited, and interrupted once it ran for the CPU
    /// budget, yielding to tokio at every tick until then.
    pub(crate) fn store(&self, host: HostState) -> Store<HostState> {
        let mut store = Store::new(&self.shared.engine, host);
        store.limiter(|state| state.limits());
        store.set_epoch_deadline(1);
        let mut budget = u64::try_from(self.limits.cpu.as_millis()).unwrap_or(u64::MAX);
        store.epoch_deadline_callback(move |_| {
            if budget == 0 {
                Ok(UpdateDeadline::Interrupt)
            } else {
                budget = budget.saturating_sub(1);
                Ok(UpdateDeadline::YieldCustom(
                    1,
                    Box::pin(tokio::task::yield_now()),
                ))
            }
        });
        store
    }
}

impl std::fmt::Debug for Runtime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Runtime")
            .field("limits", &self.limits)
            .field("share", &self.share.is_some())
            .finish_non_exhaustive()
    }
}

fn host(error: impl std::fmt::Display) -> WasmError {
    WasmError::new(WasmErrorKind::Host, error)
}
