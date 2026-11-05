use std::sync::Arc;
use std::thread;
use std::time::Duration;

use tokio::sync::{OwnedSemaphorePermit, Semaphore, TryAcquireError};
use wasmtime::component::Linker;
use wasmtime::{
    Config, Engine, EngineWeak, InstanceAllocationStrategy, PoolingAllocationConfig, Store,
    UpdateDeadline,
};

use crate::bindings::event_sink::kikkuroku::extension::http;
use crate::bindings::plugin::PluginComponent;
use crate::error::{WasmError, WasmErrorKind, WasmResult};
use crate::host::HostState;
use crate::observer::{CallObserver, Unobserved};
use crate::outbound::{self, HttpLimits};

/// How often the engine's epoch advances: the unit of a call's CPU budget.
const TICK: Duration = Duration::from_millis(1);
const TICKER_THREAD: &str = "kc-wasm-epoch";
/// Core instances, memories and tables a component instance may hold at most.
const CORE_INSTANCES_PER_COMPONENT: u32 = 16;
const MEMORIES_PER_COMPONENT: u32 = 4;
const TABLES_PER_COMPONENT: u32 = 16;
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
/// limits, and a thread that advances the epoch while the engine lives.
pub struct Runtime {
    engine: Engine,
    linker: Linker<HostState>,
    client: reqwest::Client,
    limits: Limits,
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
        Ok(Arc::new(Self {
            engine,
            linker,
            client,
            limits,
            slots: Arc::new(Semaphore::new(
                usize::try_from(limits.concurrency).unwrap_or(usize::MAX),
            )),
            observer,
        }))
    }

    pub(crate) fn observer(&self) -> &dyn CallObserver {
        self.observer.as_ref()
    }

    pub fn limits(&self) -> Limits {
        self.limits
    }

    pub(crate) fn engine(&self) -> &Engine {
        &self.engine
    }

    pub(crate) fn linker(&self) -> &Linker<HostState> {
        &self.linker
    }

    /// The client HTTP requests of components go out with.
    pub(crate) fn client(&self) -> &reqwest::Client {
        &self.client
    }

    /// A free slot, waited for; the observer hears of every call that has to wait.
    pub(crate) async fn slot(&self) -> WasmResult<OwnedSemaphorePermit> {
        match Arc::clone(&self.slots).try_acquire_owned() {
            Ok(slot) => Ok(slot),
            Err(TryAcquireError::NoPermits) => {
                self.observer.waited();
                Arc::clone(&self.slots).acquire_owned().await.map_err(host)
            }
            Err(error) => Err(host(error)),
        }
    }

    /// A store for one call: its memory limited, and interrupted once it ran for the CPU
    /// budget, yielding to tokio at every tick until then.
    pub(crate) fn store(&self, host: HostState) -> Store<HostState> {
        let mut store = Store::new(&self.engine, host);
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
            .finish_non_exhaustive()
    }
}

fn config(limits: Limits) -> Config {
    let mut pool = PoolingAllocationConfig::default();
    pool.total_component_instances(limits.concurrency)
        .total_core_instances(
            limits
                .concurrency
                .saturating_mul(CORE_INSTANCES_PER_COMPONENT),
        )
        .total_memories(limits.concurrency.saturating_mul(MEMORIES_PER_COMPONENT))
        .total_tables(limits.concurrency.saturating_mul(TABLES_PER_COMPONENT))
        .total_stacks(limits.concurrency)
        .max_memories_per_component(MEMORIES_PER_COMPONENT)
        .max_tables_per_component(TABLES_PER_COMPONENT)
        .max_memory_size(limits.memory);
    let mut config = Config::new();
    config
        .wasm_component_model(true)
        .epoch_interruption(true)
        .allocation_strategy(InstanceAllocationStrategy::Pooling(pool));
    config
}

fn host(error: impl std::fmt::Display) -> WasmError {
    WasmError::new(WasmErrorKind::Host, error)
}

/// Advances the epoch of the engine every tick, until the engine is gone.
fn tick(engine: &EngineWeak) {
    while let Some(engine) = engine.upgrade() {
        engine.increment_epoch();
        drop(engine);
        thread::sleep(TICK);
    }
}
