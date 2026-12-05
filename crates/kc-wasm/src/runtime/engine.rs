use std::thread;
use std::time::Duration;

use wasmtime::{
    Collector, Config, EngineWeak, InstanceAllocationStrategy, PoolingAllocationConfig,
};

use super::Limits;

/// How often the engine's epoch advances: the unit of a call's CPU budget.
pub(super) const TICK: Duration = Duration::from_millis(1);
pub(super) const TICKER_THREAD: &str = "kc-wasm-epoch";
/// Core instances, memories and tables a component instance may hold at most.
const CORE_INSTANCES_PER_COMPONENT: u32 = 16;
const MEMORIES_PER_COMPONENT: u32 = 4;
const TABLES_PER_COMPONENT: u32 = 16;

/// The engine's configuration: a pool of instance slots sized by `limits`, epoch interruption,
/// and the garbage-collected heaps that languages compiled to Wasm GC (Scala, Kotlin, Dart)
/// allocate in, one per call slot. The pool bounds each memory and heap by the memory limit;
/// what a call holds in all of them together is bounded by its store.
pub(super) fn config(limits: Limits) -> Config {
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
        .max_memory_size(limits.memory)
        .total_gc_heaps(limits.concurrency);
    let mut config = Config::new();
    config
        .wasm_component_model(true)
        .wasm_gc(true)
        .wasm_function_references(true)
        .wasm_exceptions(true)
        .collector(Collector::Copying)
        .epoch_interruption(true)
        .allocation_strategy(InstanceAllocationStrategy::Pooling(pool));
    config
}

/// Advances the epoch of the engine every tick, until the engine is gone.
pub(super) fn tick(engine: &EngineWeak) {
    while let Some(engine) = engine.upgrade() {
        engine.increment_epoch();
        drop(engine);
        thread::sleep(TICK);
    }
}
