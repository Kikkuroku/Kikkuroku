//! The host boundary of WebAssembly components: what a component declares, answers and is.

mod calls;
mod load;
mod schema;

use std::sync::{Arc, LazyLock};
use std::time::Duration;

use kc_wasm::{Limits, Runtime};

pub use calls::component_calls;
pub use load::component_load;
pub use schema::component_schema;

/// Small limits: a fuzzed call runs alone, and anything it loops on ends quickly.
const LIMITS: Limits = Limits {
    cpu: Duration::from_millis(100),
    wall: Duration::from_secs(10),
    mapping_wall: Duration::from_secs(10),
    queue: Duration::from_secs(10),
    memory: 16 << 20,
    concurrency: 1,
    waiting: 1,
    http: kc_wasm::HttpLimits {
        requests: 8,
        response_bytes: 1 << 20,
        timeout: Duration::from_secs(1),
        allow_http: false,
        private_networks: false,
    },
};

/// An engine with its runtime for async calls, shared by every input.
struct Engine {
    tokio: tokio::runtime::Runtime,
    runtime: Arc<Runtime>,
}

static ENGINE: LazyLock<Engine> = LazyLock::new(|| {
    let tokio = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    let runtime = tokio.block_on(async { Runtime::new(LIMITS) }).unwrap();
    Engine { tokio, runtime }
});
