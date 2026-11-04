use std::num::{NonZeroU32, NonZeroU64};
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use super::defaults;

/// The operator's WebAssembly components (server feature `wasm`): `<name>.wasm` files, each an
/// extension named like its file, configured in `[extensions.<name>]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ComponentsConfig {
    /// `None` loads none.
    pub directory: Option<PathBuf>,
    /// Time a call may run.
    pub cpu_millis: NonZeroU64,
    /// Time a call may take in all, waiting for a free slot included.
    pub wall_millis: NonZeroU64,
    /// Linear memory of each instance; `concurrency` times this is what calls may hold at once.
    pub memory_mib: NonZeroU32,
    /// Calls running at once on an instance; more wait.
    pub concurrency: NonZeroU32,
}

impl Default for ComponentsConfig {
    fn default() -> Self {
        Self {
            directory: None,
            cpu_millis: defaults::COMPONENT_CPU_MILLIS,
            wall_millis: defaults::COMPONENT_WALL_MILLIS,
            memory_mib: defaults::COMPONENT_MEMORY_MIB,
            concurrency: defaults::COMPONENT_CONCURRENCY,
        }
    }
}
