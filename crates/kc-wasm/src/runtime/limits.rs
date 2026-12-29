use std::time::Duration;

use crate::outbound::HttpLimits;

const MIB: usize = 1 << 20;

/// What a call of a component may use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Time the call may run, counted in ticks of the engine's epoch while it runs.
    pub cpu: Duration,
    /// Time the call may take in all, waiting for a free slot included.
    pub wall: Duration,
    /// Time a call of a point that has no HTTP (protocol mappers, identity provider mappers,
    /// profile validators) may take once it holds its slot, within its wall time.
    pub mapping_wall: Duration,
    /// Time the call waits for a free slot at most, within its wall time: callers hold what
    /// they came with (a database transaction) while they wait.
    pub queue: Duration,
    /// Memory of a call, in bytes: its linear memories and its garbage-collected heap together;
    /// `concurrency` times this is what calls may hold at once.
    pub memory: usize,
    /// Calls running at once; more wait for a free slot.
    pub concurrency: u32,
    /// Calls waiting for a free slot at once; more are refused.
    pub waiting: u32,
    /// HTTP requests of the extension points that do I/O.
    pub http: HttpLimits,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            cpu: Duration::from_millis(50),
            wall: Duration::from_secs(30),
            mapping_wall: Duration::from_secs(30),
            queue: Duration::from_secs(30),
            memory: 64 * MIB,
            concurrency: 16,
            waiting: u32::MAX,
            http: HttpLimits::default(),
        }
    }
}
