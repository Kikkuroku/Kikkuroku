use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

/// Whose components a runtime runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ComponentOrigin {
    Operator,
    Realm,
}

/// What the instance's components did since the health monitor last looked, shared by the
/// runtimes that run them and the monitor.
#[derive(Debug, Clone, Default)]
pub struct ComponentCalls(Arc<Tallies>);

#[derive(Debug, Default)]
struct Tallies {
    operator: Tally,
    realms: Tally,
}

#[derive(Debug, Default)]
struct Tally {
    calls: AtomicU64,
    failed: AtomicU64,
    waited: AtomicU64,
}

/// The calls of one origin's components over a span of time.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct CallCounts {
    pub(crate) calls: u64,
    /// At most `calls`.
    pub(crate) failed: u64,
    /// Calls that found every slot taken.
    pub(crate) waited: u64,
}

impl ComponentCalls {
    fn tally(&self, origin: ComponentOrigin) -> &Tally {
        match origin {
            ComponentOrigin::Operator => &self.0.operator,
            ComponentOrigin::Realm => &self.0.realms,
        }
    }

    #[cfg(feature = "wasm")]
    pub(crate) fn called(&self, origin: ComponentOrigin, failed: bool) {
        let tally = self.tally(origin);
        tally.calls.fetch_add(1, Ordering::Relaxed);
        if failed {
            tally.failed.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[cfg(feature = "wasm")]
    pub(crate) fn waited(&self, origin: ComponentOrigin) {
        self.tally(origin).waited.fetch_add(1, Ordering::Relaxed);
    }

    /// The counts of `origin` since they were last taken, starting them again.
    pub(crate) fn take(&self, origin: ComponentOrigin) -> CallCounts {
        let tally = self.tally(origin);
        let calls = tally.calls.swap(0, Ordering::Relaxed);
        CallCounts {
            calls,
            failed: tally.failed.swap(0, Ordering::Relaxed).min(calls),
            waited: tally.waited.swap(0, Ordering::Relaxed),
        }
    }
}

#[cfg(all(test, feature = "wasm"))]
mod tests {
    use super::*;

    #[test]
    fn counts_start_again_once_taken() {
        let calls = ComponentCalls::default();
        calls.called(ComponentOrigin::Operator, false);
        calls.called(ComponentOrigin::Operator, true);
        calls.waited(ComponentOrigin::Realm);

        assert_eq!(
            calls.take(ComponentOrigin::Operator),
            CallCounts {
                calls: 2,
                failed: 1,
                waited: 0
            }
        );
        assert_eq!(
            calls.take(ComponentOrigin::Realm),
            CallCounts {
                calls: 0,
                failed: 0,
                waited: 1
            }
        );
        assert_eq!(calls.take(ComponentOrigin::Operator), CallCounts::default());
    }
}
