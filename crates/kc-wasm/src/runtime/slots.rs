use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{OwnedSemaphorePermit, Semaphore, TryAcquireError};

use super::{Runtime, host};
use crate::error::{WasmError, WasmErrorKind, WasmResult};

/// What one tenant's view of a runtime allows: its calls hold one of its own `slots` besides one
/// of the runtime's, and each runs with at most `cpu` and `memory`, never more than the
/// runtime's own limits; unset parts are the runtime's.
#[derive(Debug, Clone, Default)]
pub struct Share {
    pub slots: Option<Arc<Semaphore>>,
    pub cpu: Option<Duration>,
    pub memory: Option<usize>,
}

/// The slots a running call holds: its share's, if it has one, and the runtime's.
pub(crate) struct Slot {
    _share: Option<OwnedSemaphorePermit>,
    _runtime: OwnedSemaphorePermit,
}

impl Runtime {
    /// Free slots, waited for at most the queue time: the share's first, then the runtime's.
    /// The observer hears of every call that has to wait for the runtime's, which all tenants
    /// share.
    pub(crate) async fn slot(&self) -> WasmResult<Slot> {
        let queue = self.limits.queue;
        tokio::time::timeout(queue, self.free_slot())
            .await
            .map_err(|_| {
                WasmError::new(
                    WasmErrorKind::Unavailable,
                    format!("no slot came free within {} ms", queue.as_millis()),
                )
            })?
    }

    async fn free_slot(&self) -> WasmResult<Slot> {
        let share = match &self.share {
            Some(slots) => Some(Arc::clone(slots).acquire_owned().await.map_err(host)?),
            None => None,
        };
        let runtime = match Arc::clone(&self.shared.slots).try_acquire_owned() {
            Ok(slot) => slot,
            Err(TryAcquireError::NoPermits) => {
                self.shared.observer.waited();
                Arc::clone(&self.shared.slots)
                    .acquire_owned()
                    .await
                    .map_err(host)?
            }
            Err(error) => return Err(host(error)),
        };
        Ok(Slot {
            _share: share,
            _runtime: runtime,
        })
    }
}
