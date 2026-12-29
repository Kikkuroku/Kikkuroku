use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use super::{Runtime, host};
use crate::error::{WasmError, WasmErrorKind, WasmResult};

/// Slots of calls running at once, and a line of bounded length for calls waiting for one.
#[derive(Debug)]
pub struct Slots {
    free: Arc<Semaphore>,
    line: Semaphore,
}

impl Slots {
    /// `running` slots, which at most `waiting` calls wait for.
    pub fn new(running: usize, waiting: usize) -> Self {
        Self {
            free: Arc::new(Semaphore::new(running.min(Semaphore::MAX_PERMITS))),
            line: Semaphore::new(waiting.min(Semaphore::MAX_PERMITS)),
        }
    }

    /// The slots no call holds.
    pub fn free(&self) -> usize {
        self.free.available_permits()
    }

    /// A slot, held until it is dropped; none when all are taken.
    pub fn try_hold(&self) -> Option<OwnedSemaphorePermit> {
        Arc::clone(&self.free).try_acquire_owned().ok()
    }

    /// The next slot that comes free, waited for with a place in every one of `lines`; refused
    /// at once when one of them is full.
    async fn next(&self, lines: &[&Semaphore]) -> WasmResult<OwnedSemaphorePermit> {
        let _places = lines
            .iter()
            .map(|line| line.try_acquire())
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| {
                WasmError::new(
                    WasmErrorKind::Unavailable,
                    "no slot is free and too many calls wait for one",
                )
            })?;
        Arc::clone(&self.free).acquire_owned().await.map_err(host)
    }
}

/// What one tenant's view of a runtime allows: its calls hold one of its own `slots` besides one
/// of the runtime's, and each runs with at most `cpu` and `memory`, never more than the
/// runtime's own limits; unset parts are the runtime's.
#[derive(Debug, Clone, Default)]
pub struct Share {
    pub slots: Option<Arc<Slots>>,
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
    /// Every waiting call takes a place in the runtime's line, so that calls that run and calls
    /// that wait are bounded together. The observer hears of every call that has to wait for
    /// the runtime's slots, which all tenants share.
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
        let slots = &self.shared.slots;
        let share = match &self.share {
            Some(own) => Some(if let Some(slot) = own.try_hold() {
                slot
            } else {
                own.next(&[&own.line, &slots.line]).await?
            }),
            None => None,
        };
        let runtime = if let Some(slot) = slots.try_hold() {
            slot
        } else {
            self.shared.observer.waited();
            slots.next(&[&slots.line]).await?
        };
        Ok(Slot {
            _share: share,
            _runtime: runtime,
        })
    }
}
