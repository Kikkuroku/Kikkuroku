//! Undoing what a step did outside the request's transaction, when the transaction does not
//! commit.

use std::fmt;
use std::sync::{Arc, Mutex, PoisonError};

use async_trait::async_trait;

/// Takes back something a step did outside the transaction its other work is in, such as an
/// entry it added at a directory. It runs when that transaction does not commit, and not at
/// all when it does; it must not fail the request it runs for, so it reports its own failures.
#[async_trait]
pub trait Compensation: Send + Sync + fmt::Debug {
    async fn undo(self: Box<Self>);
}

/// The compensations the steps of one request registered, shared by everything that works for
/// the request. Whoever commits the request's transaction [`Compensations::discard`]s them
/// once it committed and [`Compensations::run`]s them when it does not.
#[derive(Clone, Default)]
pub struct Compensations(Arc<Mutex<Vec<Box<dyn Compensation>>>>);

impl Compensations {
    pub fn register(&self, compensation: Box<dyn Compensation>) {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(compensation);
    }

    fn taken(&self) -> Vec<Box<dyn Compensation>> {
        std::mem::take(&mut *self.0.lock().unwrap_or_else(PoisonError::into_inner))
    }

    /// Runs what was registered, last first, and forgets it: a second run does nothing.
    pub async fn run(&self) {
        for compensation in self.taken().into_iter().rev() {
            compensation.undo().await;
        }
    }

    /// Forgets what was registered, the transaction having committed.
    pub fn discard(&self) {
        drop(self.taken());
    }
}

impl fmt::Debug for Compensations {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let registered = self.0.lock().unwrap_or_else(PoisonError::into_inner).len();
        f.debug_struct("Compensations")
            .field("registered", &registered)
            .finish()
    }
}

/// Requests are equal when they share their compensations.
impl PartialEq for Compensations {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Eq for Compensations {}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug)]
    struct Noting(&'static str, Arc<Mutex<Vec<&'static str>>>);

    #[async_trait]
    impl Compensation for Noting {
        async fn undo(self: Box<Self>) {
            self.1.lock().unwrap().push(self.0);
        }
    }

    #[tokio::test]
    async fn compensations_run_once_last_first_unless_discarded() {
        let undone = Arc::new(Mutex::new(Vec::new()));
        let compensations = Compensations::default();
        let shared = compensations.clone();
        compensations.register(Box::new(Noting("first", undone.clone())));
        shared.register(Box::new(Noting("second", undone.clone())));
        compensations.run().await;
        shared.run().await;
        assert_eq!(*undone.lock().unwrap(), ["second", "first"]);

        compensations.register(Box::new(Noting("committed", undone.clone())));
        compensations.discard();
        compensations.run().await;
        assert_eq!(undone.lock().unwrap().len(), 2);
    }
}
