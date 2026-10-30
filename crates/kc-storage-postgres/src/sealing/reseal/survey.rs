use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use kc_model::{SealingError, SecretSealing};

use super::super::tenant::TenantSealing;

/// Passes on to a tenant's sealing, noting whether a secret it opened is stored in the open or
/// sealed with an older data key.
#[derive(Debug)]
pub(crate) struct Surveying {
    sealing: Arc<TenantSealing>,
    stale: AtomicBool,
}

impl Surveying {
    pub(crate) fn new(sealing: Arc<TenantSealing>) -> Self {
        Self {
            sealing,
            stale: AtomicBool::new(false),
        }
    }

    /// Whether a secret opened so far is to be sealed anew.
    pub(crate) fn found_stale(&self) -> bool {
        self.stale.load(Ordering::Relaxed)
    }
}

impl SecretSealing for Surveying {
    fn seal(&self, secret: &str) -> Result<String, SealingError> {
        self.sealing.seal(secret)
    }

    fn open(&self, stored: &str) -> Option<Result<String, SealingError>> {
        if !self.sealing.is_newest(stored) {
            self.stale.store(true, Ordering::Relaxed);
        }
        self.sealing.open(stored)
    }
}
