//! The compiled modules of realms' components on this instance.

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use kc_crypto::fingerprint;
use kc_model::{ModuleHash, TenantId};
use kc_wasm::{Component, Runtime};
use moka::future::Cache;

use super::compiling::{BUSY, CompileSlots};
use super::{Unresolved, module, unavailable};

pub(super) const MISMATCHED: &str = "the module's bytes do not hash to its name";
/// Modules compiled only to be inspected that this instance keeps.
const INSPECTED_MODULES: u64 = 8;
/// An inspected module nothing asked for this long is dropped.
const INSPECTED_KEPT: Duration = Duration::from_secs(600);

/// A module compiles once per instance while it stays among the most recently used, whichever
/// realms install it. Modules that installations run and modules only inspected (uploaded,
/// described, imported) are kept apart, so that uploads never take the place of a module that
/// runs; a module that starts to run after its inspection is not compiled again. A compilation
/// holds its slots ([`CompileSlots`]) until it ends, also when whoever asked for it gave up.
pub(super) struct Modules {
    slots: CompileSlots,
    running: Cache<ModuleHash, Component>,
    inspected: Cache<ModuleHash, Component>,
}

impl Modules {
    /// Keeps `running` modules of installations; `concurrency` modules compile at once, each
    /// waiting for its slot at most `wait`.
    pub(super) fn new(concurrency: u32, wait: Duration, running: u64) -> Self {
        Self {
            slots: CompileSlots::new(concurrency, wait),
            running: Cache::new(running),
            inspected: Cache::builder()
                .max_capacity(INSPECTED_MODULES)
                .time_to_idle(INSPECTED_KEPT)
                .build(),
        }
    }

    /// The component of the module `hash` an installation of `tenant` runs, compiled from what
    /// `bytes` reads unless it already is; bytes that do not hash to `hash` are refused.
    pub(super) async fn running(
        &self,
        runtime: Arc<Runtime>,
        tenant: TenantId,
        hash: &ModuleHash,
        bytes: impl Future<Output = Result<Vec<u8>, Unresolved>>,
    ) -> Result<Component, Unresolved> {
        self.running
            .try_get_with_by_ref(hash, async {
                match self.inspected.get(hash).await {
                    Some(component) => Ok(component),
                    None => self.compiled(runtime, tenant, hash, bytes.await?).await,
                }
            })
            .await
            .map_err(|error| error.as_ref().clone())
    }

    /// The component of the module `hash` (`bytes`), compiled for `tenant` to look at unless
    /// it already is.
    pub(super) async fn inspected(
        &self,
        runtime: Arc<Runtime>,
        tenant: TenantId,
        hash: &ModuleHash,
        bytes: Vec<u8>,
    ) -> Result<Component, Unresolved> {
        if let Some(component) = self.running.get(hash).await {
            return Ok(component);
        }
        self.inspected
            .try_get_with_by_ref(hash, self.compiled(runtime, tenant, hash, bytes))
            .await
            .map_err(|error| error.as_ref().clone())
    }

    async fn compiled(
        &self,
        runtime: Arc<Runtime>,
        tenant: TenantId,
        hash: &ModuleHash,
        bytes: Vec<u8>,
    ) -> Result<Component, Unresolved> {
        if fingerprint(&bytes) != hash.as_str() {
            return Err(module(MISMATCHED));
        }
        let slot = self
            .slots
            .slot(tenant)
            .await
            .map_err(|_| unavailable(BUSY))?;
        let name = hash.as_str().to_owned();
        tokio::spawn(async move {
            let _slot = slot;
            Component::load(&runtime, &name, bytes).await
        })
        .await
        .map_err(module)?
        .map_err(module)
    }
}

#[cfg(test)]
mod tests {
    use std::future::ready;

    use kc_wasm::Limits;

    use super::*;

    const RUNNING: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../kc-wasm/tests/fixtures/test-mapper.wasm"
    );
    const UPLOADED: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../kc-wasm/tests/fixtures/echo.wasm"
    );
    const UPLOADS: usize = 8;
    const WAIT: Duration = Duration::from_millis(50);
    const PATIENCE: Duration = Duration::from_secs(5);
    const UNREAD: &str = "the module's bytes were read again";

    async fn fixture(path: &str) -> (ModuleHash, Vec<u8>) {
        let bytes = tokio::fs::read(path).await.unwrap();
        (fingerprint(&bytes).parse().unwrap(), bytes)
    }

    #[tokio::test]
    async fn modules_only_inspected_never_take_the_place_of_running_ones() {
        let modules = Modules::new(1, PATIENCE, 1);
        let runtime = Runtime::new(Limits::default()).unwrap();
        let tenant = TenantId::generate();
        let (running, bytes) = fixture(RUNNING).await;
        modules
            .running(Arc::clone(&runtime), tenant, &running, ready(Ok(bytes)))
            .await
            .unwrap();
        let (uploaded, bytes) = fixture(UPLOADED).await;

        for _ in 0..UPLOADS {
            modules
                .inspected(Arc::clone(&runtime), tenant, &uploaded, bytes.clone())
                .await
                .unwrap();
            modules.running.run_pending_tasks().await;
        }

        assert!(modules.running.contains_key(&running));
        assert!(!modules.running.contains_key(&uploaded));
    }

    #[tokio::test]
    async fn a_module_that_starts_to_run_after_its_inspection_is_not_compiled_again() {
        let modules = Modules::new(1, PATIENCE, 1);
        let runtime = Runtime::new(Limits::default()).unwrap();
        let tenant = TenantId::generate();
        let (hash, bytes) = fixture(RUNNING).await;
        modules
            .inspected(Arc::clone(&runtime), tenant, &hash, bytes)
            .await
            .unwrap();

        let unread = ready(Err(module(UNREAD)));

        modules
            .running(runtime, tenant, &hash, unread)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn compilations_wait_for_a_slot_no_longer_than_the_wait() {
        let modules = Modules::new(1, WAIT, 1);
        let runtime = Runtime::new(Limits::default()).unwrap();
        let (hash, bytes) = fixture(RUNNING).await;
        let _compiling = modules.slots.slot(TenantId::generate()).await.unwrap();

        let refused = tokio::time::timeout(
            PATIENCE,
            modules.inspected(runtime, TenantId::generate(), &hash, bytes),
        )
        .await;

        assert!(matches!(refused, Ok(Err(Unresolved::Unavailable(_)))));
    }
}
