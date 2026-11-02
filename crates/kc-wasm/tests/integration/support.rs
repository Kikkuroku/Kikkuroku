use std::sync::Arc;
use std::time::Duration;

use kc_model::StringMap;
use kc_wasm::{Component, Limits, Runtime};

const FIXTURE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/test-mapper.wasm"
);
pub(crate) const NAME: &str = "test-mapper";
pub(crate) const SECRET: &str = "s3cr3t-value";

pub(crate) fn limits() -> Limits {
    Limits {
        cpu: Duration::from_millis(20),
        wall: Duration::from_secs(5),
        memory: 8 << 20,
        concurrency: 8,
        ..Limits::default()
    }
}

/// The test component, which maps claims and brokered identities.
pub(crate) async fn component(runtime: &Runtime) -> Arc<Component> {
    let bytes = tokio::fs::read(FIXTURE).await.unwrap();
    Arc::new(Component::load(runtime, NAME, bytes).await.unwrap())
}

pub(crate) fn settings(entries: &[(&str, &str)]) -> StringMap {
    entries
        .iter()
        .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
        .collect()
}
