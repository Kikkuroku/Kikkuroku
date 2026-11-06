use std::sync::Arc;
use std::time::Duration;

use kc_model::StringMap;
use kc_oidc::{CustomMapper, MappedToken};
use kc_wasm::{ComponentMapper, Limits, Runtime, Share};
use tokio::sync::Semaphore;

use crate::mapper::{behaving, mapper, subject};
use crate::support::limits;

const MIB: usize = 1 << 20;

#[tokio::test]
async fn a_share_s_calls_wait_for_its_own_slots_and_no_one_else_s_do() {
    let runtime = Runtime::new(Limits {
        wall: Duration::from_millis(200),
        ..limits()
    })
    .unwrap();
    let slots = Arc::new(Semaphore::new(1));
    let tenant = mapper(&runtime.share(Share {
        slots: Some(Arc::clone(&slots)),
        ..Share::default()
    }))
    .await;
    let other = mapper(&runtime).await;
    let held = Arc::clone(&slots).acquire_owned().await.unwrap();
    assert!(
        behaving(&tenant, "claim").await.contains("longer than"),
        "its only slot is taken"
    );
    assert!(
        mapped(&other).await,
        "the runtime's slots are free for others"
    );
    drop(held);
    assert!(mapped(&tenant).await);
}

async fn mapped(mapper: &ComponentMapper) -> bool {
    mapper
        .map(&StringMap::new(), MappedToken::default(), &subject())
        .await
        .is_ok()
}

#[tokio::test]
async fn a_share_s_calls_run_within_its_cpu_budget() {
    let runtime = Runtime::new(Limits {
        cpu: Duration::from_secs(60),
        wall: Duration::from_millis(300),
        ..limits()
    })
    .unwrap();
    let whole = mapper(&runtime).await;
    let shared = mapper(&runtime.share(Share {
        cpu: Some(Duration::from_millis(5)),
        ..Share::default()
    }))
    .await;
    assert!(behaving(&whole, "loop").await.contains("longer than"));
    assert!(behaving(&shared, "loop").await.contains("interrupt"));
}

#[test]
fn a_share_never_raises_the_runtime_s_limits() {
    let runtime = Runtime::new(limits()).unwrap();
    let generous = runtime.share(Share {
        cpu: Some(Duration::from_secs(3600)),
        memory: Some(1024 * MIB),
        ..Share::default()
    });
    assert_eq!(generous.limits(), runtime.limits());
    let narrow = runtime.share(Share {
        cpu: Some(Duration::from_millis(1)),
        memory: Some(2 * MIB),
        ..Share::default()
    });
    assert_eq!(
        (narrow.limits().cpu, narrow.limits().memory),
        (Duration::from_millis(1), 2 * MIB)
    );
    assert_eq!(narrow.limits().concurrency, runtime.limits().concurrency);
}
