use std::sync::Arc;
use std::time::{Duration, Instant};

use kc_model::StringMap;
use kc_oidc::{CustomMapper, MappedToken};
use kc_wasm::{ComponentMapper, Limits, Runtime, Share, Slots};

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
    let slots = Arc::new(Slots::new(1, 1));
    let tenant = mapper(&runtime.share(Share {
        slots: Some(Arc::clone(&slots)),
        ..Share::default()
    }))
    .await;
    let other = mapper(&runtime).await;
    let held = slots.try_hold().unwrap();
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

#[tokio::test]
async fn a_share_s_calls_wait_for_its_slots_no_longer_than_the_queue_time() {
    let runtime = Runtime::new(Limits {
        queue: Duration::from_millis(50),
        ..limits()
    })
    .unwrap();
    let slots = Arc::new(Slots::new(1, 1));
    let tenant = mapper(&runtime.share(Share {
        slots: Some(Arc::clone(&slots)),
        ..Share::default()
    }))
    .await;
    let other = mapper(&runtime).await;
    let _held = slots.try_hold().unwrap();

    let started = Instant::now();
    let refused = behaving(&tenant, "claim").await;

    assert!(refused.contains("no slot"), "{refused}");
    assert!(started.elapsed() < Duration::from_secs(1));
    assert!(mapped(&other).await);
}

#[tokio::test]
async fn calls_wait_for_a_slot_no_longer_than_the_queue_time() {
    let runtime = Runtime::new(Limits {
        cpu: Duration::from_secs(60),
        wall: Duration::from_secs(2),
        queue: Duration::from_millis(50),
        concurrency: 1,
        ..limits()
    })
    .unwrap();
    let busy = Arc::new(mapper(&runtime).await);
    let running = tokio::spawn({
        let busy = Arc::clone(&busy);
        async move { behaving(&busy, "loop").await }
    });
    tokio::time::sleep(Duration::from_millis(200)).await;

    let started = Instant::now();
    let refused = behaving(&busy, "claim").await;

    assert!(refused.contains("no slot"), "{refused}");
    assert!(started.elapsed() < Duration::from_secs(1));
    assert!(running.await.unwrap().contains("longer than"));
}

#[tokio::test]
async fn calls_beyond_the_line_are_refused_at_once() {
    let runtime = Runtime::new(Limits {
        waiting: 1,
        ..limits()
    })
    .unwrap();
    let slots = Arc::new(Slots::new(1, 2));
    let tenant = Arc::new(
        mapper(&runtime.share(Share {
            slots: Some(Arc::clone(&slots)),
            ..Share::default()
        }))
        .await,
    );
    let held = slots.try_hold().unwrap();
    let waiting = tokio::spawn({
        let tenant = Arc::clone(&tenant);
        async move { mapped(&tenant).await }
    });
    tokio::time::sleep(Duration::from_millis(100)).await;

    let started = Instant::now();
    let refused = behaving(&tenant, "claim").await;

    assert!(refused.contains("too many calls wait"), "{refused}");
    assert!(started.elapsed() < Duration::from_secs(1));
    drop(held);
    assert!(waiting.await.unwrap(), "the call in line gets the slot");
    assert!(mapped(&tenant).await, "and leaves its place");
}

#[tokio::test]
async fn mapping_calls_end_with_their_own_wall_time() {
    let runtime = Runtime::new(Limits {
        cpu: Duration::from_secs(60),
        wall: Duration::from_secs(60),
        mapping_wall: Duration::from_millis(100),
        ..limits()
    })
    .unwrap();
    let mapper = mapper(&runtime).await;
    assert!(
        behaving(&mapper, "loop")
            .await
            .contains("longer than 100 ms")
    );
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
