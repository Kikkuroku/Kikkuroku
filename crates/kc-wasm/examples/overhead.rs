//! Measures what a protocol mapper call of the test component costs:
//! `cargo run --release -q -p kc-wasm --example overhead`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    reason = "a development example stops at its first failure"
)]

use std::collections::BTreeMap;
use std::io::{self, Write};
use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::Utc;
use kc_model::{
    Client, ClientId, ClientIdentifier, RealmId, StringMap, TenantContext, TenantId, User, UserId,
    Username,
};
use kc_oidc::{CustomMapper, MappedToken, TokenSubject};
use kc_wasm::{Component, ComponentMapper, Limits, Runtime};
use serde_json::json;

const FIXTURE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/test-mapper.wasm"
);
const SEQUENTIAL: usize = 5_000;
const TASKS: usize = 16;
const CALLS_PER_TASK: usize = 1_000;

fn subject() -> TokenSubject {
    let realm = TenantContext::new(TenantId::generate()).realm(RealmId::generate());
    TokenSubject {
        user: User::new(
            UserId::generate(),
            realm,
            Username::parse("alice").unwrap(),
            Utc::now(),
        )
        .with_attribute("team", ["red".to_owned()]),
        session: None,
        client: Client::new(
            ClientId::generate(),
            realm,
            ClientIdentifier::parse("web").unwrap(),
        ),
        roles: Vec::new(),
        groups: Vec::new(),
        organizations: Vec::new(),
        audiences: BTreeMap::new(),
        acr: None,
    }
}

async fn call(mapper: &ComponentMapper, subject: &TokenSubject) -> Duration {
    let started = Instant::now();
    mapper
        .map(&StringMap::new(), MappedToken::default(), subject)
        .await
        .unwrap();
    started.elapsed()
}

#[tokio::main]
async fn main() -> io::Result<()> {
    let runtime = Runtime::new(Limits::default()).unwrap();
    let bytes = tokio::fs::read(FIXTURE).await?;
    let loading = Instant::now();
    let component = Arc::new(
        Component::load(&runtime, "test-mapper", bytes)
            .await
            .unwrap(),
    );
    let loaded = loading.elapsed();
    let mapper =
        Arc::new(ComponentMapper::new(runtime, component, &json!({"prefix": "acme-"})).unwrap());
    let subject = Arc::new(subject());

    let mut sequential = Vec::with_capacity(SEQUENTIAL);
    for _ in 0..SEQUENTIAL {
        sequential.push(call(&mapper, &subject).await);
    }
    sequential.sort();
    let percentile = |p: usize| sequential[sequential.len() * p / 100];
    let mean = sequential.iter().sum::<Duration>() / u32::try_from(SEQUENTIAL).unwrap();

    let started = Instant::now();
    let tasks: Vec<_> = (0..TASKS)
        .map(|_| {
            let (mapper, subject) = (Arc::clone(&mapper), Arc::clone(&subject));
            tokio::spawn(async move {
                for _ in 0..CALLS_PER_TASK {
                    call(&mapper, &subject).await;
                }
            })
        })
        .collect();
    for task in tasks {
        task.await.unwrap();
    }
    let elapsed = started.elapsed();
    let calls = TASKS * CALLS_PER_TASK;

    writeln!(
        io::stdout().lock(),
        "compile and describe: {loaded:?}\n\
         one call at a time ({SEQUENTIAL}): mean {mean:?}, p50 {:?}, p99 {:?}\n\
         {TASKS} tasks, {calls} calls: {:.0} calls/s",
        percentile(50),
        percentile(99),
        f64::from(u32::try_from(calls).unwrap()) / elapsed.as_secs_f64(),
    )
}
