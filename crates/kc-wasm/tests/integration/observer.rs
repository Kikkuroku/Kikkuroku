use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use kc_oidc::{CustomMapper, MappedToken};
use kc_wasm::{
    Call, CallObserver, ComponentMapper, ExtensionPoint, Limits, Runtime, WasmErrorKind,
};
use serde_json::json;

use crate::mapper::subject;
use crate::support::{NAME, component, limits, settings};

#[derive(Default)]
struct Recorder(Mutex<Vec<(String, ExtensionPoint, Option<WasmErrorKind>)>>);

impl CallObserver for Recorder {
    fn called(&self, call: &Call<'_>) {
        self.0
            .lock()
            .unwrap()
            .push((call.component.to_owned(), call.point, call.failure));
    }
}

#[tokio::test]
async fn every_call_is_reported_with_how_it_ended() {
    let recorder = Arc::new(Recorder::default());
    let runtime = Runtime::observed(limits(), recorder.clone()).unwrap();
    let mapper = ComponentMapper::new(
        Arc::clone(&runtime),
        component(&runtime).await,
        &json!({"prefix": "acme-"}),
    )
    .unwrap();

    for behaviour in ["claim", "fail", "panic", "garbage"] {
        let _ = mapper
            .map(
                &settings(&[("behaviour", behaviour)]),
                MappedToken::default(),
                &subject(),
            )
            .await;
    }

    let point = ExtensionPoint::ProtocolMapper;
    assert_eq!(
        *recorder.0.lock().unwrap(),
        [
            None,
            Some(WasmErrorKind::Unavailable),
            Some(WasmErrorKind::Trapped),
            Some(WasmErrorKind::Answer),
        ]
        .map(|failure| (NAME.to_owned(), point, failure))
    );
}

#[derive(Default)]
struct Waits(AtomicU32);

impl CallObserver for Waits {
    fn called(&self, _: &Call<'_>) {}

    fn waited(&self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

#[tokio::test]
async fn calls_finding_every_slot_taken_are_reported() {
    let waits = Arc::new(Waits::default());
    let one_slot = Limits {
        concurrency: 1,
        ..limits()
    };
    let runtime = Runtime::observed(one_slot, waits.clone()).unwrap();
    let mapper = ComponentMapper::new(
        Arc::clone(&runtime),
        component(&runtime).await,
        &json!({"prefix": "acme-"}),
    )
    .unwrap();
    let spinning = settings(&[("behaviour", "loop")]);
    let subject = subject();
    let call = || mapper.map(&spinning, MappedToken::default(), &subject);

    let _ = call().await;
    assert_eq!(
        waits.0.load(Ordering::SeqCst),
        0,
        "a free slot is not waited for"
    );
    let _ = tokio::join!(call(), call());
    assert_eq!(waits.0.load(Ordering::SeqCst), 1);
}
