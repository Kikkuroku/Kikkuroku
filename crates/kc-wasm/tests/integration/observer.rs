use std::sync::{Arc, Mutex};

use kc_oidc::{CustomMapper, MappedToken};
use kc_wasm::{Call, CallObserver, ComponentMapper, ExtensionPoint, Runtime, WasmErrorKind};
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
