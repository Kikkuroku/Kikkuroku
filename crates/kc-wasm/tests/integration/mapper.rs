use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use kc_model::{
    Client, ClientId, ClientIdentifier, RealmId, StringMap, TenantContext, TenantId, Timestamp,
    User, UserId, Username,
};
use kc_oidc::{CustomMapper, MappedToken, TokenSubject};
use kc_wasm::{Component, ComponentMapper, Limits, Runtime, WasmErrorKind};
use serde_json::{Value, json};

use crate::support::{NAME, SECRET, component, limits, settings};

pub(crate) fn subject() -> TokenSubject {
    let realm = TenantContext::new(TenantId::generate()).realm(RealmId::generate());
    TokenSubject {
        user: User::new(
            UserId::generate(),
            realm,
            Username::parse("alice").unwrap(),
            Timestamp::now(),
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

pub(crate) async fn mapper(runtime: &Arc<Runtime>) -> ComponentMapper {
    let installation = json!({"prefix": "acme-", "apiKey": SECRET});
    ComponentMapper::new(Arc::clone(runtime), component(runtime).await, &installation).unwrap()
}

pub(crate) async fn behaving(mapper: &ComponentMapper, behaviour: &str) -> String {
    mapper
        .map(
            &settings(&[("behaviour", behaviour)]),
            MappedToken::default(),
            &subject(),
        )
        .await
        .unwrap_err()
        .to_string()
}

#[tokio::test]
async fn components_describe_themselves_and_check_their_settings() {
    let runtime = Runtime::new(limits()).unwrap();
    let component = component(&runtime).await;
    assert_eq!(component.name(), NAME);
    assert_eq!(component.version(), "0.1.0");
    assert_eq!(
        component.secret_settings(),
        BTreeSet::from(["apiKey".to_owned()])
    );

    assert!(
        component
            .check_installation(&json!({"prefix": "acme-"}))
            .is_ok()
    );
    assert_eq!(
        component.installation_settings(json!({"PREFIX": "acme-", "api_key": "k", "other": 1})),
        json!({"prefix": "acme-", "apiKey": "k", "other": 1}),
        "keys from environment variables find their properties"
    );
    let missing = component.check_installation(&json!({})).unwrap_err();
    assert_eq!(missing.kind(), WasmErrorKind::Settings);
    let mistyped = component
        .check_installation(&json!({"prefix": "acme-", "apiKey": 4_242_424_242_u64}))
        .unwrap_err();
    assert!(mistyped.to_string().contains("/apiKey"), "{mistyped}");
    assert!(
        !mistyped.to_string().contains("4242424242"),
        "errors never show values: {mistyped}"
    );

    assert!(
        component
            .check_usage(&settings(&[("behaviour", "claim")]))
            .is_ok()
    );
    assert_eq!(
        component
            .check_usage(&settings(&[("behaviour", "dance")]))
            .unwrap_err()
            .kind(),
        WasmErrorKind::Settings
    );
}

#[tokio::test]
async fn a_component_maps_claims_with_its_installation_and_usage_settings() {
    let runtime = Runtime::new(limits()).unwrap();
    let mapper = mapper(&runtime).await;
    let token = MappedToken::default()
        .with_value("sub", Value::from("alice"))
        .with_audience("api");

    let answered = mapper
        .map(&settings(&[("claim", "team")]), token, &subject())
        .await
        .unwrap();
    assert_eq!(answered.claims()["sub"], "alice", "earlier claims are kept");
    assert_eq!(answered.claims()["team"], "acme-red");
    assert_eq!(
        answered.claims()["keyed"],
        true,
        "the secret setting reached it"
    );
    assert_eq!(
        answered.audiences(),
        &BTreeSet::from(["api".to_owned(), "test-audience".to_owned()])
    );

    assert!(
        ComponentMapper::new(Arc::clone(&runtime), component(&runtime).await, &json!({})).is_err(),
        "installation settings are checked"
    );
}

#[tokio::test]
async fn failing_calls_become_errors_and_the_runtime_goes_on() {
    let runtime = Runtime::new(limits()).unwrap();
    let mapper = mapper(&runtime).await;

    assert!(behaving(&mapper, "loop").await.contains("interrupt"));
    let allocated = behaving(&mapper, "allocate").await;
    assert!(allocated.contains("memory"), "{allocated}");
    assert!(
        behaving(&mapper, "panic")
            .await
            .contains("the test mapper panics")
    );
    assert!(
        behaving(&mapper, "garbage")
            .await
            .contains("no JSON object")
    );
    assert!(
        behaving(&mapper, "fail")
            .await
            .contains("unavailable: the test mapper is down")
    );
    assert!(behaving(&mapper, "dance").await.contains("/behaviour"));

    let answered = mapper
        .map(&StringMap::new(), MappedToken::default(), &subject())
        .await
        .unwrap();
    assert_eq!(answered.claims()["team"], "acme-red");
}

#[tokio::test]
async fn a_call_is_cancelled_after_its_wall_time() {
    let runtime = Runtime::new(Limits {
        cpu: Duration::from_secs(60),
        wall: Duration::from_millis(100),
        ..limits()
    })
    .unwrap();
    let mapper = mapper(&runtime).await;
    assert!(
        behaving(&mapper, "loop")
            .await
            .contains("took longer than 100 ms")
    );
}

#[tokio::test]
async fn calls_run_side_by_side_within_the_slots() {
    let runtime = Runtime::new(limits()).unwrap();
    let mapper = Arc::new(mapper(&runtime).await);
    let calls = (0..32).map(|_| {
        let mapper = Arc::clone(&mapper);
        tokio::spawn(async move {
            mapper
                .map(&StringMap::new(), MappedToken::default(), &subject())
                .await
        })
    });
    for call in calls {
        assert_eq!(call.await.unwrap().unwrap().claims()["team"], "acme-red");
    }
}

#[tokio::test]
async fn bytes_that_are_no_component_are_refused() {
    let runtime = Runtime::new(limits()).unwrap();
    let refused = Component::load(&runtime, NAME, b"\0asm-but-not-really".to_vec())
        .await
        .unwrap_err();
    assert_eq!(refused.kind(), WasmErrorKind::Invalid);
}

#[tokio::test]
async fn components_must_export_exactly_the_points_they_declare() {
    let runtime = Runtime::new(limits()).unwrap();
    let bytes = tokio::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/mismatched.wasm"
    ))
    .await
    .unwrap();
    let refused = Component::load(&runtime, "mismatched", bytes)
        .await
        .unwrap_err();
    assert_eq!(refused.kind(), WasmErrorKind::Invalid);
    let message = refused.to_string();
    assert!(
        message.contains("declares event-sink but does not export it"),
        "{message}"
    );
    assert!(
        message.contains("exports protocol-mapper without declaring it"),
        "{message}"
    );
}
