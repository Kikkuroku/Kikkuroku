//! The examples of the guest crate (`sdk/rust/examples`), as the server runs them.

use std::sync::Arc;
use std::time::Duration;

use kc_broker::{BrokeredIdentity, CustomIdpMapper, MappedUser};
use kc_core::user_profile::{AsyncValidator, CustomViolation};
use kc_model::{RealmContext, RealmId, StringMap, TenantContext, TenantId};
use kc_oidc::{CustomMapper, MappedToken};
use kc_wasm::{
    Component, ComponentIdpMapper, ComponentMapper, ComponentRoute, ComponentSink,
    ComponentValidator, HttpLimits, Limits, RouteRequest, Runtime, WasmErrorKind,
};
use serde_json::{Value, json};

use crate::mapper::subject;
use crate::support::{limits, settings};

const EXAMPLES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/examples");

pub(crate) async fn example(runtime: &Runtime, name: &str) -> Arc<Component> {
    let bytes = tokio::fs::read(format!("{EXAMPLES}/{name}.wasm"))
        .await
        .unwrap();
    Arc::new(Component::load(runtime, name, bytes).await.unwrap())
}

fn realm() -> RealmContext {
    TenantContext::new(TenantId::generate()).realm(RealmId::generate())
}

#[tokio::test]
async fn attribute_claim_copies_an_attribute_into_a_claim() {
    let runtime = Runtime::new(limits()).unwrap();
    let component = example(&runtime, "attribute_claim").await;
    assert!(component.maps_claims());
    let mapper =
        ComponentMapper::new(Arc::clone(&runtime), component, &json!({"prefix": "acme-"})).unwrap();

    let token = mapper
        .map(
            &settings(&[("attribute", "team"), ("claim", "department")]),
            MappedToken::default().with_value("sub", Value::from("alice")),
            &subject(),
        )
        .await
        .unwrap();
    assert_eq!(token.claims()["department"], "acme-red");
    assert_eq!(token.claims()["sub"], "alice");

    let missing = mapper
        .map(&StringMap::new(), MappedToken::default(), &subject())
        .await
        .unwrap_err();
    assert!(
        missing.to_string().contains("required property"),
        "the usage schema is checked first: {missing}"
    );
}

#[tokio::test]
async fn claim_attributes_copies_a_claim_into_an_attribute() {
    let runtime = Runtime::new(limits()).unwrap();
    let component = example(&runtime, "claim_attributes").await;
    assert!(component.maps_identities());
    let mapper = ComponentIdpMapper::new(Arc::clone(&runtime), component, &json!({})).unwrap();
    let claims = json!({"sub": "42", "email": "jane@example.com", "groups": ["red", "blue"]});
    let identity =
        BrokeredIdentity::from_claims("corp".parse().unwrap(), claims.as_object().unwrap().clone())
            .unwrap();

    let user = mapper
        .map(
            realm(),
            &settings(&[("claim", "groups"), ("attribute", "teams")]),
            MappedUser::from_identity(&identity, true),
            &identity,
        )
        .await
        .unwrap();

    assert_eq!(
        user.attributes.get("teams"),
        Some(&vec!["red".to_owned(), "blue".to_owned()])
    );
}

#[tokio::test]
async fn email_domain_takes_addresses_of_its_domains() {
    let runtime = Runtime::new(limits()).unwrap();
    let component = example(&runtime, "email_domain").await;
    assert!(component.validates_values());
    assert!(component.check_installation(&json!({})).is_err());
    let validator = ComponentValidator::new(
        Arc::clone(&runtime),
        component,
        &json!({"domains": ["example.com"]}),
    )
    .unwrap();

    assert_eq!(
        validator
            .check(realm(), &StringMap::new(), "jane@Example.com")
            .await,
        Ok(())
    );
    assert_eq!(
        validator
            .check(realm(), &StringMap::new(), "jane@example.org")
            .await,
        Err(CustomViolation::new("error-email-domain").with_parameters(["example.org".to_owned()]))
    );
}

#[tokio::test]
async fn admin_audit_sends_only_admin_events_to_its_url() {
    let local = HttpLimits {
        allow_http: true,
        private_networks: true,
        ..HttpLimits::default()
    };
    let runtime = Runtime::new(Limits {
        http: local,
        ..limits()
    })
    .unwrap();
    let component = example(&runtime, "admin_audit").await;
    assert!(component.delivers_events());
    assert_eq!(component.hosts(), ["{url}"]);
    assert_eq!(component.secret_settings(), ["token".to_owned()].into());
    let installed = |url: &str| {
        ComponentSink::new(
            Arc::clone(&runtime),
            Arc::clone(&component),
            &json!({"url": url, "token": "t0ken"}),
        )
    };
    let sink = installed("https://127.0.0.1:1/audit").unwrap();
    let login = json!({"version": 1, "tenantId": "t", "realmId": "r", "type": "login",
                       "event": {"id": "e-1"}});
    let admin = json!({"version": 1, "tenantId": "t", "realmId": "r", "type": "admin",
                       "event": {"id": "e-2"}});

    sink.deliver(realm(), login.to_string()).await.unwrap();
    let unreachable = sink.deliver(realm(), admin.to_string()).await.unwrap_err();
    assert_eq!(
        unreachable.kind(),
        WasmErrorKind::Unavailable,
        "the host of its url is granted, and nothing listens there: {unreachable}"
    );
    let unusable = installed("https://").unwrap_err();
    assert_eq!(unusable.kind(), WasmErrorKind::Settings, "{unusable}");
}

#[tokio::test]
async fn whoami_answers_who_calls() {
    let runtime = Runtime::new(limits()).unwrap();
    let component = example(&runtime, "whoami").await;
    assert!(component.answers_requests());
    let route = ComponentRoute::new(Arc::clone(&runtime), component, &json!({})).unwrap();
    let realm = realm();
    let request = |method: &str, path: &str, subject: Option<Value>| RouteRequest {
        method: method.to_owned(),
        path: path.to_owned(),
        query: None,
        headers: Vec::new(),
        body: Vec::new(),
        subject,
    };
    let caller = json!({"userId": "1", "username": "jane", "clientId": "web", "scope": "openid"});

    let known = route
        .handle(realm, request("GET", "/", Some(caller)))
        .await
        .unwrap();
    assert_eq!(known.status, 200);
    let body: Value = serde_json::from_slice(&known.body).unwrap();
    assert_eq!(
        body,
        json!({"username": "jane", "clientId": "web", "realm": realm.realm_id().to_string()})
    );
    let status = |request| async { route.handle(realm, request).await.unwrap().status };
    assert_eq!(status(request("GET", "/", None)).await, 401);
    assert_eq!(status(request("POST", "/", None)).await, 405);
    assert_eq!(status(request("GET", "/elsewhere", None)).await, 404);
}

/// The JavaScript example, built by `sdk/js/build.sh`, within the limits of
/// realms' components by default.
#[tokio::test]
async fn the_javascript_attribute_claim_maps_like_the_rust_one() {
    let runtime = Runtime::new(Limits {
        cpu: Duration::from_millis(10),
        memory: 16 << 20,
        ..limits()
    })
    .unwrap();
    let component = example(&runtime, "js_attribute_claim").await;
    assert!(component.maps_claims());
    let mapper =
        ComponentMapper::new(Arc::clone(&runtime), component, &json!({"prefix": "acme-"})).unwrap();

    let token = mapper
        .map(
            &settings(&[("attribute", "team"), ("claim", "department")]),
            MappedToken::default().with_value("sub", Value::from("alice")),
            &subject(),
        )
        .await
        .unwrap();

    assert_eq!(token.claims()["department"], "acme-red");
    assert_eq!(token.claims()["sub"], "alice");
}

/// The Scala example, built by `sdk/scala/build.sh` with scala-wasm into a component that
/// allocates on a Wasm GC heap, within the limits of realms' components by default.
#[tokio::test]
async fn the_scala_iban_validator_checks_check_digits_and_countries() {
    let runtime = Runtime::new(Limits {
        cpu: Duration::from_millis(10),
        memory: 16 << 20,
        ..limits()
    })
    .unwrap();
    let component = example(&runtime, "scala_iban").await;
    assert!(component.validates_values());
    let validator = ComponentValidator::new(Arc::clone(&runtime), component, &json!({})).unwrap();
    let anywhere = StringMap::new();

    for valid in [
        "PL61 1090 1014 0000 0712 1981 2874",
        "DE89370400440532013000",
        "gb82 west 1234 5698 7654 32",
    ] {
        assert_eq!(validator.check(realm(), &anywhere, valid).await, Ok(()));
    }
    let wrong = "DE89 3704 0044 0532 0130 01";
    assert_eq!(
        validator.check(realm(), &anywhere, wrong).await,
        Err(CustomViolation::new("invalidIban").with_parameters([wrong.to_owned()]))
    );
    let polish = settings(&[("countries", "pl")]);
    assert_eq!(
        validator
            .check(realm(), &polish, "PL61 1090 1014 0000 0712 1981 2874")
            .await,
        Ok(())
    );
    assert!(
        validator
            .check(realm(), &polish, "DE89370400440532013000")
            .await
            .is_err()
    );
}

/// A component compiled to Wasm GC allocates on a garbage-collected heap, which the memory
/// limit bounds like linear memory: a call keeping more alive than fits fails, the next one runs,
/// and a larger limit takes what the smaller one refused. The copying collector keeps two halves,
/// so live objects get about half of the limit.
#[tokio::test]
async fn the_garbage_collected_heap_is_bounded_by_the_memory_limit() {
    let none = StringMap::new();
    let hog = |memory: usize| async move {
        let runtime = Runtime::new(Limits {
            cpu: Duration::from_millis(500),
            memory,
            ..limits()
        })
        .unwrap();
        let component = example(&runtime, "scala_gc_hog").await;
        ComponentValidator::new(Arc::clone(&runtime), component, &json!({})).unwrap()
    };

    let tight = hog(16 << 20).await;
    assert_eq!(tight.check(realm(), &none, "2").await, Ok(()));
    assert_eq!(
        tight.check(realm(), &none, "20").await,
        Err(CustomViolation::invalid_value())
    );
    assert_eq!(tight.check(realm(), &none, "2").await, Ok(()));

    let roomy = hog(128 << 20).await;
    assert_eq!(roomy.check(realm(), &none, "20").await, Ok(()));
}
