//! Alone in its binary: a thread-local subscriber misses callsites that concurrent tests
//! register first.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::string_slice,
    clippy::unreachable,
    reason = "tests fail by panicking"
)]

use std::fmt::Debug;
use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::http::{Request, StatusCode};
use chrono::Utc;
use kc_core::{default_keys, provision_tenant};
use kc_model::{RealmId, Tenant, TenantId};
use kc_server::config::{CacheConfig, StorageConfig};
use kc_server::{AppState, ServerConfig, app, open_store};
use tower::ServiceExt;
use tracing::Subscriber;
use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing_subscriber::layer::{Context, Layer, SubscriberExt};

const CERTS: &str = "/t/acme/realms/main/protocol/openid-connect/certs";
const CERTS_ROUTE: &str = "/t/{tenant}/realms/{realm}/protocol/openid-connect/certs";

/// Every span field recorded while it is the thread's subscriber.
#[derive(Clone, Default)]
struct SpanFields(Arc<Mutex<Vec<(String, String)>>>);

impl SpanFields {
    fn contains(&self, name: &str, value: &str) -> bool {
        self.0
            .lock()
            .unwrap()
            .iter()
            .any(|(field, recorded)| field == name && recorded == value)
    }

    fn push(&self, field: &Field, value: String) {
        self.0
            .lock()
            .unwrap()
            .push((field.name().to_owned(), value));
    }
}

impl Visit for SpanFields {
    fn record_str(&mut self, field: &Field, value: &str) {
        self.push(field, value.to_owned());
    }

    fn record_debug(&mut self, field: &Field, value: &dyn Debug) {
        self.push(field, format!("{value:?}"));
    }
}

impl<S: Subscriber> Layer<S> for SpanFields {
    fn on_new_span(&self, attributes: &Attributes<'_>, _: &Id, _: Context<'_, S>) {
        attributes.record(&mut self.clone());
    }

    fn on_record(&self, _: &Id, values: &Record<'_>, _: Context<'_, S>) {
        values.record(&mut self.clone());
    }
}

#[tokio::test]
async fn request_spans_carry_route_status_tenant_and_realm() {
    let fields = SpanFields::default();
    let _subscriber =
        tracing::subscriber::set_default(tracing_subscriber::registry().with(fields.clone()));
    let store = open_store(&StorageConfig::Memory, Some(CacheConfig::default()))
        .await
        .unwrap();
    let tenant = Tenant::new(TenantId::generate(), "acme".parse().unwrap(), Utc::now());
    let realm_id = RealmId::generate();
    let keys = default_keys(tenant.context().realm(realm_id), Utc::now())
        .await
        .unwrap();
    provision_tenant(
        store.as_ref(),
        tenant,
        realm_id,
        "main".parse().unwrap(),
        keys,
    )
    .await
    .unwrap();
    let response = app(AppState::new(store, ServerConfig::default()))
        .oneshot(Request::get(CERTS).body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert!(fields.contains("method", "GET"));
    assert!(fields.contains("route", CERTS_ROUTE));
    assert!(fields.contains("status", "200"));
    assert!(fields.contains("tenant", "acme"));
    assert!(fields.contains("realm", "main"));
}
