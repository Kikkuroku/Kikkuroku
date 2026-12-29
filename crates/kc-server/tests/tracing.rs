//! Alone in its binary: a thread-local subscriber misses callsites that concurrent tests
//! register first.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::string_slice,
    clippy::unreachable,
    clippy::arithmetic_side_effects,
    reason = "tests fail by panicking"
)]

use std::collections::BTreeSet;
use std::fmt::Debug;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::Body;
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE};
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use kc_core::security_log;
use kc_core::{built_in_scope, default_keys, provision_tenant};
use kc_crypto::hash_secret;
use kc_media::MediaType;
use kc_model::vocabulary::scope;
use kc_model::{
    Client, ClientAuthentication, ClientId, ClientSecret, GrantType, OidcSettings, RealmContext,
    RealmId, ScopeBinding, StoredSecret, Tenant, TenantId, Timestamp, User, UserId, UserOrigin,
};
use kc_server::config::{CacheConfig, StorageConfig};
use kc_server::{AppState, ServerConfig, app, open_store};
use kc_storage::Store;
use serde_json::Value;
use tower::ServiceExt;
use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing::{Event, Subscriber};
use tracing_subscriber::layer::{Context, Layer, SubscriberExt};

const CERTS: &str = "/t/acme/realms/main/protocol/openid-connect/certs";
const CERTS_ROUTE: &str = "/t/{tenant}/realms/{realm}/protocol/openid-connect/certs";
const TOKEN: &str = "/t/acme/realms/main/protocol/openid-connect/token";
const ADMIN_REALM: &str = "/t/acme/admin/v1/realms/main";
const CLIENT: &str = "reporting";
const SECRET: &str = "reporting-secret";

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

/// The fields of every security event logged while it is the thread's subscriber, one
/// [`SpanFields`] per event.
#[derive(Clone, Default)]
struct SecurityEvents(Arc<Mutex<Vec<SpanFields>>>);

impl SecurityEvents {
    fn any(&self, fields: &[(&str, &str)]) -> bool {
        self.0.lock().unwrap().iter().any(|event| {
            fields
                .iter()
                .all(|(name, value)| event.contains(name, value))
        })
    }
}

impl<S: Subscriber> Layer<S> for SecurityEvents {
    fn on_event(&self, event: &Event<'_>, _: Context<'_, S>) {
        if event.metadata().target() == security_log::TARGET {
            let fields = SpanFields::default();
            event.record(&mut fields.clone());
            self.0.lock().unwrap().push(fields);
        }
    }
}

/// A confidential client of `realm` with a service account that holds no admin role, and
/// the `admin-api` scope; the service account's id.
async fn client_without_admin_roles(store: &dyn Store, realm: RealmContext) -> UserId {
    let tx = store.begin(realm.tenant()).await.unwrap();
    let client = tx
        .clients()
        .create(
            Client::new(ClientId::generate(), realm, CLIENT.parse().unwrap())
                .with_oidc(OidcSettings {
                    grant_types: BTreeSet::from([GrantType::ClientCredentials]),
                    ..OidcSettings::default()
                })
                .with_scope(
                    built_in_scope(realm.realm_id(), scope::ADMIN_API),
                    ScopeBinding::Default,
                )
                .with_authentication(ClientAuthentication::ClientSecret(ClientSecret::new(
                    StoredSecret {
                        hash: hash_secret(SECRET),
                        expires_at: None,
                    },
                ))),
        )
        .await
        .unwrap();
    let account = tx
        .users()
        .create(
            User::new(
                UserId::generate(),
                realm,
                format!("service-account-{CLIENT}").parse().unwrap(),
                Timestamp::now(),
            )
            .with_origin(UserOrigin::ServiceAccount(client.id)),
        )
        .await
        .unwrap();
    tx.commit().await.unwrap();
    account.id
}

async fn token(app: &Router) -> String {
    let form = format!("grant_type=client_credentials&client_id={CLIENT}&client_secret={SECRET}");
    let request = Request::post(TOKEN)
        .header(CONTENT_TYPE, MediaType::FormUrlEncoded.as_str())
        .body(Body::from(form))
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let body: Value = serde_json::from_slice(&body).unwrap();
    body["access_token"].as_str().unwrap().to_owned()
}

/// One test: a second one in this binary could register callsites before this one's
/// subscriber.
#[tokio::test]
async fn request_spans_carry_their_context_and_refusals_reach_the_security_log() {
    let fields = SpanFields::default();
    let events = SecurityEvents::default();
    let _subscriber = tracing::subscriber::set_default(
        tracing_subscriber::registry()
            .with(fields.clone())
            .with(events.clone()),
    );
    let store = open_store(&StorageConfig::Memory, Some(CacheConfig::default()))
        .await
        .unwrap();
    let tenant = Tenant::new(
        TenantId::generate(),
        "acme".parse().unwrap(),
        Timestamp::now(),
    );
    let realm_id = RealmId::generate();
    let keys = default_keys(tenant.context().realm(realm_id), Timestamp::now())
        .await
        .unwrap();
    let realm = tenant.context().realm(realm_id);
    provision_tenant(
        store.as_ref(),
        tenant,
        realm_id,
        "main".parse().unwrap(),
        keys,
    )
    .await
    .unwrap();
    let account = client_without_admin_roles(store.as_ref(), realm).await;
    let app = app(AppState::new(store, ServerConfig::default()));
    let response = app
        .clone()
        .oneshot(Request::get(CERTS).body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert!(fields.contains("method", "GET"));
    assert!(fields.contains("route", CERTS_ROUTE));
    assert!(fields.contains("status", "200"));
    assert!(fields.contains("tenant", "acme"));
    assert!(fields.contains("realm", "main"));

    let anonymous = Request::get(ADMIN_REALM).body(Body::empty()).unwrap();
    let response = app.clone().oneshot(anonymous).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert!(events.any(&[
        ("kind", "refused"),
        ("status", "401"),
        ("path", ADMIN_REALM),
        ("reason", "unauthenticated"),
    ]));

    let token = token(&app).await;
    let unprivileged = Request::get(ADMIN_REALM)
        .header(AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap();
    let response = app.clone().oneshot(unprivileged).await.unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert!(fields.contains(security_log::ACTOR, &account.to_string()));
    assert!(events.any(&[("kind", "refused"), ("status", "403")]));
}
