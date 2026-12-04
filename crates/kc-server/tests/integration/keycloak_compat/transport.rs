//! The Keycloak-compatible routes are held to the realm's `tls` setting and record their
//! callers' addresses, as the native routes they call do.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE};
use axum::http::{Method, Request, StatusCode};
use kc_media::MediaType;
use kc_model::Realm;
use kc_model::realm::TlsRequirement;
use kc_storage::{AdminEventQuery, Page};
use serde_json::{Value, json};

use super::{Answer, KEYCLOAK, NATIVE, Server};

const INTERNAL: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5));
const EXTERNAL: IpAddr = IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1));
const PORT: u16 = 50_000;

impl Server {
    /// A plain-HTTP call whose connection came from `peer`.
    async fn call_from(
        &self,
        peer: IpAddr,
        method: Method,
        path: &str,
        body: Option<Value>,
    ) -> Answer {
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header(AUTHORIZATION, format!("Bearer {}", self.token))
            .header(CONTENT_TYPE, MediaType::Json.as_str())
            .body(body.map_or_else(Body::empty, |body| Body::from(body.to_string())))
            .unwrap();
        request
            .extensions_mut()
            .insert(ConnectInfo(SocketAddr::new(peer, PORT)));
        Self::send_on(&self.app, request).await
    }

    async fn require_tls_for_all(&self) {
        let tx = self.store.begin(self.tenant.context()).await.unwrap();
        tx.realms()
            .update(Realm {
                tls: TlsRequirement::All,
                ..self.realm.clone()
            })
            .await
            .unwrap();
        tx.commit().await.unwrap();
    }
}

#[tokio::test]
async fn compatible_routes_are_held_to_the_realms_tls_requirement() {
    let server = Server::new().await;
    let users = format!("{KEYCLOAK}/users");
    let native_users = format!("{NATIVE}/users");

    let external = server.call_from(EXTERNAL, Method::GET, &users, None).await;
    assert_eq!(
        external.status,
        StatusCode::FORBIDDEN,
        "plain HTTP from an external client: {}",
        external.body
    );
    let internal = server.call_from(INTERNAL, Method::GET, &users, None).await;
    assert_eq!(internal.status, StatusCode::OK, "{}", internal.body);

    server.require_tls_for_all().await;
    for path in [&users, &native_users] {
        let refused = server.call_from(INTERNAL, Method::GET, path, None).await;
        assert_eq!(refused.status, StatusCode::FORBIDDEN, "{path}");
    }
    let reset = server
        .call_from(
            INTERNAL,
            Method::POST,
            &users,
            Some(json!({"username": "jane", "enabled": true})),
        )
        .await;
    assert_eq!(reset.status, StatusCode::FORBIDDEN, "{}", reset.body);
}

#[tokio::test]
async fn admin_events_of_compatible_calls_record_the_callers_address() {
    let server = Server::new().await;
    let enabled = server
        .call(
            Method::PUT,
            &format!("{NATIVE}/settings/events"),
            Some(json!({"adminEvents": {"includeRepresentation": false}})),
        )
        .await;
    assert_eq!(enabled.status, StatusCode::OK, "{}", enabled.body);

    let created = server
        .call_from(
            INTERNAL,
            Method::POST,
            &format!("{KEYCLOAK}/users"),
            Some(json!({"username": "jane", "enabled": true})),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);

    let tx = server.store.begin(server.tenant.context()).await.unwrap();
    let events = tx
        .events()
        .admin_events(
            server.realm.context(),
            &AdminEventQuery::default(),
            Page::ALL,
        )
        .await
        .unwrap();
    tx.rollback().await.unwrap();
    let addresses: Vec<Option<IpAddr>> = events
        .iter()
        .filter(|event| event.resource_path.starts_with("users/"))
        .map(|event| event.actor.ip_address)
        .collect();
    assert!(!addresses.is_empty(), "{events:?}");
    assert!(
        addresses.iter().all(|address| *address == Some(INTERNAL)),
        "{addresses:?}"
    );
}
