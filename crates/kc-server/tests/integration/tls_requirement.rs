//! Realms' `tls` setting: plain HTTP from external clients is refused by default, every plain
//! request when the realm requires TLS for all, whatever the route.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use axum::Router;
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode};
use kc_core::{default_keys, provision_tenant};
use kc_model::realm::TlsRequirement;
use kc_model::{RealmId, Tenant, TenantId, Timestamp};
use kc_server::config::{ForwardedHeader, HttpConfig, ProxyConfig};
use kc_server::{AppState, ServerConfig, app};
use kc_storage::Store;
use kc_storage_memory::MemoryStore;

use crate::pages::send;

const DISCOVERY: &str = "/t/acme/realms/main/.well-known/openid-configuration";
const ADMIN_REALM: &str = "/t/acme/admin/v1/realms/main";
const PROXY: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
const PUBLIC_CLIENT: &str = "1.1.1.1";
const PORT: u16 = 50_000;

async fn server() -> (Router, MemoryStore, Tenant) {
    server_reading(ForwardedHeader::default()).await
}

/// A server whose trusted proxies name clients and schemes in `header`.
async fn server_reading(header: ForwardedHeader) -> (Router, MemoryStore, Tenant) {
    let store = MemoryStore::new();
    let tenant = Tenant::new(
        TenantId::generate(),
        "acme".parse().unwrap(),
        Timestamp::now(),
    );
    let realm_id = RealmId::generate();
    let keys = default_keys(tenant.context().realm(realm_id), Timestamp::now())
        .await
        .unwrap();
    let (tenant, _) = provision_tenant(&store, tenant, realm_id, "main".parse().unwrap(), keys)
        .await
        .unwrap();
    let config = ServerConfig {
        http: HttpConfig {
            proxies: ProxyConfig {
                trusted: ["10.0.0.0/8".parse().unwrap()].into(),
                header,
            },
            ..HttpConfig::default()
        },
        ..ServerConfig::default()
    };
    let router = app(AppState::new(std::sync::Arc::new(store.clone()), config));
    (router, store, tenant)
}

/// A request to `path` from `peer`, with the forwarding headers `headers`.
fn from(peer: IpAddr, path: &str, headers: &[(&str, &str)]) -> Request<Body> {
    let mut request = headers
        .iter()
        .fold(Request::get(path), |request, (name, value)| {
            request.header(*name, *value)
        })
        .body(Body::empty())
        .unwrap();
    request
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::new(peer, PORT)));
    request
}

async fn status(router: &Router, request: Request<Body>) -> StatusCode {
    send(router, request).await.status
}

#[tokio::test]
async fn plain_http_from_external_clients_is_refused() {
    let (router, store, tenant) = server().await;
    let public: IpAddr = PUBLIC_CLIENT.parse().unwrap();
    let forwarded = [("x-forwarded-for", PUBLIC_CLIENT)];
    let forwarded_https = [
        ("x-forwarded-for", PUBLIC_CLIENT),
        ("x-forwarded-proto", "https"),
    ];
    assert_eq!(
        status(&router, from(PROXY, DISCOVERY, &forwarded)).await,
        StatusCode::FORBIDDEN,
        "an external client the proxy reached over http"
    );
    assert_eq!(
        status(&router, from(PROXY, ADMIN_REALM, &forwarded)).await,
        StatusCode::FORBIDDEN,
        "the admin API alike, before any token is read"
    );
    assert_eq!(
        status(&router, from(PROXY, DISCOVERY, &forwarded_https)).await,
        StatusCode::OK
    );
    assert_eq!(
        status(
            &router,
            from(public, DISCOVERY, &[("x-forwarded-proto", "https")])
        )
        .await,
        StatusCode::FORBIDDEN,
        "a client cannot forward a scheme itself"
    );
    let loopback = IpAddr::V4(Ipv4Addr::LOCALHOST);
    assert_eq!(
        status(&router, from(loopback, DISCOVERY, &[])).await,
        StatusCode::OK,
        "internal clients may use plain HTTP by default"
    );

    let tx = store.begin(tenant.context()).await.unwrap();
    let realm = tx
        .realms()
        .get_by_name(&"main".parse().unwrap())
        .await
        .unwrap()
        .unwrap();
    tx.realms()
        .update(kc_model::Realm {
            tls: TlsRequirement::All,
            ..realm
        })
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(
        status(&router, from(loopback, DISCOVERY, &[])).await,
        StatusCode::FORBIDDEN,
        "every plain request once the realm requires TLS for all"
    );
    assert_eq!(
        status(&router, from(PROXY, DISCOVERY, &forwarded_https)).await,
        StatusCode::OK
    );
}

#[tokio::test]
async fn a_scheme_the_client_wrote_does_not_stand_in_for_the_proxy_s() {
    let (router, _, _) = server_reading(ForwardedHeader::Forwarded).await;
    let asked = |forwarded: &'static str| {
        let router = router.clone();
        async move { status(&router, from(PROXY, DISCOVERY, &[("forwarded", forwarded)])).await }
    };
    assert_eq!(
        asked("for=6.6.6.6;proto=https, for=1.1.1.1").await,
        StatusCode::FORBIDDEN,
        "the proxy's own hop names no scheme"
    );
    assert_eq!(
        asked("for=6.6.6.6, for=1.1.1.1;proto=https").await,
        StatusCode::OK
    );
    assert_eq!(
        asked("for=6.6.6.6;proto=http, for=1.1.1.1;proto=https").await,
        StatusCode::FORBIDDEN,
        "plain HTTP on the way"
    );
}
