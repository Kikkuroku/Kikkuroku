use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU16, AtomicUsize, Ordering};

use axum::Router;
use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::get;
use tokio::net::TcpListener;
use tokio::task::JoinSet;

use super::*;

const JWKS: &str = "/jwks";
const NO_KEYS: &str = r#"{"keys":[]}"#;
const SLOW: Duration = Duration::from_millis(200);
const CALLERS: usize = 20;

/// A key host answering every request with its status after `delay`, counting the requests.
#[derive(Clone)]
struct Host {
    status: Arc<AtomicU16>,
    delay: Duration,
    requests: Arc<AtomicUsize>,
}

impl Host {
    fn requests(&self) -> usize {
        self.requests.load(Ordering::SeqCst)
    }

    fn answer_from_now(&self, status: StatusCode) {
        self.status.store(status.as_u16(), Ordering::SeqCst);
    }
}

async fn answer(State(host): State<Host>) -> (StatusCode, &'static str) {
    host.requests.fetch_add(1, Ordering::SeqCst);
    tokio::time::sleep(host.delay).await;
    let status = StatusCode::from_u16(host.status.load(Ordering::SeqCst)).unwrap();
    (status, NO_KEYS)
}

async fn serve(status: StatusCode, delay: Duration) -> (Url, Host) {
    let host = Host {
        status: Arc::new(AtomicU16::new(status.as_u16())),
        delay,
        requests: Arc::new(AtomicUsize::new(0)),
    };
    let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .unwrap();
    let address = listener.local_addr().unwrap();
    let router = Router::new()
        .route(JWKS, get(answer))
        .with_state(host.clone());
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let url = Url::parse(&format!("http://{address}{JWKS}")).unwrap();
    (url, host)
}

fn jwks() -> HttpJwks {
    refreshing_every(ClientJwksConfig::default().min_refresh_interval_secs)
}

/// A fetcher that refetches on every refresh and forgets failures at once.
fn impatient() -> HttpJwks {
    refreshing_every(0)
}

fn refreshing_every(min_refresh_interval_secs: u64) -> HttpJwks {
    HttpJwks::new(
        ClientJwksConfig {
            allow_http: true,
            min_refresh_interval_secs,
            ..ClientJwksConfig::default()
        },
        Destinations::new(["127.0.0.0/8".parse().unwrap()]),
    )
    .unwrap()
}

fn unavailable(result: OAuthResult<JwkSet>) -> bool {
    result.is_err_and(|error| error.reason() == &Reason::RemoteKeysUnavailable)
}

#[tokio::test]
async fn failed_fetches_are_not_repeated_within_the_refresh_interval() {
    let (url, host) = serve(StatusCode::INTERNAL_SERVER_ERROR, Duration::ZERO).await;
    let jwks = jwks();
    for _ in 0..CALLERS {
        assert!(unavailable(jwks.resolve(&url).await));
        assert!(unavailable(jwks.refresh(&url).await));
    }
    assert_eq!(host.requests(), 1);
}

#[tokio::test]
async fn failed_fetches_are_repeated_after_the_refresh_interval() {
    let (url, host) = serve(StatusCode::INTERNAL_SERVER_ERROR, Duration::ZERO).await;
    let jwks = impatient();
    assert!(unavailable(jwks.resolve(&url).await));
    assert!(unavailable(jwks.resolve(&url).await));
    assert_eq!(host.requests(), 2);
}

#[tokio::test]
async fn keys_in_use_outlive_a_failed_refresh() {
    let (url, host) = serve(StatusCode::OK, Duration::ZERO).await;
    let jwks = impatient();
    assert!(jwks.resolve(&url).await.is_ok());
    host.answer_from_now(StatusCode::INTERNAL_SERVER_ERROR);
    assert!(jwks.refresh(&url).await.is_ok());
    assert_eq!(host.requests(), 2);
    assert!(jwks.resolve(&url).await.is_ok());
    assert_eq!(host.requests(), 2);
}

#[tokio::test]
async fn fetched_sets_are_kept_and_refreshed_once_per_interval() {
    let (url, host) = serve(StatusCode::OK, Duration::ZERO).await;
    let jwks = jwks();
    for _ in 0..CALLERS {
        assert!(jwks.resolve(&url).await.is_ok());
        assert!(jwks.refresh(&url).await.is_ok());
    }
    assert_eq!(host.requests(), 1);
}

/// How many requests reach a host answering `status` slowly when `CALLERS` ask at once.
async fn requests_of_concurrent_callers(status: StatusCode) -> usize {
    let (url, host) = serve(status, SLOW).await;
    let jwks = jwks();
    let mut callers = JoinSet::new();
    for caller in 0..CALLERS {
        let (jwks, url) = (jwks.clone(), url.clone());
        callers.spawn(async move {
            if caller % 2 == 0 {
                jwks.resolve(&url).await.is_ok()
            } else {
                jwks.refresh(&url).await.is_ok()
            }
        });
    }
    let answers = callers.join_all().await;
    assert!(
        answers
            .iter()
            .all(|fetched| *fetched == status.is_success())
    );
    host.requests()
}

#[tokio::test]
async fn concurrent_misses_share_one_fetch() {
    assert_eq!(requests_of_concurrent_callers(StatusCode::OK).await, 1);
}

#[tokio::test]
async fn concurrent_misses_share_one_failed_fetch() {
    assert_eq!(
        requests_of_concurrent_callers(StatusCode::INTERNAL_SERVER_ERROR).await,
        1
    );
}
