use std::fmt;
use std::time::Duration;

use async_trait::async_trait;
use futures::{StreamExt, stream};
use kc_media::MediaType;
use kc_net::Destinations;
use kc_oidc::grant::ciba::{ClientNotifier, Ping};
use kc_oidc::logout::{BackchannelNotifier, BackchannelOutcome};
use kc_oidc::vocabulary::param;
use reqwest::header::CONTENT_TYPE;
use reqwest::{RequestBuilder, StatusCode};
use serde::Serialize;
use url::{Url, form_urlencoded};

use crate::config::BackchannelLogoutConfig;
use crate::outbound::{self, HTTPS};

/// Every retry waits this many times longer than the one before.
const BACKOFF_FACTOR: u32 = 2;

/// Posts logout tokens to clients' back-channel logout URLs and backchannel authentication
/// pings to their notification endpoints over HTTPS, at the addresses `destinations` allow,
/// without following redirects, each attempt within a timeout. Unreachable clients and server errors are retried with exponential
/// backoff; tokens and URL queries never reach the logs.
#[derive(Clone)]
pub struct HttpBackchannelNotifier {
    http: reqwest::Client,
    config: BackchannelLogoutConfig,
    destinations: Destinations,
}

impl HttpBackchannelNotifier {
    pub fn new(
        config: BackchannelLogoutConfig,
        destinations: Destinations,
    ) -> reqwest::Result<Self> {
        outbound::confined(
            Duration::from_secs(config.timeout_secs.get()),
            &destinations,
        )
        .map(|http| Self {
            http,
            config,
            destinations,
        })
    }

    /// Posts to `url` what `prepare` adds, until the client takes it, rejects it for good or
    /// runs out of attempts.
    async fn deliver(
        &self,
        url: &Url,
        prepare: impl Fn(RequestBuilder) -> RequestBuilder + Sync,
    ) -> BackchannelOutcome {
        if url.scheme() != HTTPS && !self.config.allow_http {
            tracing::warn!(
                host = url.host_str(),
                "back-channel notification URL is not https"
            );
            return BackchannelOutcome::Unreachable;
        }
        if !self.destinations.allows_url(url) {
            tracing::warn!(
                host = url.host_str(),
                "back-channel notification URL is not an address the server may reach"
            );
            return BackchannelOutcome::Unreachable;
        }
        let prepare = &prepare;
        stream::iter(0..self.config.attempts.get())
            .fold(None, |last, attempt| async move {
                match last {
                    Some(outcome) if !retryable(outcome) => Some(outcome),
                    _ => {
                        tokio::time::sleep(self.backoff(attempt)).await;
                        Some(self.attempt(url, prepare).await)
                    }
                }
            })
            .await
            .unwrap_or(BackchannelOutcome::Unreachable)
    }

    async fn attempt(
        &self,
        url: &Url,
        prepare: impl Fn(RequestBuilder) -> RequestBuilder,
    ) -> BackchannelOutcome {
        prepare(outbound::traced(self.http.post(url.clone())))
            .send()
            .await
            .map_or_else(
                |err| {
                    tracing::debug!(
                        host = url.host_str(),
                        error = %err.without_url(),
                        "back-channel notification attempt failed"
                    );
                    BackchannelOutcome::Unreachable
                },
                |response| outcome(response.status()),
            )
    }

    /// The wait before `attempt`, counted from zero; the first attempt does not wait.
    fn backoff(&self, attempt: u32) -> Duration {
        attempt.checked_sub(1).map_or(Duration::ZERO, |retry| {
            Duration::from_millis(
                self.config
                    .backoff_millis
                    .saturating_mul(u64::from(BACKOFF_FACTOR.saturating_pow(retry))),
            )
        })
    }
}

#[async_trait]
impl BackchannelNotifier for HttpBackchannelNotifier {
    async fn notify(&self, url: &Url, logout_token: &str) -> BackchannelOutcome {
        let body = form_urlencoded::Serializer::new(String::new())
            .append_pair(param::LOGOUT_TOKEN, logout_token)
            .finish();
        self.deliver(url, |request| {
            request
                .header(CONTENT_TYPE, MediaType::FormUrlEncoded.as_str())
                .body(body.clone())
        })
        .await
    }
}

/// What a ping tells the client (CIBA section 10.2).
#[derive(Serialize)]
struct PingBody<'a> {
    auth_req_id: &'a str,
}

#[async_trait]
impl ClientNotifier for HttpBackchannelNotifier {
    async fn ping(&self, ping: &Ping) -> BackchannelOutcome {
        let body = PingBody {
            auth_req_id: &ping.auth_req_id,
        };
        self.deliver(&ping.endpoint, |request| {
            request.bearer_auth(ping.token.expose()).json(&body)
        })
        .await
    }
}

/// A client answers 200 or 204 when it took the notification (Back-Channel Logout 1.0
/// section 2.8, CIBA section 10.2).
fn outcome(status: StatusCode) -> BackchannelOutcome {
    match status {
        StatusCode::OK | StatusCode::NO_CONTENT => BackchannelOutcome::Delivered,
        status => BackchannelOutcome::Rejected {
            status: status.as_u16(),
        },
    }
}

fn retryable(outcome: BackchannelOutcome) -> bool {
    match outcome {
        BackchannelOutcome::Delivered => false,
        BackchannelOutcome::Rejected { status } => {
            StatusCode::from_u16(status).is_ok_and(|status| status.is_server_error())
        }
        BackchannelOutcome::Unreachable => true,
    }
}

impl fmt::Debug for HttpBackchannelNotifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpBackchannelNotifier")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, SocketAddr};
    use std::num::NonZeroU32;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use axum::extract::State;
    use axum::http::header::{AUTHORIZATION, LOCATION};
    use axum::http::{HeaderMap, StatusCode as Status};
    use axum::response::IntoResponse;
    use axum::routing::post;
    use axum::{Json, Router};
    use kc_oidc::grant::ciba::NotificationToken;
    use kc_oidc::vocabulary::{scheme, separator};
    use serde_json::{Value, json};
    use tokio::net::TcpListener;
    use tokio::sync::mpsc;

    use super::*;

    const LOGOUT: &str = "/logout";
    const ELSEWHERE: &str = "/elsewhere";
    const TOKEN: &str = "header.payload.signature";
    const PING: &str = "/ping";
    const NOTIFICATION_TOKEN: &str = "8d67dc78-7faa-4d41-aabd-67707b374255";
    const AUTH_REQ_ID: &str = "1c266114-a1be-4252-8ad1-04986c5b9ac1";

    /// Answers with `statuses` in turn (the last one repeatedly) and passes on the bodies.
    #[derive(Clone)]
    struct Client {
        statuses: Arc<[Status]>,
        calls: Arc<AtomicUsize>,
        bodies: mpsc::UnboundedSender<String>,
    }

    async fn answer(State(client): State<Client>, body: String) -> impl IntoResponse {
        let call = client.calls.fetch_add(1, Ordering::SeqCst);
        client.bodies.send(body).unwrap();
        let status = client
            .statuses
            .get(call)
            .or(client.statuses.last())
            .copied()
            .unwrap_or(Status::OK);
        (status, [(LOCATION, ELSEWHERE)])
    }

    async fn serve(statuses: &[Status]) -> (Url, Client, mpsc::UnboundedReceiver<String>) {
        let (bodies, received) = mpsc::unbounded_channel();
        let client = Client {
            statuses: statuses.into(),
            calls: Arc::new(AtomicUsize::new(0)),
            bodies,
        };
        let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .await
            .unwrap();
        let address = listener.local_addr().unwrap();
        let router = Router::new()
            .route(LOGOUT, post(answer))
            .route(ELSEWHERE, post(answer))
            .with_state(client.clone());
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        let url = Url::parse(&format!("http://{address}{LOGOUT}")).unwrap();
        (url, client, received)
    }

    fn notifier(allow_http: bool) -> HttpBackchannelNotifier {
        reaching(
            allow_http,
            Destinations::new(["127.0.0.0/8".parse().unwrap()]),
        )
    }

    fn reaching(allow_http: bool, destinations: Destinations) -> HttpBackchannelNotifier {
        HttpBackchannelNotifier::new(
            BackchannelLogoutConfig {
                allow_http,
                attempts: NonZeroU32::new(3).unwrap(),
                backoff_millis: 1,
                ..BackchannelLogoutConfig::default()
            },
            destinations,
        )
        .unwrap()
    }

    #[tokio::test]
    async fn addresses_outside_the_allowed_networks_are_unreachable() {
        let (url, client, _received) = serve(&[Status::NO_CONTENT]).await;
        let outcome = reaching(true, Destinations::default())
            .notify(&url, TOKEN)
            .await;
        assert_eq!(outcome, BackchannelOutcome::Unreachable);
        assert_eq!(client.calls.load(Ordering::SeqCst), 0);
        let named = Url::parse(&url.as_str().replace("127.0.0.1", "localhost")).unwrap();
        let outcome = reaching(true, Destinations::default())
            .notify(&named, TOKEN)
            .await;
        assert_eq!(outcome, BackchannelOutcome::Unreachable);
        assert_eq!(client.calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn server_errors_are_retried_until_the_client_takes_the_token() {
        let (url, client, mut received) =
            serve(&[Status::SERVICE_UNAVAILABLE, Status::NO_CONTENT]).await;
        let outcome = notifier(true).notify(&url, TOKEN).await;
        assert_eq!(outcome, BackchannelOutcome::Delivered);
        assert_eq!(client.calls.load(Ordering::SeqCst), 2);
        assert_eq!(
            received.recv().await.unwrap(),
            format!("logout_token={TOKEN}")
        );
    }

    #[tokio::test]
    async fn rejections_and_redirects_are_final() {
        for status in [Status::BAD_REQUEST, Status::FOUND] {
            let (url, client, _received) = serve(&[status]).await;
            let outcome = notifier(true).notify(&url, TOKEN).await;
            assert_eq!(
                outcome,
                BackchannelOutcome::Rejected {
                    status: status.as_u16()
                }
            );
            assert_eq!(client.calls.load(Ordering::SeqCst), 1);
        }
    }

    #[tokio::test]
    async fn persistent_failures_stop_after_the_configured_attempts() {
        let (url, client, _received) = serve(&[Status::BAD_GATEWAY]).await;
        let outcome = notifier(true).notify(&url, TOKEN).await;
        assert_eq!(
            outcome,
            BackchannelOutcome::Rejected {
                status: Status::BAD_GATEWAY.as_u16()
            }
        );
        assert_eq!(client.calls.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn plain_http_is_refused_unless_allowed() {
        let (url, client, _received) = serve(&[Status::OK]).await;
        assert_eq!(
            notifier(false).notify(&url, TOKEN).await,
            BackchannelOutcome::Unreachable
        );
        assert_eq!(client.calls.load(Ordering::SeqCst), 0);
    }

    /// The `Authorization` header and the body of every ping.
    type ReceivedPing = (Option<String>, Value);

    async fn take_ping(
        State(pings): State<mpsc::UnboundedSender<ReceivedPing>>,
        headers: HeaderMap,
        Json(body): Json<Value>,
    ) -> Status {
        let authorization = headers
            .get(AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        pings.send((authorization, body)).unwrap();
        Status::NO_CONTENT
    }

    #[tokio::test]
    async fn pings_carry_the_notification_token_and_the_request() {
        let (pings, mut received) = mpsc::unbounded_channel();
        let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .await
            .unwrap();
        let address = listener.local_addr().unwrap();
        let router = Router::new().route(PING, post(take_ping)).with_state(pings);
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        let ping = Ping {
            endpoint: Url::parse(&format!("http://{address}{PING}")).unwrap(),
            token: NotificationToken::parse(NOTIFICATION_TOKEN).unwrap(),
            auth_req_id: AUTH_REQ_ID.to_owned(),
        };
        assert_eq!(
            notifier(true).ping(&ping).await,
            BackchannelOutcome::Delivered
        );
        let (authorization, body) = received.recv().await.unwrap();
        assert_eq!(
            authorization.as_deref(),
            Some(
                [
                    scheme::BEARER,
                    &separator::SCHEME.to_string(),
                    NOTIFICATION_TOKEN
                ]
                .concat()
                .as_str()
            )
        );
        assert_eq!(body, json!({ "auth_req_id": AUTH_REQ_ID }));
        assert_eq!(
            notifier(false).ping(&ping).await,
            BackchannelOutcome::Unreachable
        );
    }

    #[test]
    fn retries_back_off_exponentially() {
        let notifier = HttpBackchannelNotifier::new(
            BackchannelLogoutConfig {
                backoff_millis: 100,
                ..BackchannelLogoutConfig::default()
            },
            Destinations::default(),
        )
        .unwrap();
        let waits: Vec<Duration> = (0..4).map(|attempt| notifier.backoff(attempt)).collect();
        assert_eq!(waits, [0, 100, 200, 400].map(Duration::from_millis));
    }
}
