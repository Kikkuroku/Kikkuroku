//! The `webhook` event listener: each event posted to one URL as JSON, signed as Standard
//! Webhooks, and retried in the background.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use axum::http::StatusCode;
use axum::http::header::CONTENT_TYPE;
use chrono::Utc;
use futures::{StreamExt, stream};
use kc_admin_api::representation::{AdminEventRepresentation, LoginEventRepresentation};
use kc_core::EventListener;
use kc_crypto::{base64, hmac_sha256};
use kc_model::{AdminEvent, EventId, LoginEvent};
use serde::Serialize;
use url::Url;

use crate::config::{WebhookConfig, WebhookDeliveryConfig};
use crate::outbound::{self, HTTPS};
use crate::telemetry::{self, WebhookOutcome};

/// The id realms name the listener by.
pub const WEBHOOK_LISTENER: &str = "webhook";

/// Headers of the Standard Webhooks specification.
mod header {
    use axum::http::HeaderName;

    pub(super) const ID: HeaderName = HeaderName::from_static("webhook-id");
    pub(super) const TIMESTAMP: HeaderName = HeaderName::from_static("webhook-timestamp");
    pub(super) const SIGNATURE: HeaderName = HeaderName::from_static("webhook-signature");
}

const JSON: &str = "application/json";
/// Before the base64 signature: the version of the signing scheme.
const SIGNATURE_VERSION: &str = "v1,";
/// Between the id, the timestamp and the body that are signed.
const SIGNED_SEPARATOR: &str = ".";
const BACKOFF_FACTOR: u64 = 2;

/// The body of a delivery: the kind of event and the event as the admin API shows it.
#[derive(Debug, Serialize)]
#[serde(tag = "type", content = "event", rename_all = "snake_case")]
enum Payload {
    Login(LoginEventRepresentation),
    Admin(AdminEventRepresentation),
}

/// Posts every event of the realms that name it.
#[derive(Clone)]
pub struct WebhookListener {
    http: reqwest::Client,
    url: Arc<Url>,
    key: Arc<[u8]>,
    delivery: WebhookDeliveryConfig,
}

impl WebhookListener {
    pub fn new(config: WebhookConfig) -> reqwest::Result<Self> {
        let delivery = config.delivery;
        outbound::client(Duration::from_secs(delivery.timeout_secs)).map(|http| Self {
            http,
            url: Arc::new(config.url),
            key: config.secret.key().into(),
            delivery,
        })
    }

    /// Delivers `payload` in the background; the request that recorded the event does not wait.
    fn post(&self, id: EventId, payload: &Payload) {
        if self.url.scheme() != HTTPS && !self.delivery.allow_http {
            tracing::warn!(host = self.url.host_str(), "event webhook URL is not https");
            return;
        }
        let Ok(body) = serde_json::to_string(payload) else {
            return;
        };
        let listener = self.clone();
        tokio::spawn(async move {
            let outcome = listener.deliver(&id.to_string(), &body).await;
            telemetry::webhook_delivery(outcome);
        });
    }

    async fn deliver(&self, id: &str, body: &str) -> WebhookOutcome {
        stream::iter(0..self.delivery.attempts.get())
            .fold(None, |last, attempt| async move {
                match last {
                    Some(outcome) if !retryable(outcome) => Some(outcome),
                    _ => {
                        tokio::time::sleep(self.backoff(attempt)).await;
                        Some(self.attempt(id, body).await)
                    }
                }
            })
            .await
            .map_or(WebhookOutcome::GivenUp, |outcome| match outcome {
                Attempt::Delivered => WebhookOutcome::Delivered,
                Attempt::Rejected => WebhookOutcome::Rejected,
                Attempt::Failed => WebhookOutcome::GivenUp,
            })
    }

    async fn attempt(&self, id: &str, body: &str) -> Attempt {
        let timestamp = Utc::now().timestamp().to_string();
        let signed = [id, SIGNED_SEPARATOR, &timestamp, SIGNED_SEPARATOR, body].concat();
        let signature = [
            SIGNATURE_VERSION,
            &base64(&hmac_sha256(&self.key, signed.as_bytes())),
        ]
        .concat();
        let sent = outbound::traced(self.http.post(self.url.as_str()))
            .header(CONTENT_TYPE, JSON)
            .header(header::ID, id)
            .header(header::TIMESTAMP, timestamp)
            .header(header::SIGNATURE, signature)
            .body(body.to_owned())
            .send()
            .await;
        match sent {
            Ok(response) => attempted(response.status()),
            Err(err) => {
                tracing::debug!(error = %err.without_url(), "event webhook attempt failed");
                Attempt::Failed
            }
        }
    }

    /// The wait before `attempt`, counted from zero; the first attempt does not wait.
    fn backoff(&self, attempt: u32) -> Duration {
        attempt.checked_sub(1).map_or(Duration::ZERO, |retry| {
            Duration::from_millis(
                self.delivery
                    .backoff_millis
                    .saturating_mul(BACKOFF_FACTOR.saturating_pow(retry)),
            )
        })
    }
}

#[async_trait]
impl EventListener for WebhookListener {
    async fn on_login_event(&self, event: &LoginEvent) {
        self.post(event.id, &Payload::Login(event.into()));
    }

    async fn on_admin_event(&self, event: &AdminEvent) {
        self.post(event.id, &Payload::Admin(event.into()));
    }
}

impl std::fmt::Debug for WebhookListener {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WebhookListener")
            .field("url", &self.url)
            .field("delivery", &self.delivery)
            .finish_non_exhaustive()
    }
}

/// What one attempt came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Attempt {
    Delivered,
    /// The receiver answered with an error it will answer again.
    Rejected,
    /// Unreachable, too slow, `429` or a server error: worth another attempt.
    Failed,
}

fn attempted(status: StatusCode) -> Attempt {
    if status.is_success() {
        Attempt::Delivered
    } else if status.is_server_error() || status == StatusCode::TOO_MANY_REQUESTS {
        Attempt::Failed
    } else {
        Attempt::Rejected
    }
}

fn retryable(attempt: Attempt) -> bool {
    attempt == Attempt::Failed
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, SocketAddr};
    use std::num::NonZeroU32;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use axum::Router;
    use axum::extract::State;
    use axum::http::{HeaderMap, HeaderName};
    use axum::routing::post;
    use kc_model::{EventKind, RealmId, TenantContext, TenantId};
    use serde_json::Value;
    use tokio::net::TcpListener;
    use tokio::sync::mpsc;

    use super::*;
    use crate::config::WebhookSecret;

    const HOOK: &str = "/hook";
    const SECRET: &str = "a-shared-webhook-secret";

    /// What the receiver got: the headers and the body.
    type Received = (HeaderMap, String);

    /// Answers with `statuses` in turn (the last one repeatedly) and passes on what it got.
    #[derive(Clone)]
    struct Receiver {
        statuses: Arc<[StatusCode]>,
        calls: Arc<AtomicUsize>,
        received: mpsc::UnboundedSender<Received>,
    }

    async fn receive(
        State(receiver): State<Receiver>,
        headers: HeaderMap,
        body: String,
    ) -> StatusCode {
        let call = receiver.calls.fetch_add(1, Ordering::SeqCst);
        receiver.received.send((headers, body)).unwrap();
        receiver
            .statuses
            .get(call)
            .or(receiver.statuses.last())
            .copied()
            .unwrap_or(StatusCode::OK)
    }

    async fn serve(statuses: &[StatusCode]) -> (Url, Receiver, mpsc::UnboundedReceiver<Received>) {
        let (sender, deliveries) = mpsc::unbounded_channel();
        let receiver = Receiver {
            statuses: statuses.into(),
            calls: Arc::new(AtomicUsize::new(0)),
            received: sender,
        };
        let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .await
            .unwrap();
        let address = listener.local_addr().unwrap();
        let router = Router::new()
            .route(HOOK, post(receive))
            .with_state(receiver.clone());
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        let url = Url::parse(&format!("http://{address}{HOOK}")).unwrap();
        (url, receiver, deliveries)
    }

    fn listener(url: Url, allow_http: bool) -> WebhookListener {
        WebhookListener::new(WebhookConfig {
            url,
            secret: WebhookSecret::try_from(SECRET.to_owned()).unwrap(),
            delivery: WebhookDeliveryConfig {
                allow_http,
                attempts: NonZeroU32::new(3).unwrap(),
                backoff_millis: 1,
                ..WebhookDeliveryConfig::default()
            },
        })
        .unwrap()
    }

    fn login() -> LoginEvent {
        let realm = TenantContext::new(TenantId::generate()).realm(RealmId::generate());
        LoginEvent::new(EventId::generate(), realm, EventKind::Login, Utc::now())
    }

    fn header<'a>(headers: &'a HeaderMap, name: &HeaderName) -> &'a str {
        headers[name].to_str().unwrap()
    }

    #[tokio::test]
    async fn events_are_posted_signed_as_standard_webhooks() {
        let (url, _, mut received) = serve(&[StatusCode::NO_CONTENT]).await;
        let event = login();
        listener(url, true).on_login_event(&event).await;

        let (headers, body) = received.recv().await.unwrap();
        let id = header(&headers, &header::ID);
        let timestamp = header(&headers, &header::TIMESTAMP);
        assert_eq!(id, event.id.to_string());
        let signed = [id, SIGNED_SEPARATOR, timestamp, SIGNED_SEPARATOR, &body].concat();
        let expected = [
            SIGNATURE_VERSION,
            &base64(&hmac_sha256(SECRET.as_bytes(), signed.as_bytes())),
        ]
        .concat();
        assert_eq!(header(&headers, &header::SIGNATURE), expected);
        let payload: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(payload["type"], "login");
        assert_eq!(payload["event"]["id"], event.id.to_string());
    }

    #[tokio::test]
    async fn server_errors_are_retried_and_rejections_are_final() {
        let (url, receiver, _received) =
            serve(&[StatusCode::SERVICE_UNAVAILABLE, StatusCode::OK]).await;
        let outcome = listener(url, true).deliver(SECRET, "{}").await;
        assert_eq!(outcome, WebhookOutcome::Delivered);
        assert_eq!(receiver.calls.load(Ordering::SeqCst), 2);

        let (url, receiver, _received) = serve(&[StatusCode::BAD_REQUEST]).await;
        let outcome = listener(url, true).deliver(SECRET, "{}").await;
        assert_eq!(outcome, WebhookOutcome::Rejected);
        assert_eq!(receiver.calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn plain_http_needs_allowing() {
        let (url, receiver, _received) = serve(&[StatusCode::OK]).await;
        listener(url, false).on_login_event(&login()).await;
        tokio::task::yield_now().await;
        assert_eq!(receiver.calls.load(Ordering::SeqCst), 0);
    }
}
