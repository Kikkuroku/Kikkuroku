//! The `webhook` event sink: each event posted to one URL as JSON, signed as Standard Webhooks.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use axum::http::StatusCode;
use axum::http::header::CONTENT_TYPE;
use kc_core::{EventSink, SinkError};
use kc_crypto::{base64, hmac_sha256};
use kc_media::MediaType;
use kc_model::{Event, Timestamp};
use url::Url;

use crate::config::{WebhookConfig, WebhookDeliveryConfig};
use crate::event_payload::EventPayload;
use crate::outbound::{self, HTTPS};

/// The id realms name the sink by.
pub const WEBHOOK_SINK: &str = "webhook";

/// Headers of the Standard Webhooks specification.
mod header {
    use axum::http::HeaderName;

    pub(super) const ID: HeaderName = HeaderName::from_static("webhook-id");
    pub(super) const TIMESTAMP: HeaderName = HeaderName::from_static("webhook-timestamp");
    pub(super) const SIGNATURE: HeaderName = HeaderName::from_static("webhook-signature");
}

/// Before the base64 signature: the version of the signing scheme.
const SIGNATURE_VERSION: &str = "v1,";
/// Between the id, the timestamp and the body that are signed.
const SIGNED_SEPARATOR: &str = ".";
const NOT_HTTPS: &str = "the event webhook URL is not https";

/// Posts every event of the realms that name it, one attempt per delivery.
#[derive(Clone)]
pub struct WebhookSink {
    http: reqwest::Client,
    url: Arc<Url>,
    key: Arc<[u8]>,
    delivery: WebhookDeliveryConfig,
}

impl WebhookSink {
    pub fn new(config: WebhookConfig) -> reqwest::Result<Self> {
        let delivery = config.delivery;
        outbound::client(Duration::from_secs(delivery.timeout_secs.get())).map(|http| Self {
            http,
            url: Arc::new(config.url),
            key: config.secret.key().into(),
            delivery,
        })
    }

    async fn post(&self, id: &str, body: String) -> Result<(), SinkError> {
        let timestamp = Timestamp::now().unix_seconds().to_string();
        let signed = [id, SIGNED_SEPARATOR, &timestamp, SIGNED_SEPARATOR, &body].concat();
        let signature = [
            SIGNATURE_VERSION,
            &base64(&hmac_sha256(&self.key, signed.as_bytes())),
        ]
        .concat();
        let response = outbound::traced(self.http.post(self.url.as_str()))
            .header(CONTENT_TYPE, MediaType::Json.as_str())
            .header(header::ID, id)
            .header(header::TIMESTAMP, timestamp)
            .header(header::SIGNATURE, signature)
            .body(body)
            .send()
            .await
            .map_err(|err| SinkError::retryable(err.without_url()))?;
        answered(response.status())
    }
}

#[async_trait]
impl EventSink for WebhookSink {
    async fn deliver(&self, event: &Event) -> Result<(), SinkError> {
        if self.url.scheme() != HTTPS && !self.delivery.allow_http {
            return Err(SinkError::permanent(NOT_HTTPS));
        }
        let body =
            serde_json::to_string(&EventPayload::from(event)).map_err(SinkError::permanent)?;
        self.post(&event.id().to_string(), body).await
    }
}

impl std::fmt::Debug for WebhookSink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WebhookSink")
            .field("url", &self.url)
            .field("delivery", &self.delivery)
            .finish_non_exhaustive()
    }
}

/// Success delivers; `429` and server errors are worth another attempt, other answers are not.
fn answered(status: StatusCode) -> Result<(), SinkError> {
    if status.is_success() {
        Ok(())
    } else if status.is_server_error() || status == StatusCode::TOO_MANY_REQUESTS {
        Err(SinkError::retryable(status))
    } else {
        Err(SinkError::permanent(status))
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, SocketAddr};

    use axum::Router;
    use axum::extract::State;
    use axum::http::{HeaderMap, HeaderName};
    use axum::routing::post;
    use kc_core::SinkErrorKind;
    use kc_model::{EventId, EventKind, LoginEvent, RealmId, TenantContext, TenantId};
    use serde_json::Value;
    use tokio::net::TcpListener;
    use tokio::sync::mpsc;

    use super::*;
    use crate::config::WebhookSecret;

    const HOOK: &str = "/hook";
    const SECRET: &str = "a-shared-webhook-secret";
    const LOGIN: &str = "login";

    /// What the receiver got: the headers and the body.
    type Received = (HeaderMap, String);

    /// Answers with `status` and passes on what it got.
    #[derive(Clone)]
    struct Receiver {
        status: StatusCode,
        received: mpsc::UnboundedSender<Received>,
    }

    async fn receive(
        State(receiver): State<Receiver>,
        headers: HeaderMap,
        body: String,
    ) -> StatusCode {
        receiver.received.send((headers, body)).unwrap();
        receiver.status
    }

    async fn serve(status: StatusCode) -> (Url, mpsc::UnboundedReceiver<Received>) {
        let (sender, received) = mpsc::unbounded_channel();
        let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .await
            .unwrap();
        let address = listener.local_addr().unwrap();
        let router = Router::new()
            .route(HOOK, post(receive))
            .with_state(Receiver {
                status,
                received: sender,
            });
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        let url = Url::parse(&format!("http://{address}{HOOK}")).unwrap();
        (url, received)
    }

    fn sink(url: Url, allow_http: bool) -> WebhookSink {
        WebhookSink::new(WebhookConfig {
            url,
            secret: WebhookSecret::try_from(SECRET.to_owned()).unwrap(),
            delivery: WebhookDeliveryConfig {
                allow_http,
                ..WebhookDeliveryConfig::default()
            },
        })
        .unwrap()
    }

    fn login() -> Event {
        let realm = TenantContext::new(TenantId::generate()).realm(RealmId::generate());
        Event::Login(LoginEvent::new(
            EventId::generate(),
            realm,
            EventKind::Login,
            Timestamp::now(),
        ))
    }

    fn header<'a>(headers: &'a HeaderMap, name: &HeaderName) -> &'a str {
        headers[name].to_str().unwrap()
    }

    fn kind(delivered: Result<(), SinkError>) -> Option<SinkErrorKind> {
        delivered.err().map(|err| err.kind())
    }

    #[tokio::test]
    async fn events_are_posted_signed_as_standard_webhooks() {
        let (url, mut received) = serve(StatusCode::NO_CONTENT).await;
        let event = login();
        sink(url, true).deliver(&event).await.unwrap();

        let (headers, body) = received.recv().await.unwrap();
        let id = header(&headers, &header::ID);
        let timestamp = header(&headers, &header::TIMESTAMP);
        assert_eq!(id, event.id().to_string());
        let signed = [id, SIGNED_SEPARATOR, timestamp, SIGNED_SEPARATOR, &body].concat();
        let expected = [
            SIGNATURE_VERSION,
            &base64(&hmac_sha256(SECRET.as_bytes(), signed.as_bytes())),
        ]
        .concat();
        assert_eq!(header(&headers, &header::SIGNATURE), expected);
        let payload: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(payload["type"], LOGIN);
        assert_eq!(payload["event"]["id"], event.id().to_string());
    }

    #[tokio::test]
    async fn server_errors_may_pass_and_rejections_do_not() {
        let (url, _received) = serve(StatusCode::SERVICE_UNAVAILABLE).await;
        assert_eq!(
            kind(sink(url, true).deliver(&login()).await),
            Some(SinkErrorKind::Retryable)
        );
        let (url, _received) = serve(StatusCode::TOO_MANY_REQUESTS).await;
        assert_eq!(
            kind(sink(url, true).deliver(&login()).await),
            Some(SinkErrorKind::Retryable)
        );
        let (url, _received) = serve(StatusCode::BAD_REQUEST).await;
        assert_eq!(
            kind(sink(url, true).deliver(&login()).await),
            Some(SinkErrorKind::Permanent)
        );
    }

    #[tokio::test]
    async fn plain_http_needs_allowing() {
        let (url, mut received) = serve(StatusCode::OK).await;
        assert_eq!(
            kind(sink(url, false).deliver(&login()).await),
            Some(SinkErrorKind::Permanent)
        );
        assert!(received.try_recv().is_err());
    }
}
