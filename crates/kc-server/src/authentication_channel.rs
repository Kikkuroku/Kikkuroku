//! The authentication channel of backchannel authentication (CIBA) over HTTP.

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use kc_oidc::grant::ciba::{
    AuthenticationChannel, BindingMessage, ChannelDelivery, ChannelRequest, Consent,
};
use reqwest::StatusCode;
use serde::Serialize;

use crate::config::AuthenticationChannelConfig;
use crate::outbound::{self, HTTPS};

/// Posts every backchannel authentication request as JSON to the configured URL, the callback
/// token as bearer token, without following redirects and within a timeout. A 2xx answer
/// delivers the request. Logs leave out the token.
#[derive(Clone)]
pub struct HttpAuthenticationChannel {
    http: reqwest::Client,
    config: Arc<AuthenticationChannelConfig>,
}

impl HttpAuthenticationChannel {
    pub fn new(config: AuthenticationChannelConfig) -> reqwest::Result<Self> {
        outbound::client(Duration::from_secs(config.timeout_secs.get())).map(|http| Self {
            http,
            config: Arc::new(config),
        })
    }
}

/// What the authentication device is told.
#[derive(Serialize)]
struct ChannelBody<'a> {
    login_hint: &'a str,
    client_id: &'a str,
    scope: &'a str,
    is_consent_required: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    binding_message: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    acr_values: Option<&'a str>,
    expires_in: u64,
    callback_uri: &'a str,
}

impl<'a> From<&'a ChannelRequest> for ChannelBody<'a> {
    fn from(request: &'a ChannelRequest) -> Self {
        Self {
            login_hint: request.login_hint.as_str(),
            client_id: request.client_id.as_str(),
            scope: &request.scope,
            is_consent_required: request.consent == Consent::Required,
            binding_message: request.binding_message.as_ref().map(BindingMessage::as_str),
            acr_values: request.acr_values.as_deref(),
            expires_in: request.expires_in.as_secs(),
            callback_uri: &request.callback_uri,
        }
    }
}

#[async_trait]
impl AuthenticationChannel for HttpAuthenticationChannel {
    async fn request_authentication(&self, request: &ChannelRequest) -> ChannelDelivery {
        let url = &self.config.url;
        if url.scheme() != HTTPS && !self.config.allow_http {
            tracing::warn!(
                host = url.host_str(),
                "the authentication channel URL is not https"
            );
            return ChannelDelivery::Unreachable;
        }
        outbound::traced(self.http.post(url.clone()))
            .bearer_auth(request.token.expose())
            .json(&ChannelBody::from(request))
            .send()
            .await
            .map_or_else(
                |err| {
                    tracing::warn!(
                        host = url.host_str(),
                        error = %err.without_url(),
                        "the authentication channel cannot be reached"
                    );
                    ChannelDelivery::Unreachable
                },
                |response| delivery(response.status()),
            )
    }
}

fn delivery(status: StatusCode) -> ChannelDelivery {
    if status.is_success() {
        ChannelDelivery::Delivered
    } else {
        tracing::warn!(
            status = status.as_u16(),
            "the authentication channel refused a request"
        );
        ChannelDelivery::Refused
    }
}

impl fmt::Debug for HttpAuthenticationChannel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpAuthenticationChannel")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, SocketAddr};
    use std::num::NonZeroU64;

    use axum::Router;
    use axum::extract::State;
    use axum::http::header::AUTHORIZATION;
    use axum::http::{HeaderMap, StatusCode as Status};
    use axum::routing::post;
    use kc_model::Secret;
    use serde_json::{Value, json};
    use tokio::net::TcpListener;
    use tokio::sync::mpsc;
    use url::Url;

    use super::*;

    const CHANNEL: &str = "/channel";
    const CALLBACK: &str =
        "https://auth.example/realms/main/protocol/openid-connect/ext/ciba/auth/callback";
    const TOKEN: &str = "callback-token";
    const BEARER: &str = "Bearer callback-token";
    const USER: &str = "jane";
    const CLIENT: &str = "bank";
    const SCOPE: &str = "openid profile";
    const MESSAGE: &str = "W4SCT";
    const EXPIRES_IN_SECS: u64 = 120;
    const TIMEOUT_SECS: NonZeroU64 = NonZeroU64::new(5).expect("five seconds are not zero");

    /// What the channel got: the `Authorization` header and the body.
    type Received = (Option<String>, Value);

    #[derive(Clone)]
    struct Receiver {
        status: Status,
        received: mpsc::UnboundedSender<Received>,
    }

    async fn answer(State(receiver): State<Receiver>, headers: HeaderMap, body: String) -> Status {
        let authorization = headers
            .get(AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        receiver
            .received
            .send((authorization, serde_json::from_str(&body).unwrap()))
            .unwrap();
        receiver.status
    }

    async fn serve(status: Status) -> (Url, mpsc::UnboundedReceiver<Received>) {
        let (received, receiving) = mpsc::unbounded_channel();
        let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .await
            .unwrap();
        let address = listener.local_addr().unwrap();
        let router = Router::new()
            .route(CHANNEL, post(answer))
            .with_state(Receiver { status, received });
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        let url = Url::parse(&format!("http://{address}{CHANNEL}")).unwrap();
        (url, receiving)
    }

    fn channel(url: Url, allow_http: bool) -> HttpAuthenticationChannel {
        HttpAuthenticationChannel::new(AuthenticationChannelConfig {
            url,
            allow_http,
            timeout_secs: TIMEOUT_SECS,
        })
        .unwrap()
    }

    fn request() -> ChannelRequest {
        ChannelRequest {
            callback_uri: CALLBACK.to_owned(),
            token: Secret::new(TOKEN),
            login_hint: USER.parse().unwrap(),
            client_id: CLIENT.parse().unwrap(),
            scope: SCOPE.to_owned(),
            consent: Consent::Required,
            binding_message: Some(BindingMessage::parse(MESSAGE).unwrap()),
            acr_values: None,
            expires_in: Duration::from_secs(EXPIRES_IN_SECS),
        }
    }

    #[tokio::test]
    async fn requests_are_posted_with_the_callback_token_as_bearer_token() {
        let (url, mut received) = serve(Status::CREATED).await;
        let delivery = channel(url, true).request_authentication(&request()).await;
        assert_eq!(delivery, ChannelDelivery::Delivered);
        let (authorization, body) = received.recv().await.unwrap();
        assert_eq!(authorization.as_deref(), Some(BEARER));
        assert_eq!(
            body,
            json!({
                "login_hint": USER,
                "client_id": CLIENT,
                "scope": SCOPE,
                "is_consent_required": true,
                "binding_message": MESSAGE,
                "expires_in": EXPIRES_IN_SECS,
                "callback_uri": CALLBACK,
            })
        );
    }

    #[tokio::test]
    async fn refusals_and_plain_http_do_not_deliver() {
        let (url, _received) = serve(Status::BAD_REQUEST).await;
        assert_eq!(
            channel(url.clone(), true)
                .request_authentication(&request())
                .await,
            ChannelDelivery::Refused
        );
        let (url, mut received) = serve(Status::CREATED).await;
        assert_eq!(
            channel(url, false).request_authentication(&request()).await,
            ChannelDelivery::Unreachable
        );
        assert!(received.try_recv().is_err());
    }
}
