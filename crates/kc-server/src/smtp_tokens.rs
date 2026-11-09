use std::fmt;
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use kc_email::{EmailError, EmailErrorKind, EmailResult, Renewal, SmtpTokens};
use kc_media::MediaType;
use kc_model::Secret;
use kc_model::realm::SmtpTokenGrant;
use kc_model::vocabulary::grant_type;
use kc_net::Destinations;
use kc_oidc::vocabulary::param;
use moka::Expiry;
use moka::sync::Cache;
use reqwest::StatusCode;
use reqwest::header::{ACCEPT, CONTENT_TYPE};
use serde::Deserialize;
use url::form_urlencoded::Serializer;

use crate::config::SmtpTokensConfig;
use crate::outbound::{self, BodyError, HTTPS};

/// How long a token without `expires_in` is used.
const UNSTATED_LIFETIME: Duration = Duration::from_secs(60);

/// How long before it expires a token is renewed.
const RENEWAL_MARGIN: Duration = Duration::from_secs(30);

/// Obtains SMTP access tokens with the client credentials grant over HTTPS, at the addresses
/// `destinations` allow, without following redirects, within a time and size limit, and keeps
/// each until shortly before it expires.
#[derive(Clone)]
pub struct HttpSmtpTokens {
    http: reqwest::Client,
    config: SmtpTokensConfig,
    destinations: Destinations,
    tokens: Cache<SmtpTokenGrant, Arc<Issued>>,
}

/// A token and how long it may be used.
struct Issued {
    token: Secret,
    usable_for: Duration,
}

/// The parts of a token response (RFC 6749 section 5.1) the server uses.
#[derive(Deserialize)]
struct TokenAnswer {
    access_token: Secret,
    expires_in: Option<u64>,
}

/// Entries expire when their token is due for renewal.
struct UntilRenewal;

impl Expiry<SmtpTokenGrant, Arc<Issued>> for UntilRenewal {
    fn expire_after_create(
        &self,
        _: &SmtpTokenGrant,
        issued: &Arc<Issued>,
        _: Instant,
    ) -> Option<Duration> {
        Some(issued.usable_for)
    }

    fn expire_after_update(
        &self,
        _: &SmtpTokenGrant,
        issued: &Arc<Issued>,
        _: Instant,
        _: Option<Duration>,
    ) -> Option<Duration> {
        Some(issued.usable_for)
    }
}

impl HttpSmtpTokens {
    pub fn new(config: SmtpTokensConfig, destinations: Destinations) -> reqwest::Result<Self> {
        let http = outbound::confined(
            Duration::from_secs(config.timeout_secs.get()),
            &destinations,
        )?;
        let tokens = Cache::builder()
            .max_capacity(config.cache_entries)
            .expire_after(UntilRenewal)
            .build();
        Ok(Self {
            http,
            config,
            destinations,
            tokens,
        })
    }

    async fn fetch(&self, grant: &SmtpTokenGrant) -> EmailResult<Issued> {
        let url = &grant.token_url;
        if url.scheme() != HTTPS && !self.config.allow_http {
            return Err(EmailError::new(EmailErrorKind::Configuration, NOT_HTTPS));
        }
        if !self.destinations.allows_url(url) {
            return Err(EmailError::new(
                EmailErrorKind::Configuration,
                NOT_REACHABLE,
            ));
        }
        let response = outbound::traced(self.http.post(url.clone()))
            .header(ACCEPT, MediaType::Json.as_str())
            .header(CONTENT_TYPE, MediaType::FormUrlEncoded.as_str())
            .body(form(grant))
            .send()
            .await
            .map_err(unreachable)?;
        let status = response.status();
        let body = outbound::limited_body(response, self.config.max_bytes)
            .await
            .map_err(|err| match err {
                BodyError::Transport(err) => unreachable(err),
                BodyError::TooLarge => EmailError::new(EmailErrorKind::Protocol, TOO_LARGE),
            })?;
        if !status.is_success() {
            tracing::warn!(%url, %status, "the SMTP token endpoint refused");
            return Err(EmailError::new(refusal(status), status.to_string()));
        }
        let answer: TokenAnswer = serde_json::from_slice(&body)
            .map_err(|err| EmailError::new(EmailErrorKind::Protocol, err))?;
        let lifetime = answer
            .expires_in
            .map_or(UNSTATED_LIFETIME, Duration::from_secs);
        Ok(Issued {
            token: answer.access_token,
            usable_for: lifetime.saturating_sub(RENEWAL_MARGIN),
        })
    }
}

#[async_trait]
impl SmtpTokens for HttpSmtpTokens {
    async fn token(&self, grant: &SmtpTokenGrant, renewal: Renewal) -> EmailResult<Secret> {
        let cached = match renewal {
            Renewal::Cached => self.tokens.get(grant),
            Renewal::Fresh => None,
        };
        if let Some(issued) = cached {
            return Ok(issued.token.clone());
        }
        let issued = Arc::new(self.fetch(grant).await?);
        if !issued.usable_for.is_zero() {
            self.tokens.insert(grant.clone(), Arc::clone(&issued));
        }
        Ok(issued.token.clone())
    }
}

impl fmt::Debug for HttpSmtpTokens {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpSmtpTokens")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

const NOT_HTTPS: &str = "the SMTP token URL is not HTTPS";
const NOT_REACHABLE: &str = "the SMTP token URL is not an address the server may reach";
const TOO_LARGE: &str = "the token response is too large";

/// The client credentials grant's request body, with the client's secret in it.
fn form(grant: &SmtpTokenGrant) -> String {
    let required = [
        (param::GRANT_TYPE, grant_type::CLIENT_CREDENTIALS),
        (param::CLIENT_ID, grant.client_id.as_str()),
        (param::CLIENT_SECRET, grant.client_secret.expose()),
    ];
    let scope = grant.scope.as_deref().map(|scope| (param::SCOPE, scope));
    Serializer::new(String::new())
        .extend_pairs(required.into_iter().chain(scope))
        .finish()
}

/// Client errors refuse the grant's credentials; anything else may pass later.
fn refusal(status: StatusCode) -> EmailErrorKind {
    if status.is_client_error() {
        EmailErrorKind::Unauthenticated
    } else {
        EmailErrorKind::Unavailable
    }
}

fn unreachable(err: reqwest::Error) -> EmailError {
    let kind = if err.is_timeout() {
        EmailErrorKind::Timeout
    } else {
        EmailErrorKind::Unavailable
    };
    EmailError::new(kind, err.without_url())
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, SocketAddr};
    use std::sync::Mutex;

    use axum::Router;
    use axum::extract::State;
    use axum::http::StatusCode as Status;
    use axum::routing::post;
    use serde_json::json;
    use tokio::net::TcpListener;
    use url::Url;

    use super::*;

    const TOKEN_PATH: &str = "/token";
    const CLIENT: &str = "mailer";
    const SECRET: &str = "s3cret";
    const SCOPE: &str = "https://outlook.office365.com/.default";
    const TOKEN: &str = "ya29.token";
    /// Fewer bytes than any token response.
    const SMALL: usize = 8;

    /// Answers every request with one status and body and records the request bodies.
    #[derive(Clone)]
    struct Endpoint {
        status: Status,
        body: String,
        requests: Arc<Mutex<Vec<String>>>,
    }

    async fn answer(State(endpoint): State<Endpoint>, body: String) -> (Status, String) {
        endpoint.requests.lock().unwrap().push(body);
        (endpoint.status, endpoint.body.clone())
    }

    async fn serve(status: Status, body: String) -> (SmtpTokenGrant, Endpoint) {
        let endpoint = Endpoint {
            status,
            body,
            requests: Arc::default(),
        };
        let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .await
            .unwrap();
        let address = listener.local_addr().unwrap();
        let router = Router::new()
            .route(TOKEN_PATH, post(answer))
            .with_state(endpoint.clone());
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        let grant = SmtpTokenGrant {
            token_url: Url::parse(&format!("http://{address}{TOKEN_PATH}")).unwrap(),
            client_id: CLIENT.to_owned(),
            client_secret: Secret::new(SECRET),
            scope: Some(SCOPE.to_owned()),
        };
        (grant, endpoint)
    }

    fn issued(expires_in: u64) -> String {
        json!({"access_token": TOKEN, "token_type": "Bearer", "expires_in": expires_in}).to_string()
    }

    /// Tokens over plain HTTP, read up to `max_bytes`.
    fn tokens(max_bytes: usize) -> HttpSmtpTokens {
        HttpSmtpTokens::new(
            SmtpTokensConfig {
                allow_http: true,
                max_bytes,
                ..SmtpTokensConfig::default()
            },
            Destinations::new(["127.0.0.0/8".parse().unwrap()]),
        )
        .unwrap()
    }

    impl Endpoint {
        fn requests(&self) -> Vec<String> {
            self.requests.lock().unwrap().clone()
        }
    }

    #[tokio::test]
    async fn tokens_come_from_the_client_credentials_grant_and_are_kept() {
        let (grant, endpoint) = serve(Status::OK, issued(3600)).await;
        let tokens = tokens(SmtpTokensConfig::default().max_bytes);

        let first = tokens.token(&grant, Renewal::Cached).await.unwrap();
        let second = tokens.token(&grant, Renewal::Cached).await.unwrap();

        assert_eq!(first.expose(), TOKEN);
        assert_eq!(second.expose(), TOKEN);
        let requests = endpoint.requests();
        assert_eq!(requests.len(), 1);
        let form: Vec<(String, String)> = url::form_urlencoded::parse(requests[0].as_bytes())
            .into_owned()
            .collect();
        assert!(form.contains(&(
            param::GRANT_TYPE.to_owned(),
            grant_type::CLIENT_CREDENTIALS.to_owned()
        )));
        assert!(form.contains(&(param::CLIENT_ID.to_owned(), CLIENT.to_owned())));
        assert!(form.contains(&(param::CLIENT_SECRET.to_owned(), SECRET.to_owned())));
        assert!(form.contains(&(param::SCOPE.to_owned(), SCOPE.to_owned())));
    }

    #[tokio::test]
    async fn token_urls_outside_the_allowed_networks_are_not_requested() {
        let (grant, endpoint) = serve(Status::OK, issued(3600)).await;
        let public_only = HttpSmtpTokens::new(
            SmtpTokensConfig {
                allow_http: true,
                ..SmtpTokensConfig::default()
            },
            Destinations::default(),
        )
        .unwrap();
        let refused = public_only
            .token(&grant, Renewal::Cached)
            .await
            .unwrap_err();
        assert_eq!(refused.kind(), EmailErrorKind::Configuration);
        assert_eq!(endpoint.requests(), Vec::<String>::new());
    }

    #[tokio::test]
    async fn fresh_renewals_and_short_lived_tokens_skip_the_cache() {
        let (grant, endpoint) = serve(Status::OK, issued(3600)).await;
        let tokens = tokens(SmtpTokensConfig::default().max_bytes);
        tokens.token(&grant, Renewal::Cached).await.unwrap();
        tokens.token(&grant, Renewal::Fresh).await.unwrap();
        assert_eq!(endpoint.requests().len(), 2);

        let (grant, endpoint) = serve(Status::OK, issued(10)).await;
        tokens.token(&grant, Renewal::Cached).await.unwrap();
        tokens.token(&grant, Renewal::Cached).await.unwrap();
        assert_eq!(endpoint.requests().len(), 2);
    }

    #[tokio::test]
    async fn refused_clients_are_unauthenticated_and_server_errors_transient() {
        let tokens = tokens(SmtpTokensConfig::default().max_bytes);
        let (refused, _) = serve(
            Status::UNAUTHORIZED,
            json!({"error": "invalid_client"}).to_string(),
        )
        .await;
        let (failing, _) = serve(Status::SERVICE_UNAVAILABLE, String::new()).await;

        let refusal = tokens.token(&refused, Renewal::Cached).await.unwrap_err();
        let failure = tokens.token(&failing, Renewal::Cached).await.unwrap_err();

        assert_eq!(refusal.kind(), EmailErrorKind::Unauthenticated);
        assert!(!refusal.to_string().contains(SECRET));
        assert_eq!(failure.kind(), EmailErrorKind::Unavailable);
        assert!(failure.is_transient());
    }

    #[tokio::test]
    async fn plain_http_needs_to_be_allowed() {
        let (grant, endpoint) = serve(Status::OK, issued(3600)).await;
        let tokens = HttpSmtpTokens::new(
            SmtpTokensConfig::default(),
            Destinations::new(["127.0.0.0/8".parse().unwrap()]),
        )
        .unwrap();

        let err = tokens.token(&grant, Renewal::Cached).await.unwrap_err();

        assert_eq!(err.kind(), EmailErrorKind::Configuration);
        assert_eq!(endpoint.requests(), Vec::<String>::new());
    }

    #[tokio::test]
    async fn oversized_and_malformed_answers_are_protocol_errors() {
        let (oversized, _) = serve(Status::OK, issued(3600)).await;
        let (malformed, _) = serve(Status::OK, json!({"token_type": "Bearer"}).to_string()).await;
        let small = tokens(SMALL);

        let too_large = small.token(&oversized, Renewal::Cached).await.unwrap_err();
        let missing = tokens(SmtpTokensConfig::default().max_bytes)
            .token(&malformed, Renewal::Cached)
            .await
            .unwrap_err();

        assert_eq!(too_large.kind(), EmailErrorKind::Protocol);
        assert_eq!(missing.kind(), EmailErrorKind::Protocol);
    }
}
