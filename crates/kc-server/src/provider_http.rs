use std::fmt;
use std::time::Duration;

use async_trait::async_trait;
use kc_broker::{BrokerError, BrokerResult, HttpClient, HttpRequest, HttpResponse};
use kc_media::MediaType;
use kc_net::Destinations;
use reqwest::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE};
use url::form_urlencoded::Serializer;

use crate::config::BrokeringConfig;
use crate::outbound::{self, BodyError, HTTPS};

/// Talks to identity providers over HTTPS without following redirects, within a time and size
/// limit, at the addresses `destinations` allow.
#[derive(Clone)]
pub struct ProviderHttp {
    http: reqwest::Client,
    config: BrokeringConfig,
    destinations: Destinations,
}

impl ProviderHttp {
    pub fn new(config: BrokeringConfig, destinations: Destinations) -> reqwest::Result<Self> {
        let http = outbound::confined(
            Duration::from_secs(config.timeout_secs.get()),
            &destinations,
        )?;
        Ok(Self {
            http,
            config,
            destinations,
        })
    }
}

#[async_trait]
impl HttpClient for ProviderHttp {
    async fn send(&self, request: HttpRequest) -> BrokerResult<HttpResponse> {
        let url = request.url().clone();
        if url.scheme() != HTTPS && !self.config.allow_http {
            return Err(BrokerError::unavailable(format!("{url} is not HTTPS")));
        }
        if !self.destinations.allows_url(&url) {
            return Err(BrokerError::unavailable(format!(
                "{url} is not an address the server may reach"
            )));
        }
        let (builder, authorization) = match request {
            HttpRequest::Get { url, authorization } => (self.http.get(url), authorization),
            HttpRequest::PostForm {
                url,
                authorization,
                form,
            } => (
                self.http
                    .post(url)
                    .header(CONTENT_TYPE, MediaType::FormUrlEncoded.as_str())
                    .body(Serializer::new(String::new()).extend_pairs(form).finish()),
                authorization,
            ),
        };
        let builder = match authorization {
            Some(value) => builder.header(AUTHORIZATION, value.expose()),
            None => builder,
        };
        let unavailable = |err: &dyn fmt::Display| {
            tracing::warn!(%url, error = %err, "identity provider request failed");
            BrokerError::unavailable(err.to_string())
        };
        let response = outbound::traced(builder)
            .header(ACCEPT, MediaType::Json.as_str())
            .send()
            .await
            .map_err(|err| unavailable(&err))?;
        let status = response.status().as_u16();
        let body = outbound::limited_body(response, self.config.max_bytes)
            .await
            .map_err(|err| match err {
                BodyError::Transport(err) => unavailable(&err),
                BodyError::TooLarge => BrokerError::unavailable("the answer is too large"),
            })?;
        Ok(HttpResponse { status, body })
    }
}

impl fmt::Debug for ProviderHttp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProviderHttp")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}
