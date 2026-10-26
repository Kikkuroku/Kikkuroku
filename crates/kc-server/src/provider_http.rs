use std::fmt;
use std::time::Duration;

use async_trait::async_trait;
use futures::TryStreamExt;
use kc_broker::{BrokerError, BrokerResult, HttpClient, HttpRequest, HttpResponse};
use reqwest::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE};
use reqwest::redirect::Policy;
use url::form_urlencoded::Serializer;

use crate::config::BrokeringConfig;
use crate::outbound;

const HTTPS: &str = "https";
const JSON: &str = "application/json";
const FORM: &str = "application/x-www-form-urlencoded";
const USER_AGENT: &str = concat!(env!("CARGO_PKG_NAME"), "/", env!("CARGO_PKG_VERSION"));

/// Talks to identity providers over HTTPS without following redirects, within a time and size
/// limit.
#[derive(Clone)]
pub struct ProviderHttp {
    http: reqwest::Client,
    config: BrokeringConfig,
}

impl ProviderHttp {
    pub fn new(config: BrokeringConfig) -> reqwest::Result<Self> {
        let http = reqwest::Client::builder()
            .redirect(Policy::none())
            .timeout(Duration::from_secs(config.timeout_secs))
            .user_agent(USER_AGENT)
            .build()?;
        Ok(Self { http, config })
    }
}

#[async_trait]
impl HttpClient for ProviderHttp {
    async fn send(&self, request: HttpRequest) -> BrokerResult<HttpResponse> {
        let url = request.url().clone();
        if url.scheme() != HTTPS && !self.config.allow_http {
            return Err(BrokerError::unavailable(format!("{url} is not HTTPS")));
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
                    .header(CONTENT_TYPE, FORM)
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
            .header(ACCEPT, JSON)
            .send()
            .await
            .map_err(|err| unavailable(&err))?;
        let status = response.status().as_u16();
        let limit = self.config.max_bytes;
        let body = response
            .bytes_stream()
            .map_err(|err| unavailable(&err))
            .try_fold(Vec::new(), |body, chunk| async move {
                let body = [body, chunk.to_vec()].concat();
                if body.len() > limit {
                    Err(BrokerError::unavailable("the answer is too large"))
                } else {
                    Ok(body)
                }
            })
            .await?;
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
