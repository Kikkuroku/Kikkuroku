use std::fmt;
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use futures::TryStreamExt;
use kc_crypto::JwkSet;
use kc_oidc::client_auth::JwksResolver;
use kc_oidc::{OAuthResult, Reason};
use moka::sync::Cache;
use reqwest::redirect::Policy;
use url::Url;

use crate::config::ClientJwksConfig;

const HTTPS: &str = "https";
const USER_AGENT: &str = concat!(env!("CARGO_PKG_NAME"), "/", env!("CARGO_PKG_VERSION"));

/// Fetches clients' JWK Sets over HTTPS without following redirects, within a time and size
/// limit, and caches them. A refresh refetches at most once per `min_refresh_interval`.
#[derive(Clone)]
pub struct HttpJwks {
    http: reqwest::Client,
    config: ClientJwksConfig,
    sets: Cache<Url, Arc<Fetched>>,
}

struct Fetched {
    set: JwkSet,
    at: Instant,
}

impl HttpJwks {
    pub fn new(config: ClientJwksConfig) -> reqwest::Result<Self> {
        let http = reqwest::Client::builder()
            .redirect(Policy::none())
            .timeout(Duration::from_secs(config.timeout_secs))
            .user_agent(USER_AGENT)
            .build()?;
        let sets = Cache::builder()
            .max_capacity(config.cache_entries)
            .time_to_live(Duration::from_secs(config.cache_ttl_secs))
            .build();
        Ok(Self { http, config, sets })
    }

    async fn fetch(&self, url: &Url) -> OAuthResult<JwkSet> {
        if url.scheme() != HTTPS && !self.config.allow_http {
            return Err(Reason::RemoteKeysUnavailable.into());
        }
        let unavailable = |err: &dyn fmt::Display| {
            tracing::warn!(%url, error = %err, "fetching client keys failed");
            Reason::RemoteKeysUnavailable
        };
        let response = self
            .http
            .get(url.clone())
            .send()
            .await
            .and_then(reqwest::Response::error_for_status)
            .map_err(|err| unavailable(&err))?;
        let limit = self.config.max_bytes;
        let body = response
            .bytes_stream()
            .map_err(|err| unavailable(&err))
            .try_fold(Vec::new(), |body, chunk| async move {
                let body = [body, chunk.to_vec()].concat();
                if body.len() > limit {
                    Err(Reason::RemoteKeysUnavailable)
                } else {
                    Ok(body)
                }
            })
            .await?;
        let set: JwkSet = serde_json::from_slice(&body).map_err(|err| unavailable(&err))?;
        self.sets.insert(
            url.clone(),
            Arc::new(Fetched {
                set: set.clone(),
                at: Instant::now(),
            }),
        );
        Ok(set)
    }
}

#[async_trait]
impl JwksResolver for HttpJwks {
    async fn resolve(&self, url: &Url) -> OAuthResult<JwkSet> {
        match self.sets.get(url) {
            Some(fetched) => Ok(fetched.set.clone()),
            None => self.fetch(url).await,
        }
    }

    async fn refresh(&self, url: &Url) -> OAuthResult<JwkSet> {
        let interval = Duration::from_secs(self.config.min_refresh_interval_secs);
        match self
            .sets
            .get(url)
            .filter(|fetched| fetched.at.elapsed() < interval)
        {
            Some(recent) => Ok(recent.set.clone()),
            None => self.fetch(url).await,
        }
    }
}

impl fmt::Debug for HttpJwks {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpJwks")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}
