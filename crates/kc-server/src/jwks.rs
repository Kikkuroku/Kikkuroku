mod fetched;

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use kc_crypto::JwkSet;
use kc_net::Destinations;
use kc_oidc::client_auth::JwksResolver;
use kc_oidc::{OAuthResult, Reason};
use moka::future::Cache;
use moka::ops::compute::{CompResult, Op};
use url::Url;

use self::fetched::{Fetched, Outcome, OwnLifetime};
use crate::config::ClientJwksConfig;
use crate::outbound::{self, BodyError, HTTPS};

/// Fetches clients' JWK Sets over HTTPS without following redirects, within a time and size
/// limit, at the addresses `destinations` allow, and caches them.
///
/// One URL is fetched by one request at a time: callers asking meanwhile wait for its outcome.
/// A failed fetch is remembered for `min_refresh_interval` and answered without a request,
/// and a refresh refetches at most once per `min_refresh_interval`, whether the last attempt
/// succeeded or not. Keys in use outlive a failed refresh until their own lifetime ends.
#[derive(Clone)]
pub struct HttpJwks {
    http: reqwest::Client,
    config: ClientJwksConfig,
    destinations: Destinations,
    sets: Cache<Url, Arc<Fetched>>,
}

impl HttpJwks {
    pub fn new(config: ClientJwksConfig, destinations: Destinations) -> reqwest::Result<Self> {
        let http = outbound::confined(
            Duration::from_secs(config.timeout_secs.get()),
            &destinations,
        )?;
        let sets = Cache::builder()
            .max_capacity(config.cache_entries)
            .expire_after(OwnLifetime)
            .build();
        Ok(Self {
            http,
            config,
            destinations,
            sets,
        })
    }

    fn refresh_interval(&self) -> Duration {
        Duration::from_secs(self.config.min_refresh_interval_secs)
    }

    async fn fetch(&self, url: &Url) -> OAuthResult<JwkSet> {
        if (url.scheme() != HTTPS && !self.config.allow_http) || !self.destinations.allows_url(url)
        {
            return Err(Reason::RemoteKeysUnavailable.into());
        }
        let unavailable = |err: &dyn fmt::Display| {
            tracing::warn!(%url, error = %err, "fetching client keys failed");
            Reason::RemoteKeysUnavailable
        };
        let response = outbound::traced(self.http.get(url.clone()))
            .send()
            .await
            .and_then(reqwest::Response::error_for_status)
            .map_err(|err| unavailable(&err))?;
        let body = outbound::limited_body(response, self.config.max_bytes)
            .await
            .map_err(|err| match err {
                BodyError::Transport(err) => unavailable(&err),
                BodyError::TooLarge => Reason::RemoteKeysUnavailable,
            })?;
        Ok(serde_json::from_slice(&body).map_err(|err| unavailable(&err))?)
    }

    /// What an attempt to fetch `url` leaves, `known` being what the last one left.
    async fn attempt(&self, url: &Url, known: Option<&Fetched>) -> Fetched {
        match self.fetch(url).await {
            Ok(set) => Fetched::new(
                Outcome::Keys(set),
                Duration::from_secs(self.config.cache_ttl_secs),
            ),
            Err(_) => known
                .and_then(Fetched::retried)
                .unwrap_or_else(|| Fetched::new(Outcome::Unavailable, self.refresh_interval())),
        }
    }

    /// The keys of `url` as the cache has them, fetched first when it has nothing or, with
    /// `fresh_within`, nothing attempted that recently. Callers of one URL take turns, so those
    /// waiting for a fetch read its outcome.
    async fn settled(&self, url: &Url, fresh_within: Option<Duration>) -> OAuthResult<JwkSet> {
        let settled = self
            .sets
            .entry_by_ref(url)
            .and_compute_with(|known| async move {
                let known = known.map(moka::Entry::into_value);
                let usable = known.as_ref().is_some_and(|known| {
                    fresh_within.is_none_or(|interval| known.is_within(interval))
                });
                if usable {
                    Op::Nop
                } else {
                    Op::Put(Arc::new(self.attempt(url, known.as_deref()).await))
                }
            })
            .await;
        match settled {
            CompResult::Unchanged(entry)
            | CompResult::Inserted(entry)
            | CompResult::ReplacedWith(entry) => entry.into_value().keys(),
            CompResult::Removed(_) | CompResult::StillNone(_) => {
                Err(Reason::RemoteKeysUnavailable.into())
            }
        }
    }
}

#[async_trait]
impl JwksResolver for HttpJwks {
    async fn resolve(&self, url: &Url) -> OAuthResult<JwkSet> {
        self.settled(url, None).await
    }

    async fn refresh(&self, url: &Url) -> OAuthResult<JwkSet> {
        self.settled(url, Some(self.refresh_interval())).await
    }
}

impl fmt::Debug for HttpJwks {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpJwks")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests;
