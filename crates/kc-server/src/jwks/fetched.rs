use std::sync::Arc;
use std::time::{Duration, Instant};

use kc_crypto::JwkSet;
use kc_oidc::{OAuthResult, Reason};
use moka::Expiry;
use url::Url;

/// What the last attempt to fetch a JWK Set left: the keys in use, or that there are none.
pub(super) enum Outcome {
    Keys(JwkSet),
    Unavailable,
}

/// The outcome of an attempt at `at`, kept for `lifetime`.
pub(super) struct Fetched {
    outcome: Outcome,
    at: Instant,
    lifetime: Duration,
}

impl Fetched {
    pub(super) fn new(outcome: Outcome, lifetime: Duration) -> Self {
        Self {
            outcome,
            at: Instant::now(),
            lifetime,
        }
    }

    /// The keys of `self` after an attempt that failed now: they stay in use for the rest of
    /// their lifetime. `None` when `self` holds no keys.
    pub(super) fn retried(&self) -> Option<Self> {
        match &self.outcome {
            Outcome::Keys(set) => Some(Self::new(
                Outcome::Keys(set.clone()),
                self.lifetime.saturating_sub(self.at.elapsed()),
            )),
            Outcome::Unavailable => None,
        }
    }

    /// Whether the attempt was made less than `interval` ago.
    pub(super) fn is_within(&self, interval: Duration) -> bool {
        self.at.elapsed() < interval
    }

    pub(super) fn keys(&self) -> OAuthResult<JwkSet> {
        match &self.outcome {
            Outcome::Keys(set) => Ok(set.clone()),
            Outcome::Unavailable => Err(Reason::RemoteKeysUnavailable.into()),
        }
    }
}

/// Keeps every outcome for its own lifetime.
pub(super) struct OwnLifetime;

impl Expiry<Url, Arc<Fetched>> for OwnLifetime {
    fn expire_after_create(
        &self,
        _url: &Url,
        fetched: &Arc<Fetched>,
        _created_at: Instant,
    ) -> Option<Duration> {
        Some(fetched.lifetime)
    }

    fn expire_after_update(
        &self,
        _url: &Url,
        fetched: &Arc<Fetched>,
        _updated_at: Instant,
        _duration_until_expiry: Option<Duration>,
    ) -> Option<Duration> {
        Some(fetched.lifetime)
    }
}
