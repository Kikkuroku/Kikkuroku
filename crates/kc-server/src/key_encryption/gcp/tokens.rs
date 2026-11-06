//! Access tokens for requests to KMS, kept until two thirds of their life passed.

use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use kc_model::Secret;
use serde::Deserialize;
use tokio::sync::Mutex;
use tokio::time::Instant;

use super::failure::{self, Failure};
use super::vocabulary::RENEWED_AFTER;
use crate::key_encryption::answer::Answer;

/// Where access tokens come from.
#[async_trait]
pub(super) trait TokenSource: Send + Sync {
    /// A new access token, as of `now`.
    async fn fetch(&self, now: DateTime<Utc>) -> Result<Token, Failure>;
}

/// An access token, and the seconds it lives.
#[derive(Deserialize)]
pub(super) struct Token {
    access_token: Secret,
    expires_in: u64,
}

/// The token an answer of a token endpoint gives, or why it gives none.
pub(super) fn token(answer: &Answer) -> Result<Token, Failure> {
    if answer.status.is_success() {
        serde_json::from_slice(&answer.body)
            .map_err(|error| Failure::Rejected(format!("{UNREADABLE}: {error}")))
    } else {
        Err(failure::of(answer.status, &answer.body))
    }
}

/// The tokens of `source`, each kept until two thirds of its life passed or KMS refuses it.
pub(super) struct Tokens {
    source: Box<dyn TokenSource>,
    session: Mutex<Option<Session>>,
}

struct Session {
    token: Secret,
    renew_at: Instant,
}

impl Tokens {
    pub(super) fn new(source: Box<dyn TokenSource>) -> Self {
        Self {
            source,
            session: Mutex::new(None),
        }
    }

    /// The token for the next request, as of `now`.
    pub(super) async fn token(&self, now: DateTime<Utc>) -> Result<Secret, Failure> {
        let mut session = self.session.lock().await;
        let current = session
            .as_ref()
            .filter(|session| Instant::now() < session.renew_at)
            .map(|session| session.token.clone());
        if let Some(token) = current {
            return Ok(token);
        }
        let fresh = self.source.fetch(now).await?;
        let token = fresh.access_token.clone();
        *session = Some(Session {
            token: fresh.access_token,
            renew_at: renewal_at(fresh.expires_in, Instant::now()),
        });
        Ok(token)
    }

    /// KMS refused `token`: forgets it, so the next request gets another.
    pub(super) async fn refused(&self, token: &Secret) {
        let mut session = self.session.lock().await;
        if session
            .as_ref()
            .is_some_and(|session| &session.token == token)
        {
            *session = None;
        }
    }
}

/// When a token living `expires_in` seconds from `now` is renewed.
fn renewal_at(expires_in: u64, now: Instant) -> Instant {
    let (part, whole) = RENEWED_AFTER;
    let after = Duration::from_secs(expires_in).saturating_mul(part) / whole;
    now.checked_add(after).unwrap_or(now)
}

const UNREADABLE: &str = "the answer of the token endpoint is unreadable";

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU32, Ordering};

    use super::*;

    /// Gives tokens numbered by the fetches.
    struct Counting(AtomicU32);

    #[async_trait]
    impl TokenSource for Counting {
        async fn fetch(&self, _: DateTime<Utc>) -> Result<Token, Failure> {
            let fetched = self.0.fetch_add(1, Ordering::SeqCst);
            Ok(Token {
                access_token: Secret::new(format!("token-{fetched}")),
                expires_in: 3600,
            })
        }
    }

    #[test]
    fn tokens_are_renewed_after_two_thirds_of_their_life() {
        let now = Instant::now();
        assert_eq!(renewal_at(3600, now), now + Duration::from_secs(2400));
        assert_eq!(renewal_at(0, now), now);
    }

    #[tokio::test]
    async fn tokens_are_kept_until_refused() {
        let tokens = Tokens::new(Box::new(Counting(AtomicU32::new(0))));
        let first = tokens.token(Utc::now()).await.ok().unwrap();
        assert_eq!(tokens.token(Utc::now()).await.ok(), Some(first.clone()));
        tokens.refused(&Secret::new("another")).await;
        assert_eq!(tokens.token(Utc::now()).await.ok(), Some(first.clone()));
        tokens.refused(&first).await;
        assert_eq!(
            tokens
                .token(Utc::now())
                .await
                .ok()
                .map(|token| token.expose().to_owned()),
            Some("token-1".to_owned())
        );
    }
}
