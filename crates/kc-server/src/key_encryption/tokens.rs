//! OAuth 2.0 access tokens for requests to a key service, kept until two thirds of their life
//! passed.

use std::time::Duration;

use async_trait::async_trait;
use kc_model::{Secret, Timestamp};
use reqwest::StatusCode;
use reqwest::header::HeaderValue;
use serde::{Deserialize, Deserializer};
use tokio::sync::Mutex;
use tokio::time::Instant;

use super::answer::Answer;
use super::failure::Failure;

/// Tokens are renewed once this share of their life passed: two thirds.
const RENEWED_AFTER: (u32, u32) = (2, 3);

/// Where access tokens come from.
#[async_trait]
pub(super) trait TokenSource: Send + Sync {
    /// A new access token, as of `now`.
    async fn fetch(&self, now: Timestamp) -> Result<Token, Failure>;
}

/// An access token, and the seconds it lives.
#[derive(Deserialize)]
pub(super) struct Token {
    access_token: Secret,
    /// A number, or a string of one, as Azure's instance metadata service sends it.
    #[serde(deserialize_with = "seconds")]
    expires_in: u64,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Seconds {
    Number(u64),
    Text(String),
}

fn seconds<'de, D: Deserializer<'de>>(deserializer: D) -> Result<u64, D::Error> {
    match Seconds::deserialize(deserializer)? {
        Seconds::Number(seconds) => Ok(seconds),
        Seconds::Text(text) => text.parse().map_err(serde::de::Error::custom),
    }
}

/// `token` as an `Authorization` header that is never logged.
pub(super) fn bearer(token: &Secret) -> Result<HeaderValue, Failure> {
    HeaderValue::from_str(&format!("{BEARER} {}", token.expose()))
        .map(|mut value| {
            value.set_sensitive(true);
            value
        })
        .map_err(|_| Failure::Rejected(UNSENDABLE_TOKEN.to_owned()))
}

/// The token an answer of a token endpoint gives, or why it gives none: `refused` tells what an
/// error answer means.
pub(super) fn token(
    answer: &Answer,
    refused: fn(StatusCode, &[u8]) -> Failure,
) -> Result<Token, Failure> {
    if answer.status.is_success() {
        serde_json::from_slice(&answer.body)
            .map_err(|error| Failure::Rejected(format!("{UNREADABLE}: {error}")))
    } else {
        Err(refused(answer.status, &answer.body))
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
    pub(super) async fn token(&self, now: Timestamp) -> Result<Secret, Failure> {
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
    let after = Duration::from_secs(expires_in)
        .saturating_mul(part)
        .checked_div(whole)
        .unwrap_or(Duration::ZERO);
    now.checked_add(after).unwrap_or(now)
}

const UNREADABLE: &str = "the answer of the token endpoint is unreadable";
const UNSENDABLE_TOKEN: &str = "the access token holds characters a header cannot";
const BEARER: &str = "Bearer";

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU32, Ordering};

    use super::*;

    /// Gives tokens numbered by the fetches.
    struct Counting(AtomicU32);

    #[async_trait]
    impl TokenSource for Counting {
        async fn fetch(&self, _: Timestamp) -> Result<Token, Failure> {
            let fetched = self.0.fetch_add(1, Ordering::SeqCst);
            Ok(Token {
                access_token: Secret::new(format!("token-{fetched}")),
                expires_in: 3600,
            })
        }
    }

    #[test]
    fn access_tokens_go_out_as_headers_that_are_never_logged() {
        let header = bearer(&Secret::new("ya29.token")).ok().unwrap();
        assert!(header.is_sensitive());
        assert_eq!(header.to_str().ok(), Some("Bearer ya29.token"));
        assert!(bearer(&Secret::new("line\nbreak")).is_err());
    }

    #[test]
    fn lifetimes_are_numbers_or_strings_of_one() {
        let read = |json: &str| {
            serde_json::from_str::<Token>(json)
                .map(|token| token.expires_in)
                .ok()
        };
        assert_eq!(
            read(r#"{"access_token": "t", "expires_in": 3599}"#),
            Some(3599)
        );
        assert_eq!(
            read(r#"{"access_token": "t", "expires_in": "3599"}"#),
            Some(3599)
        );
        assert_eq!(read(r#"{"access_token": "t", "expires_in": "soon"}"#), None);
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
        let first = tokens.token(Timestamp::now()).await.ok().unwrap();
        assert_eq!(
            tokens.token(Timestamp::now()).await.ok(),
            Some(first.clone())
        );
        tokens.refused(&Secret::new("another")).await;
        assert_eq!(
            tokens.token(Timestamp::now()).await.ok(),
            Some(first.clone())
        );
        tokens.refused(&first).await;
        assert_eq!(
            tokens
                .token(Timestamp::now())
                .await
                .ok()
                .map(|token| token.expose().to_owned()),
            Some("token-1".to_owned())
        );
    }
}
