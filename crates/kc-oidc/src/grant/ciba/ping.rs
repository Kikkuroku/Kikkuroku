use std::fmt;

use async_trait::async_trait;
use kc_model::REDACTED;
use serde::{Deserialize, Serialize};
use url::Url;

use crate::error::{OAuthResult, Reason};
use crate::logout::BackchannelOutcome;
use crate::vocabulary::ciba;

/// Tells a client in the ping mode that its request was decided (CIBA section 10.2).
#[async_trait]
pub trait ClientNotifier: Send + Sync {
    async fn ping(&self, ping: &Ping) -> BackchannelOutcome;
}

/// For deployments without outbound HTTP: no client is told.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoClientNotifier;

#[async_trait]
impl ClientNotifier for NoClientNotifier {
    async fn ping(&self, _: &Ping) -> BackchannelOutcome {
        BackchannelOutcome::Unreachable
    }
}

/// The notification of a decided request: posted to `endpoint` with the client's `token` as
/// bearer token, naming the request by its `auth_req_id`. `Debug` leaves out the endpoint's
/// path and the request.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ping {
    pub endpoint: Url,
    pub token: NotificationToken,
    pub auth_req_id: String,
}

impl fmt::Debug for Ping {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ping")
            .field("endpoint", &self.endpoint.origin().ascii_serialization())
            .field("token", &self.token)
            .field("auth_req_id", &REDACTED)
            .finish()
    }
}

/// A `client_notification_token` (CIBA section 7.1): a bearer token (RFC 6750 `b64token`) of
/// at most [`ciba::NOTIFICATION_TOKEN_MAX_CHARS`] characters. `Debug` redacts it.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct NotificationToken(String);

impl NotificationToken {
    pub fn parse(raw: &str) -> OAuthResult<Self> {
        let allowed =
            |c: char| c.is_ascii_alphanumeric() || ciba::NOTIFICATION_TOKEN_SYMBOLS.contains(&c);
        let unpadded = raw.trim_end_matches(ciba::NOTIFICATION_TOKEN_PADDING);
        let valid = !unpadded.is_empty()
            && raw.len() <= ciba::NOTIFICATION_TOKEN_MAX_CHARS
            && unpadded.chars().all(allowed);
        if valid {
            Ok(Self(raw.to_owned()))
        } else {
            Err(Reason::InvalidNotificationToken.into())
        }
    }

    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for NotificationToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "NotificationToken({REDACTED})")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const UUID: &str = "8d67dc78-7faa-4d41-aabd-67707b374255";
    const PADDED: &str = "dG9rZW4+Lw==";
    const REFUSED: [&str; 5] = ["", "==", "with space", "a=b", "zażółć"];
    const LETTER: &str = "a";

    #[test]
    fn notification_tokens_are_bearer_tokens() {
        for accepted in [UUID, PADDED] {
            assert_eq!(
                NotificationToken::parse(accepted).unwrap().expose(),
                accepted
            );
        }
        for refused in REFUSED {
            assert!(NotificationToken::parse(refused).is_err(), "{refused:?}");
        }
        let longest = LETTER.repeat(ciba::NOTIFICATION_TOKEN_MAX_CHARS);
        assert!(NotificationToken::parse(&longest).is_ok());
        assert!(NotificationToken::parse(&[longest.as_str(), LETTER].concat()).is_err());
    }

    #[test]
    fn debug_output_leaves_out_tokens_and_requests() {
        let ping = Ping {
            endpoint: Url::parse("https://bank.example/notify?secret=1").unwrap(),
            token: NotificationToken::parse(UUID).unwrap(),
            auth_req_id: UUID.to_owned(),
        };
        let printed = format!("{ping:?}");
        assert!(!printed.contains(UUID), "{printed}");
        assert!(!printed.contains("secret"), "{printed}");
    }
}
