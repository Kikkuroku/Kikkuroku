use std::collections::BTreeSet;
use std::fmt;

use kc_model::{UserId, UserSessionId};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use super::codec::TokenClaims;
use crate::claims::Claims;
use crate::vocabulary::{logout_event, token_type};

/// A logout token (OpenID Connect Back-Channel Logout 1.0 section 2.4); it never carries a
/// `nonce`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogoutToken {
    pub iss: String,
    #[serde(with = "super::audience")]
    pub aud: BTreeSet<String>,
    pub iat: i64,
    pub exp: i64,
    pub jti: String,
    pub sub: UserId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sid: Option<UserSessionId>,
    pub events: LogoutEvents,
}

impl TokenClaims for LogoutToken {
    const TYPE: &'static str = token_type::LOGOUT;
}

/// The `events` claim: always the back-channel logout event, and the request to revoke
/// offline access when the client asked for it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(into = "Claims", try_from = "Claims")]
pub struct LogoutEvents {
    pub revoke_offline_access: bool,
}

impl From<LogoutEvents> for Claims {
    fn from(events: LogoutEvents) -> Self {
        [(
            logout_event::BACKCHANNEL_LOGOUT.to_owned(),
            Value::Object(Map::new()),
        )]
        .into_iter()
        .chain(events.revoke_offline_access.then(|| {
            (
                logout_event::REVOKE_OFFLINE_ACCESS.to_owned(),
                Value::Bool(true),
            )
        }))
        .collect()
    }
}

impl TryFrom<Claims> for LogoutEvents {
    type Error = MissingLogoutEvent;

    fn try_from(events: Claims) -> Result<Self, Self::Error> {
        events
            .get(logout_event::BACKCHANNEL_LOGOUT)
            .filter(|event| event.is_object())
            .map(|_| Self {
                revoke_offline_access: events
                    .get(logout_event::REVOKE_OFFLINE_ACCESS)
                    .and_then(Value::as_bool)
                    .unwrap_or_default(),
            })
            .ok_or(MissingLogoutEvent)
    }
}

/// The `events` claim lacks the back-channel logout event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MissingLogoutEvent;

impl fmt::Display for MissingLogoutEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the events claim lacks the back-channel logout event")
    }
}

#[cfg(test)]
mod tests {
    use kc_model::vocabulary::claim;
    use serde_json::json;

    use super::*;

    fn token(revoke_offline_access: bool) -> LogoutToken {
        LogoutToken {
            iss: "https://idp.example/realms/main".to_owned(),
            aud: BTreeSet::from(["app".to_owned()]),
            iat: 1_700_000_000,
            exp: 1_700_000_120,
            jti: "j".to_owned(),
            sub: UserId::generate(),
            sid: None,
            events: LogoutEvents {
                revoke_offline_access,
            },
        }
    }

    #[test]
    fn events_always_carry_the_backchannel_logout_event() {
        let json = serde_json::to_value(token(false)).unwrap();
        assert_eq!(
            json["events"],
            json!({ logout_event::BACKCHANNEL_LOGOUT: {} })
        );
        assert_eq!(json[claim::AUDIENCE], json!("app"));
        assert!(json.get(claim::NONCE).is_none());
        assert!(json.get(claim::SESSION_ID).is_none());

        let revoking = token(true);
        let json = serde_json::to_value(&revoking).unwrap();
        assert_eq!(
            json["events"][logout_event::REVOKE_OFFLINE_ACCESS],
            json!(true)
        );
        assert_eq!(
            serde_json::from_value::<LogoutToken>(json).unwrap(),
            revoking
        );
    }

    #[test]
    fn tokens_without_the_logout_event_are_rejected() {
        let json = serde_json::to_value(token(false)).unwrap();
        let without_event = json
            .as_object()
            .unwrap()
            .clone()
            .into_iter()
            .map(|(name, value)| {
                if name == "events" {
                    (name, json!({}))
                } else {
                    (name, value)
                }
            })
            .collect::<Claims>();
        assert!(serde_json::from_value::<LogoutToken>(Value::Object(without_event)).is_err());
    }
}
