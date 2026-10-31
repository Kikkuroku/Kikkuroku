//! A provider's tokens as the realm keeps them for a user.

use chrono::TimeDelta;
use kc_model::{SaturatingTime, Secret, Timestamp};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::{BrokerError, BrokerResult};

/// The tokens a provider issued for a user, kept as `FederatedIdentity::token` when the
/// provider stores tokens. `Debug` redacts the tokens.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderTokens {
    pub access_token: Secret,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_type: Option<String>,
    /// When the access token expires, in seconds since the epoch; unknown without
    /// `expires_in`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<Secret>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id_token: Option<Secret>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
}

/// The members of a token response (RFC 6749 section 5.1) kept, as a provider sent them.
#[derive(Debug, Deserialize)]
pub(crate) struct IssuedTokens {
    pub(crate) access_token: Secret,
    #[serde(default)]
    pub(crate) token_type: Option<String>,
    /// A number, or a string of one from some providers.
    #[serde(default)]
    pub(crate) expires_in: Option<Value>,
    #[serde(default)]
    pub(crate) refresh_token: Option<Secret>,
    /// Only from OpenID Providers.
    #[serde(default)]
    pub(crate) id_token: Option<String>,
    #[serde(default)]
    pub(crate) scope: Option<String>,
}

impl IssuedTokens {
    /// The tokens as kept, issued at `now`.
    pub(crate) fn kept(&self, now: Timestamp) -> ProviderTokens {
        let lifetime = self.expires_in.as_ref().and_then(|value| {
            value
                .as_i64()
                .or_else(|| value.as_str().and_then(|text| text.parse().ok()))
        });
        ProviderTokens {
            access_token: self.access_token.clone(),
            token_type: self.token_type.clone(),
            expires_at: lifetime.map(|seconds| now.timestamp().saturating_add(seconds)),
            refresh_token: self.refresh_token.clone(),
            id_token: self.id_token.clone().map(Secret::new),
            scope: self.scope.clone(),
        }
    }
}

impl ProviderTokens {
    /// The tokens as `FederatedIdentity::token` keeps them: JSON.
    pub fn stored(&self) -> BrokerResult<Secret> {
        serde_json::to_string(self)
            .map(Secret::new)
            .map_err(BrokerError::internal)
    }

    /// The tokens `stored` keeps.
    pub fn from_stored(stored: &Secret) -> BrokerResult<Self> {
        serde_json::from_str(stored.expose()).map_err(BrokerError::internal)
    }

    /// Whether the access token is still valid `margin` after `now`; one without a known
    /// expiry is.
    pub(crate) fn valid_after(&self, now: Timestamp, margin: TimeDelta) -> bool {
        self.expires_at
            .is_none_or(|expires_at| expires_at > now.saturating_add(margin).timestamp())
    }

    /// The seconds from `now` until the access token expires.
    pub fn expires_in(&self, now: Timestamp) -> Option<i64> {
        self.expires_at
            .map(|expires_at| expires_at.saturating_sub(now.timestamp()).max(0))
    }

    /// These tokens as `refreshed` replaces them: the token type, refresh token and scope stay
    /// when the provider sent none, the ID token stays the login's.
    #[must_use]
    pub(crate) fn refreshed_by(self, refreshed: Self) -> Self {
        Self {
            token_type: refreshed.token_type.or(self.token_type),
            refresh_token: refreshed.refresh_token.or(self.refresh_token),
            id_token: self.id_token,
            scope: refreshed.scope.or(self.scope),
            ..refreshed
        }
    }
}

#[cfg(test)]
mod tests {
    use chrono::{TimeZone, Utc};
    use serde_json::json;

    use super::*;

    #[test]
    fn issued_tokens_are_kept_with_their_expiry() {
        let now = Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).single().unwrap();
        for expires_in in [json!(300), json!("300")] {
            let issued: IssuedTokens = serde_json::from_value(json!({
                "access_token": "at",
                "token_type": "Bearer",
                "expires_in": expires_in,
                "refresh_token": "rt",
                "scope": "openid email",
            }))
            .unwrap();
            let kept = issued.kept(now);
            assert_eq!(kept.expires_at, Some(now.timestamp() + 300));
            assert_eq!(kept.refresh_token, Some(Secret::new("rt")));
            assert_eq!(
                ProviderTokens::from_stored(&kept.stored().unwrap()).unwrap(),
                kept
            );
        }
        let shown = format!(
            "{:?}",
            ProviderTokens::from_stored(&Secret::new(r#"{"access_token":"at-Zq81"}"#)).unwrap()
        );
        assert!(!shown.contains("at-Zq81"), "{shown}");
    }

    #[test]
    fn refreshed_tokens_keep_what_the_provider_left_out() {
        let now = Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).single().unwrap();
        let login = ProviderTokens {
            access_token: Secret::new("at-1"),
            token_type: Some("Bearer".to_owned()),
            expires_at: Some(now.timestamp() + 5),
            refresh_token: Some(Secret::new("rt-1")),
            id_token: Some(Secret::new("id-1")),
            scope: Some("openid email".to_owned()),
        };
        assert!(login.valid_after(now, TimeDelta::seconds(4)));
        assert!(!login.valid_after(now, TimeDelta::seconds(5)));
        assert_eq!(login.expires_in(now + TimeDelta::seconds(9)), Some(0));
        let refreshed = ProviderTokens {
            access_token: Secret::new("at-2"),
            token_type: None,
            expires_at: Some(now.timestamp() + 300),
            refresh_token: None,
            id_token: Some(Secret::new("unverified")),
            scope: None,
        };
        assert_eq!(
            login.clone().refreshed_by(refreshed.clone()),
            ProviderTokens {
                access_token: Secret::new("at-2"),
                expires_at: Some(now.timestamp() + 300),
                ..login.clone()
            }
        );
        let rotated = ProviderTokens {
            refresh_token: Some(Secret::new("rt-2")),
            ..refreshed
        };
        assert_eq!(
            login.refreshed_by(rotated).refresh_token,
            Some(Secret::new("rt-2"))
        );
    }
}
