use std::collections::BTreeMap;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::Timestamp;
use crate::duration::{hours, minutes};
use crate::names::Alias;
use crate::serde_util;

const DEFAULT_ACCESS_TOKEN_LIFESPAN: Duration = minutes(5);
const DEFAULT_AUTHORIZATION_CODE_LIFESPAN: Duration = minutes(1);
const DEFAULT_LOGIN_TIMEOUT: Duration = minutes(30);
const DEFAULT_USER_ACTION_TIMEOUT: Duration = minutes(5);
const DEFAULT_ADMIN_ISSUED_ACTION_TOKEN_LIFESPAN: Duration = hours(12);
const DEFAULT_USER_ISSUED_ACTION_TOKEN_LIFESPAN: Duration = minutes(5);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenSettings {
    pub signature_algorithm: SignatureAlgorithm,
    #[serde(with = "serde_util::secs")]
    pub access_token_lifespan: Duration,
    #[serde(with = "serde_util::secs")]
    pub authorization_code_lifespan: Duration,
    #[serde(with = "serde_util::secs")]
    pub login_timeout: Duration,
    #[serde(with = "serde_util::secs")]
    pub user_action_timeout: Duration,
    pub refresh_tokens: RefreshTokenPolicy,
    pub action_tokens: ActionTokenLifespans,
    /// Tokens issued before this instant are rejected.
    pub revoked_before: Option<Timestamp>,
}

impl Default for TokenSettings {
    fn default() -> Self {
        Self {
            signature_algorithm: SignatureAlgorithm::default(),
            access_token_lifespan: DEFAULT_ACCESS_TOKEN_LIFESPAN,
            authorization_code_lifespan: DEFAULT_AUTHORIZATION_CODE_LIFESPAN,
            login_timeout: DEFAULT_LOGIN_TIMEOUT,
            user_action_timeout: DEFAULT_USER_ACTION_TIMEOUT,
            refresh_tokens: RefreshTokenPolicy::default(),
            action_tokens: ActionTokenLifespans::default(),
            revoked_before: None,
        }
    }
}

#[cfg_attr(feature = "openapi", derive(schemars::JsonSchema))]
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize,
)]
pub enum SignatureAlgorithm {
    #[default]
    #[serde(rename = "RS256")]
    Rs256,
    #[serde(rename = "RS384")]
    Rs384,
    #[serde(rename = "RS512")]
    Rs512,
    #[serde(rename = "PS256")]
    Ps256,
    #[serde(rename = "PS384")]
    Ps384,
    #[serde(rename = "PS512")]
    Ps512,
    #[serde(rename = "ES256")]
    Es256,
    #[serde(rename = "ES384")]
    Es384,
    #[serde(rename = "ES512")]
    Es512,
    #[serde(rename = "EdDSA")]
    EdDsa,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RefreshTokenPolicy {
    #[default]
    Reusable,
    /// Every refresh returns a new refresh token; the old one may be used `max_reuse` more
    /// times (to tolerate retries) before the session is revoked.
    Rotating { max_reuse: u32 },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionTokenLifespans {
    #[serde(with = "serde_util::secs")]
    pub admin_issued: Duration,
    #[serde(with = "serde_util::secs")]
    pub user_issued: Duration,
    #[serde(with = "serde_util::secs_map")]
    pub per_action: BTreeMap<Alias, Duration>,
}

impl ActionTokenLifespans {
    pub fn user_issued_for(&self, action: &Alias) -> Duration {
        self.per_action
            .get(action)
            .copied()
            .unwrap_or(self.user_issued)
    }
}

impl Default for ActionTokenLifespans {
    fn default() -> Self {
        Self {
            admin_issued: DEFAULT_ADMIN_ISSUED_ACTION_TOKEN_LIFESPAN,
            user_issued: DEFAULT_USER_ISSUED_ACTION_TOKEN_LIFESPAN,
            per_action: BTreeMap::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn per_action_lifespans_override_the_default() {
        let verify = Alias::parse(crate::vocabulary::required_action::VERIFY_EMAIL).unwrap();
        let lifespans = ActionTokenLifespans {
            per_action: BTreeMap::from([(verify.clone(), Duration::from_secs(60))]),
            ..ActionTokenLifespans::default()
        };
        assert_eq!(lifespans.user_issued_for(&verify), Duration::from_secs(60));
        assert_eq!(
            lifespans.user_issued_for(&Alias::parse("reset").unwrap()),
            Duration::from_secs(300)
        );
    }

    #[test]
    fn algorithms_use_jose_names() {
        assert_eq!(
            serde_json::to_string(&SignatureAlgorithm::EdDsa).unwrap(),
            "\"EdDSA\""
        );
        assert_eq!(
            serde_json::to_string(&SignatureAlgorithm::Es256).unwrap(),
            "\"ES256\""
        );
    }
}
