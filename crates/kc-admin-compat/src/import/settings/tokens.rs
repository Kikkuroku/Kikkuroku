use kc_admin_api::representation::SigningAlgorithm;
use kc_admin_api::representation::settings::{
    ActionTokensRepresentation, RefreshTokensRepresentation, TokenSettingsRepresentation,
};
use kc_model::Timestamp;
use serde::Deserialize;
use serde_json::Value;

use super::{Unsettled, non_negative, positive};
use crate::vocabulary::realm_setting as setting;

/// Keycloak's token lifespans in seconds, refresh token rotation and revocation instant.
#[derive(Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub(crate) struct KcTokens {
    default_signature_algorithm: Option<String>,
    access_token_lifespan: Option<i64>,
    access_code_lifespan: Option<i64>,
    access_code_lifespan_login: Option<i64>,
    access_code_lifespan_user_action: Option<i64>,
    revoke_refresh_token: Option<bool>,
    refresh_token_max_reuse: Option<i64>,
    action_token_generated_by_admin_lifespan: Option<i64>,
    action_token_generated_by_user_lifespan: Option<i64>,
    /// Seconds since the epoch; zero: nothing revoked.
    not_before: Option<i64>,
}

impl KcTokens {
    /// The native group, if the export sets any of it; lifespans it leaves out or sets to zero
    /// are the native defaults.
    pub(crate) fn group(&self) -> Result<Option<TokenSettingsRepresentation>, Unsettled> {
        if *self == Self::default() {
            return Ok(None);
        }
        let defaults = TokenSettingsRepresentation::default();
        let lifespan = |value: Option<i64>, default: u64| positive(value).unwrap_or(default);
        Ok(Some(TokenSettingsRepresentation {
            signature_algorithm: self
                .signature_algorithm()?
                .unwrap_or(defaults.signature_algorithm),
            access_token_lifespan_seconds: lifespan(
                self.access_token_lifespan,
                defaults.access_token_lifespan_seconds,
            ),
            authorization_code_lifespan_seconds: lifespan(
                self.access_code_lifespan,
                defaults.authorization_code_lifespan_seconds,
            ),
            login_timeout_seconds: lifespan(
                self.access_code_lifespan_login,
                defaults.login_timeout_seconds,
            ),
            user_action_timeout_seconds: lifespan(
                self.access_code_lifespan_user_action,
                defaults.user_action_timeout_seconds,
            ),
            refresh_tokens: if self.revoke_refresh_token == Some(true) {
                RefreshTokensRepresentation::Rotating {
                    max_reuse: non_negative(self.refresh_token_max_reuse)
                        .and_then(|reuse| u32::try_from(reuse).ok())
                        .unwrap_or_default(),
                }
            } else {
                RefreshTokensRepresentation::Reusable
            },
            action_tokens: ActionTokensRepresentation {
                admin_issued_seconds: lifespan(
                    self.action_token_generated_by_admin_lifespan,
                    defaults.action_tokens.admin_issued_seconds,
                ),
                user_issued_seconds: lifespan(
                    self.action_token_generated_by_user_lifespan,
                    defaults.action_tokens.user_issued_seconds,
                ),
                ..defaults.action_tokens
            },
            revoked_before: positive(self.not_before)
                .and_then(|seconds| i64::try_from(seconds).ok())
                .and_then(|seconds| Timestamp::from_timestamp(seconds, 0)),
        }))
    }

    fn signature_algorithm(&self) -> Result<Option<SigningAlgorithm>, Unsettled> {
        self.default_signature_algorithm
            .as_ref()
            .map(|name| {
                serde_json::from_value(Value::String(name.clone())).map_err(|_| {
                    Unsettled::Invalid {
                        setting: setting::DEFAULT_SIGNATURE_ALGORITHM,
                        value: name.clone(),
                    }
                })
            })
            .transpose()
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn group(export: Value) -> Result<Option<TokenSettingsRepresentation>, Unsettled> {
        serde_json::from_value::<KcTokens>(export).unwrap().group()
    }

    #[test]
    fn lifespans_and_rotation_carry_over() {
        let read = group(json!({
            "defaultSignatureAlgorithm": "ES256", "accessTokenLifespan": 120,
            "accessCodeLifespan": 30, "accessCodeLifespanLogin": 900,
            "accessCodeLifespanUserAction": 600, "revokeRefreshToken": true,
            "refreshTokenMaxReuse": 1, "actionTokenGeneratedByAdminLifespan": 3600,
            "actionTokenGeneratedByUserLifespan": 120, "notBefore": 1_700_000_000,
        }))
        .unwrap()
        .unwrap();
        assert_eq!(read.signature_algorithm, SigningAlgorithm::Es256);
        assert_eq!(
            (
                read.access_token_lifespan_seconds,
                read.authorization_code_lifespan_seconds,
                read.login_timeout_seconds,
                read.user_action_timeout_seconds
            ),
            (120, 30, 900, 600)
        );
        assert_eq!(
            read.refresh_tokens,
            RefreshTokensRepresentation::Rotating { max_reuse: 1 }
        );
        assert_eq!(
            (
                read.action_tokens.admin_issued_seconds,
                read.action_tokens.user_issued_seconds
            ),
            (3600, 120)
        );
        assert_eq!(
            read.revoked_before.map(|at| at.timestamp()),
            Some(1_700_000_000)
        );
    }

    #[test]
    fn unset_and_zero_values_are_the_defaults() {
        let defaults = TokenSettingsRepresentation::default();
        let read =
            group(json!({"accessTokenLifespan": 0, "notBefore": 0, "refreshTokenMaxReuse": 3}));
        assert_eq!(read, Ok(Some(defaults)));
        assert_eq!(group(json!({})), Ok(None));
    }

    #[test]
    fn unknown_algorithms_are_refused() {
        assert_eq!(
            group(json!({"defaultSignatureAlgorithm": "none"})),
            Err(Unsettled::Invalid {
                setting: setting::DEFAULT_SIGNATURE_ALGORITHM,
                value: "none".to_owned()
            })
        );
    }
}
