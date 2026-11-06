use kc_admin_api::representation::settings::{
    OtpAlgorithmRepresentation, OtpKindRepresentation, OtpPolicyRepresentation,
};
use serde::Deserialize;

use super::{Unsettled, non_negative, positive};
use crate::vocabulary::realm_setting::{self as setting, otp};

/// Keycloak's one-time password policy.
#[derive(Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", default)]
#[expect(clippy::struct_field_names, reason = "Keycloak's member names")]
pub(crate) struct KcOtp {
    otp_policy_type: Option<String>,
    otp_policy_algorithm: Option<String>,
    otp_policy_digits: Option<i64>,
    otp_policy_look_ahead_window: Option<i64>,
    otp_policy_period: Option<i64>,
    otp_policy_code_reusable: Option<bool>,
    otp_policy_initial_counter: Option<i64>,
}

impl KcOtp {
    /// The native group, if the export sets any of it; the native policy checks the digits.
    pub(crate) fn group(&self) -> Result<Option<OtpPolicyRepresentation>, Unsettled> {
        if *self == Self::default() {
            return Ok(None);
        }
        let defaults = OtpPolicyRepresentation::default();
        let kind = match self.otp_policy_type.as_deref() {
            None | Some(otp::TOTP) => OtpKindRepresentation::Totp {
                period_seconds: positive(self.otp_policy_period).unwrap_or(otp::DEFAULT_PERIOD),
                code_reusable: self.otp_policy_code_reusable == Some(true),
            },
            Some(otp::HOTP) => OtpKindRepresentation::Hotp {
                initial_counter: non_negative(self.otp_policy_initial_counter).unwrap_or_default(),
            },
            Some(other) => return Err(invalid(setting::OTP_POLICY_TYPE, other)),
        };
        Ok(Some(OtpPolicyRepresentation {
            algorithm: self.algorithm()?,
            digits: self
                .otp_policy_digits
                .map(|digits| {
                    u8::try_from(digits)
                        .map_err(|_| invalid(setting::OTP_POLICY_DIGITS, &digits.to_string()))
                })
                .transpose()?
                .unwrap_or(defaults.digits),
            look_ahead_window: non_negative(self.otp_policy_look_ahead_window)
                .and_then(|window| u32::try_from(window).ok())
                .unwrap_or(defaults.look_ahead_window),
            kind,
        }))
    }

    fn algorithm(&self) -> Result<OtpAlgorithmRepresentation, Unsettled> {
        match self.otp_policy_algorithm.as_deref() {
            None | Some(otp::HMAC_SHA1) => Ok(OtpAlgorithmRepresentation::Sha1),
            Some(otp::HMAC_SHA256) => Ok(OtpAlgorithmRepresentation::Sha256),
            Some(otp::HMAC_SHA512) => Ok(OtpAlgorithmRepresentation::Sha512),
            Some(other) => Err(invalid(setting::OTP_POLICY_ALGORITHM, other)),
        }
    }
}

fn invalid(setting: &'static str, value: &str) -> Unsettled {
    Unsettled::Invalid {
        setting,
        value: value.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;

    fn group(export: Value) -> Result<Option<OtpPolicyRepresentation>, Unsettled> {
        serde_json::from_value::<KcOtp>(export).unwrap().group()
    }

    #[test]
    fn time_based_policies_carry_over() {
        let read = group(json!({
            "otpPolicyType": "totp", "otpPolicyAlgorithm": "HmacSHA256", "otpPolicyDigits": 8,
            "otpPolicyLookAheadWindow": 2, "otpPolicyPeriod": 60, "otpPolicyCodeReusable": true,
        }))
        .unwrap()
        .unwrap();
        assert_eq!(
            read,
            OtpPolicyRepresentation {
                algorithm: OtpAlgorithmRepresentation::Sha256,
                digits: 8,
                look_ahead_window: 2,
                kind: OtpKindRepresentation::Totp {
                    period_seconds: 60,
                    code_reusable: true
                },
            }
        );
    }

    #[test]
    fn counter_based_policies_carry_their_counter() {
        let read = group(json!({"otpPolicyType": "hotp", "otpPolicyInitialCounter": 5}));
        assert_eq!(
            read.unwrap().unwrap().kind,
            OtpKindRepresentation::Hotp { initial_counter: 5 }
        );
    }

    #[test]
    fn unknown_kinds_and_algorithms_are_refused() {
        assert_eq!(group(json!({})), Ok(None));
        for (export, setting) in [
            (json!({"otpPolicyType": "push"}), setting::OTP_POLICY_TYPE),
            (
                json!({"otpPolicyAlgorithm": "HmacMD5"}),
                setting::OTP_POLICY_ALGORITHM,
            ),
            (json!({"otpPolicyDigits": 300}), setting::OTP_POLICY_DIGITS),
        ] {
            assert!(
                matches!(group(export), Err(Unsettled::Invalid { setting: refused, .. })
                         if refused == setting),
                "{setting}"
            );
        }
    }
}
