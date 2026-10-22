use kc_model::Realm;
use kc_model::realm::{CredentialPolicies, OtpAlgorithm, OtpDigits, OtpKind, OtpPolicy};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::SettingsGroup;
use crate::error::{FieldError, FieldErrors, validated};
use crate::representation::{from_seconds, positive, seconds};
use crate::vocabulary::{field, settings};

const DIGITS: [(u8, OtpDigits); 2] = [(6, OtpDigits::Six), (8, OtpDigits::Eight)];
const UNSUPPORTED_DIGITS: &str = "must be 6 or 8";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct OtpPolicyRepresentation {
    pub algorithm: OtpAlgorithmRepresentation,
    /// 6 or 8.
    pub digits: u8,
    /// Codes accepted before and after the expected one.
    pub look_ahead_window: u32,
    pub kind: OtpKindRepresentation,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum OtpAlgorithmRepresentation {
    #[default]
    Sha1,
    Sha256,
    Sha512,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(
    tag = "type",
    rename_all = "snake_case",
    deny_unknown_fields,
    rename_all_fields = "camelCase"
)]
pub enum OtpKindRepresentation {
    Totp {
        period_seconds: u64,
        #[serde(default)]
        code_reusable: bool,
    },
    Hotp {
        #[serde(default)]
        initial_counter: u64,
    },
}

impl Default for OtpPolicyRepresentation {
    fn default() -> Self {
        Self::from(&OtpPolicy::default())
    }
}

impl Default for OtpKindRepresentation {
    fn default() -> Self {
        OtpPolicyRepresentation::default().kind
    }
}

impl From<&OtpPolicy> for OtpPolicyRepresentation {
    fn from(policy: &OtpPolicy) -> Self {
        Self {
            algorithm: match policy.algorithm {
                OtpAlgorithm::Sha1 => OtpAlgorithmRepresentation::Sha1,
                OtpAlgorithm::Sha256 => OtpAlgorithmRepresentation::Sha256,
                OtpAlgorithm::Sha512 => OtpAlgorithmRepresentation::Sha512,
            },
            digits: DIGITS
                .iter()
                .find(|(_, digits)| *digits == policy.digits)
                .map(|(count, _)| *count)
                .unwrap_or_default(),
            look_ahead_window: policy.look_ahead_window,
            kind: match policy.kind {
                OtpKind::Totp {
                    period,
                    code_reusable,
                } => OtpKindRepresentation::Totp {
                    period_seconds: seconds(period),
                    code_reusable,
                },
                OtpKind::Hotp { initial_counter } => {
                    OtpKindRepresentation::Hotp { initial_counter }
                }
            },
        }
    }
}

impl SettingsGroup for OtpPolicyRepresentation {
    const SEGMENT: &'static str = settings::OTP_POLICY;

    fn read(realm: &Realm) -> Self {
        Self::from(&realm.credentials.otp)
    }

    fn apply(self, realm: Realm) -> Result<Realm, FieldErrors> {
        let digits = DIGITS
            .iter()
            .find(|(count, _)| *count == self.digits)
            .map(|(_, digits)| *digits);
        let period = match self.kind {
            OtpKindRepresentation::Totp { period_seconds, .. } => {
                positive(field::PERIOD, period_seconds).map(|error| error.within(field::KIND))
            }
            OtpKindRepresentation::Hotp { .. } => None,
        };
        let digits_error = digits
            .is_none()
            .then(|| FieldError::new(field::DIGITS, UNSUPPORTED_DIGITS));
        let otp = OtpPolicy {
            algorithm: match self.algorithm {
                OtpAlgorithmRepresentation::Sha1 => OtpAlgorithm::Sha1,
                OtpAlgorithmRepresentation::Sha256 => OtpAlgorithm::Sha256,
                OtpAlgorithmRepresentation::Sha512 => OtpAlgorithm::Sha512,
            },
            digits: digits.unwrap_or_default(),
            look_ahead_window: self.look_ahead_window,
            kind: match self.kind {
                OtpKindRepresentation::Totp {
                    period_seconds,
                    code_reusable,
                } => OtpKind::Totp {
                    period: from_seconds(period_seconds),
                    code_reusable,
                },
                OtpKindRepresentation::Hotp { initial_counter } => {
                    OtpKind::Hotp { initial_counter }
                }
            },
        };
        validated(
            Realm {
                credentials: CredentialPolicies {
                    otp,
                    ..realm.credentials
                },
                ..realm
            },
            [digits_error, period].into_iter().flatten(),
        )
    }
}
