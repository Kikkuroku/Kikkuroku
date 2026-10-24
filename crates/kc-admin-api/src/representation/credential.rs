use std::net::IpAddr;

use kc_model::{Credential, CredentialId, CredentialKind, LoginFailures, Timestamp};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::error::{FieldError, FieldErrors};
use crate::violation::Refusal;
use crate::vocabulary::field;
use crate::vocabulary::limit::MAX_CREDENTIAL_LABEL_CHARS;

/// A credential without its secret. Read-only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct CredentialRepresentation {
    pub id: CredentialId,
    pub kind: CredentialKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    pub created_at: Timestamp,
}

impl From<&Credential> for CredentialRepresentation {
    fn from(credential: &Credential) -> Self {
        Self {
            id: credential.id,
            kind: credential.kind(),
            label: credential.label.clone(),
            created_at: credential.created_at,
        }
    }
}

/// A new label for a credential.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CredentialLabel {
    pub label: String,
}

impl CredentialLabel {
    /// The label without surrounding whitespace: not empty and at most
    /// [`MAX_CREDENTIAL_LABEL_CHARS`] characters.
    pub fn validated(self) -> Result<String, FieldErrors> {
        let label = self.label.trim();
        match label.chars().count() {
            0 => Err(vec![FieldError::new(
                field::LABEL,
                Refusal::MissingCredentialLabel,
            )]),
            length if length > MAX_CREDENTIAL_LABEL_CHARS => Err(vec![FieldError::new(
                field::LABEL,
                Refusal::CredentialLabelTooLong {
                    max: MAX_CREDENTIAL_LABEL_CHARS,
                },
            )]),
            _ => Ok(label.to_owned()),
        }
    }
}

/// A user's failed logins, as brute-force protection counts them. Read-only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct LoginFailuresRepresentation {
    /// Temporarily locked out when asked; a permanent lockout disables the user instead.
    pub locked: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub locked_until: Option<Timestamp>,
    pub failures: u32,
    pub second_factor_failures: u32,
    pub temporary_lockouts: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_failure: Option<Timestamp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_ip: Option<IpAddr>,
}

impl LoginFailuresRepresentation {
    #[must_use]
    pub fn of(failures: &LoginFailures, now: Timestamp) -> Self {
        Self {
            locked: failures.is_locked(now),
            locked_until: failures.locked_until,
            failures: failures.failures,
            second_factor_failures: failures.second_factor_failures,
            temporary_lockouts: failures.temporary_lockouts,
            last_failure: failures.last_failure,
            last_ip: failures.last_ip,
        }
    }
}
