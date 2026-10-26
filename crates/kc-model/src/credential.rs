use std::collections::BTreeSet;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::Timestamp;
use crate::assurance::AuthenticationMethod;
use crate::context::{RealmContext, impl_realm_scoped};
use crate::ids::{CredentialId, RealmId, TenantId, UserId};
use crate::realm::{OtpAlgorithm, OtpDigits};
use crate::secret::{Secret, SecretHash};
use crate::serde_util;
use crate::validation::{Length, Range};
use crate::vocabulary::credential_kind;

/// The longest label of a credential, in characters.
pub const MAX_CREDENTIAL_LABEL_CHARS: usize = 255;
pub const CREDENTIAL_LABEL_LENGTH: Length = Length::new(Range::at_most(MAX_CREDENTIAL_LABEL_CHARS));

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Credential {
    pub id: CredentialId,
    pub tenant_id: TenantId,
    pub realm_id: RealmId,
    pub user_id: UserId,
    pub label: Option<String>,
    pub data: CredentialData,
    pub created_at: Timestamp,
    /// Incremented by storage on every update; updating a stale version fails.
    pub version: u64,
}

impl Credential {
    #[must_use]
    pub fn new(
        id: CredentialId,
        realm: RealmContext,
        user_id: UserId,
        data: CredentialData,
        created_at: Timestamp,
    ) -> Self {
        Self {
            id,
            tenant_id: realm.tenant_id(),
            realm_id: realm.realm_id(),
            user_id,
            label: None,
            data,
            created_at,
            version: 0,
        }
    }

    #[must_use]
    pub fn with_label(self, label: impl Into<String>) -> Self {
        Self {
            label: Some(label.into()),
            ..self
        }
    }

    pub const fn kind(&self) -> CredentialKind {
        self.data.kind()
    }

    /// The WebAuthn credential id of a security key or passkey.
    pub fn webauthn_id(&self) -> Option<&str> {
        match &self.data {
            CredentialData::WebAuthn(authenticator) => Some(&authenticator.credential_id),
            CredentialData::Password(_)
            | CredentialData::Otp(_)
            | CredentialData::RecoveryCodes(_)
            | CredentialData::PasswordHistory(_) => None,
        }
    }
}

impl_realm_scoped!(Credential => Credential);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CredentialData {
    Password(SecretHash),
    Otp(OtpCredential),
    WebAuthn(WebAuthnCredential),
    /// Unused codes; a code is removed when used.
    RecoveryCodes(Vec<SecretHash>),
    /// Hashes of the user's previous passwords, newest first; never used to sign in.
    PasswordHistory(Vec<SecretHash>),
}

impl CredentialData {
    pub const fn kind(&self) -> CredentialKind {
        match self {
            Self::Password(_) => CredentialKind::Password,
            Self::Otp(_) => CredentialKind::Otp,
            Self::WebAuthn(WebAuthnCredential { passkey: true, .. }) => CredentialKind::Passkey,
            Self::WebAuthn(_) => CredentialKind::WebAuthn,
            Self::RecoveryCodes(_) => CredentialKind::RecoveryCodes,
            Self::PasswordHistory(_) => CredentialKind::PasswordHistory,
        }
    }
}

/// Ordered by how credentials are offered at login.
#[cfg_attr(feature = "openapi", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CredentialKind {
    Passkey,
    Password,
    WebAuthn,
    Otp,
    RecoveryCodes,
    /// Previous passwords; not a way to sign in.
    PasswordHistory,
}

impl CredentialKind {
    /// How verifying a credential of this kind authenticates the user, for the `amr` claim;
    /// `None` for kinds nobody signs in with.
    pub const fn method(self) -> Option<AuthenticationMethod> {
        match self {
            Self::Password => Some(AuthenticationMethod::Password),
            Self::Passkey | Self::WebAuthn => Some(AuthenticationMethod::HardwareKey),
            Self::Otp | Self::RecoveryCodes => Some(AuthenticationMethod::OneTimePassword),
            Self::PasswordHistory => None,
        }
    }

    /// Whether a credential of this kind signs the user in on its own (a first factor).
    pub const fn first_factor(self) -> bool {
        matches!(self, Self::Password | Self::Passkey)
    }

    /// Whether users may remove credentials of this kind themselves; passwords stay.
    pub const fn removable(self) -> bool {
        !matches!(self, Self::Password | Self::PasswordHistory)
    }

    /// How credentials of this kind take part in signing in; `None` for kinds nobody signs in
    /// with.
    pub const fn category(self) -> Option<CredentialCategory> {
        match self {
            Self::Password => Some(CredentialCategory::BasicAuthentication),
            Self::WebAuthn | Self::Otp | Self::RecoveryCodes => Some(CredentialCategory::TwoFactor),
            Self::Passkey => Some(CredentialCategory::Passwordless),
            Self::PasswordHistory => None,
        }
    }

    pub const fn multiplicity(self) -> CredentialMultiplicity {
        match self {
            Self::Password | Self::RecoveryCodes | Self::PasswordHistory => {
                CredentialMultiplicity::Single
            }
            Self::Passkey | Self::WebAuthn | Self::Otp => CredentialMultiplicity::Multiple,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Passkey => credential_kind::PASSKEY,
            Self::Password => credential_kind::PASSWORD,
            Self::WebAuthn => credential_kind::WEB_AUTHN,
            Self::Otp => credential_kind::OTP,
            Self::RecoveryCodes => credential_kind::RECOVERY_CODES,
            Self::PasswordHistory => credential_kind::PASSWORD_HISTORY,
        }
    }
}

/// How a kind of credential takes part in signing in.
#[cfg_attr(feature = "openapi", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CredentialCategory {
    /// The usual first factor.
    BasicAuthentication,
    /// Checked after a first factor.
    TwoFactor,
    /// A first factor without a password.
    Passwordless,
}

/// How many credentials of a kind a user holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CredentialMultiplicity {
    /// At most one: setting one up replaces it.
    Single,
    Multiple,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OtpCredential {
    /// Base32, as shown to the user.
    pub secret: Secret,
    pub algorithm: OtpAlgorithm,
    pub digits: OtpDigits,
    pub mode: OtpMode,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OtpMode {
    Totp {
        #[serde(with = "serde_util::secs")]
        period: Duration,
        /// The last accepted time step; codes of this or earlier steps are rejected unless the
        /// realm allows reusing codes.
        #[serde(default)]
        last_used_step: Option<u64>,
    },
    Hotp {
        counter: u64,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebAuthnCredential {
    /// Base64url, as sent by the authenticator.
    pub credential_id: String,
    /// COSE key, base64url.
    pub public_key: String,
    /// `None` when the authenticator does not name its model (all-zero AAGUID).
    pub aaguid: Option<Uuid>,
    pub sign_count: u32,
    pub transports: BTreeSet<AuthenticatorTransport>,
    pub backup: BackupState,
    pub attestation: AttestationFormat,
    pub passkey: bool,
}

/// How the browser can reach an authenticator.
#[cfg_attr(feature = "openapi", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AuthenticatorTransport {
    Usb,
    Nfc,
    Ble,
    SmartCard,
    Hybrid,
    Internal,
}

/// Whether a credential's key can leave its authenticator (WebAuthn backup eligibility and
/// backup state).
#[cfg_attr(feature = "openapi", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackupState {
    /// Bound to one authenticator.
    SingleDevice,
    /// May be synced, but is not yet.
    NotBackedUp,
    BackedUp,
}

impl BackupState {
    /// The key may be synced to other devices.
    pub const fn is_eligible(self) -> bool {
        !matches!(self, Self::SingleDevice)
    }
}

/// The attestation statement the authenticator gave at registration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AttestationFormat {
    None,
    Packed,
    FidoU2f,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kind_names_are_their_serialized_names() {
        let kinds = [
            CredentialKind::Passkey,
            CredentialKind::Password,
            CredentialKind::WebAuthn,
            CredentialKind::Otp,
            CredentialKind::RecoveryCodes,
            CredentialKind::PasswordHistory,
        ];
        let serialized: Vec<_> = kinds
            .iter()
            .map(|kind| serde_json::to_value(kind).unwrap())
            .collect();
        let named: Vec<_> = kinds
            .iter()
            .map(|kind| serde_json::Value::from(kind.as_str()))
            .collect();
        assert_eq!(serialized, named);
    }
}
