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
}

impl CredentialData {
    pub const fn kind(&self) -> CredentialKind {
        match self {
            Self::Password(_) => CredentialKind::Password,
            Self::Otp(_) => CredentialKind::Otp,
            Self::WebAuthn(WebAuthnCredential { passkey: true, .. }) => CredentialKind::Passkey,
            Self::WebAuthn(_) => CredentialKind::WebAuthn,
            Self::RecoveryCodes(_) => CredentialKind::RecoveryCodes,
        }
    }
}

/// Ordered by how credentials are offered at login.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CredentialKind {
    Passkey,
    Password,
    WebAuthn,
    Otp,
    RecoveryCodes,
}

impl CredentialKind {
    /// How verifying a credential of this kind authenticates the user, for the `amr` claim.
    pub const fn method(self) -> AuthenticationMethod {
        match self {
            Self::Password => AuthenticationMethod::Password,
            Self::Passkey | Self::WebAuthn => AuthenticationMethod::HardwareKey,
            Self::Otp | Self::RecoveryCodes => AuthenticationMethod::OneTimePassword,
        }
    }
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
