use std::error::Error;
use std::fmt;

use crate::error::{CryptoError, CryptoErrorKind};

/// Why a WebAuthn response was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct WebAuthnError {
    kind: WebAuthnErrorKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum WebAuthnErrorKind {
    /// The response, its CBOR or its JSON cannot be read.
    Malformed,
    /// The client data belongs to another kind of ceremony.
    WrongCeremony,
    ChallengeMismatch,
    OriginMismatch,
    /// The ceremony ran in a frame embedded by another origin.
    CrossOrigin,
    /// The authenticator scoped the credential to another relying party.
    RelyingPartyMismatch,
    UserNotPresent,
    UserNotVerified,
    /// The credential uses an algorithm the realm does not allow.
    AlgorithmNotAllowed,
    UnsupportedAlgorithm,
    UnsupportedAttestation,
    InvalidAttestation,
    /// The authenticator model is not on the realm's allow-list.
    AuthenticatorNotAllowed,
    InvalidSignature,
    /// A single-device credential claims to be syncable, or the other way round.
    BackupEligibilityChanged,
    /// The response is for another credential.
    CredentialMismatch,
}

impl WebAuthnError {
    pub(crate) const fn new(kind: WebAuthnErrorKind) -> Self {
        Self { kind }
    }

    pub(crate) const fn malformed() -> Self {
        Self::new(WebAuthnErrorKind::Malformed)
    }

    pub const fn kind(&self) -> WebAuthnErrorKind {
        self.kind
    }
}

impl fmt::Display for WebAuthnError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self.kind {
            WebAuthnErrorKind::Malformed => "the WebAuthn response is malformed",
            WebAuthnErrorKind::WrongCeremony => "the client data is for another ceremony",
            WebAuthnErrorKind::ChallengeMismatch => "the challenge does not match",
            WebAuthnErrorKind::OriginMismatch => "the origin is not allowed",
            WebAuthnErrorKind::CrossOrigin => "cross-origin ceremonies are not allowed",
            WebAuthnErrorKind::RelyingPartyMismatch => "the relying party id does not match",
            WebAuthnErrorKind::UserNotPresent => "the user was not present",
            WebAuthnErrorKind::UserNotVerified => "the user was not verified",
            WebAuthnErrorKind::AlgorithmNotAllowed => "the credential algorithm is not allowed",
            WebAuthnErrorKind::UnsupportedAlgorithm => "the credential algorithm is not supported",
            WebAuthnErrorKind::UnsupportedAttestation => {
                "the attestation statement format is not supported"
            }
            WebAuthnErrorKind::InvalidAttestation => "the attestation statement does not verify",
            WebAuthnErrorKind::AuthenticatorNotAllowed => "the authenticator is not allowed",
            WebAuthnErrorKind::InvalidSignature => "the assertion signature does not verify",
            WebAuthnErrorKind::BackupEligibilityChanged => {
                "the credential's backup eligibility changed"
            }
            WebAuthnErrorKind::CredentialMismatch => "the response is for another credential",
        })
    }
}

impl Error for WebAuthnError {}

impl From<WebAuthnErrorKind> for WebAuthnError {
    fn from(kind: WebAuthnErrorKind) -> Self {
        Self::new(kind)
    }
}

impl From<CryptoError> for WebAuthnError {
    fn from(err: CryptoError) -> Self {
        Self::new(match err.kind() {
            CryptoErrorKind::InvalidSignature => WebAuthnErrorKind::InvalidSignature,
            CryptoErrorKind::AlgorithmMismatch => WebAuthnErrorKind::UnsupportedAlgorithm,
            _ => WebAuthnErrorKind::Malformed,
        })
    }
}

pub type WebAuthnResult<T> = Result<T, WebAuthnError>;
