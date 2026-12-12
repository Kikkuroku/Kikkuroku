//! Web Authentication ceremonies (W3C WebAuthn Level 3) for relying parties: options for the
//! browser and verification of its responses.

mod attestation;
mod authenticator_data;
mod cbor;
mod ceremony;
mod client_data;
mod cose;
mod error;
mod options;
mod relying_party;
#[cfg(any(test, feature = "testkit"))]
pub mod testkit;
mod trust;

pub use self::ceremony::{
    Asserted, AssertionResponse, AttestationResponse, Ceremony, CeremonyVerifier, Counter,
    NativeVerifier, authenticate, register,
};
pub use self::cose::{CoseKey, cose_identifier};
pub use self::error::{WebAuthnError, WebAuthnErrorKind, WebAuthnResult};
pub use self::options::{
    CreationOptions, CredentialDescriptor, RequestOptions, UserEntity, allowed_algorithms,
};
pub use self::relying_party::{Challenge, RelyingParty, user_handle, user_of};
pub use self::trust::usable_attestation_roots;
