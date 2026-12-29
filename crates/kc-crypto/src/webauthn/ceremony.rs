use std::collections::BTreeSet;

use aws_lc_rs::digest::{SHA256, digest};
use kc_model::realm::{WebAuthnPolicy, WebAuthnRequirement};
use kc_model::{AuthenticatorTransport, Timestamp, WebAuthnCredential};

use crate::encoding::{base64url, from_base64url};
use crate::vocabulary::webauthn::ceremony;
use crate::webauthn::attestation::{self, AttestationObject, Signed};
use crate::webauthn::authenticator_data::AuthenticatorData;
use crate::webauthn::client_data;
use crate::webauthn::cose::CoseKey;
use crate::webauthn::error::{WebAuthnError, WebAuthnErrorKind, WebAuthnResult};
use crate::webauthn::options::allowed_algorithms;
use crate::webauthn::relying_party::{Challenge, RelyingParty};
use crate::webauthn::trust::vouched_for;

/// What a ceremony is checked against.
#[derive(Debug, Clone, Copy)]
pub struct Ceremony<'a> {
    pub policy: &'a WebAuthnPolicy,
    pub relying_party: &'a RelyingParty,
    /// The challenge the options carried.
    pub challenge: &'a Challenge,
    /// When the answer came, for the validity of attestation certificates.
    pub now: Timestamp,
}

/// The browser's answer to a registration (`AuthenticatorAttestationResponse`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttestationResponse {
    pub client_data_json: Vec<u8>,
    pub attestation_object: Vec<u8>,
    pub transports: BTreeSet<AuthenticatorTransport>,
}

/// The browser's answer to an authentication (`AuthenticatorAssertionResponse`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssertionResponse {
    pub credential_id: Vec<u8>,
    pub client_data_json: Vec<u8>,
    pub authenticator_data: Vec<u8>,
    pub signature: Vec<u8>,
    /// Sent by discoverable credentials.
    pub user_handle: Option<Vec<u8>>,
}

/// A verified assertion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Asserted {
    /// The credential with its new signature counter and backup state.
    pub credential: WebAuthnCredential,
    pub counter: Counter,
}

/// How the signature counter moved.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Counter {
    /// The authenticator does not count signatures.
    Unsupported,
    Advanced,
    /// Not above the stored count: possibly a cloned authenticator.
    Regressed {
        stored: u32,
        received: u32,
    },
}

/// Verifies WebAuthn ceremonies; the port behind which the implementation can change.
pub trait CeremonyVerifier: Send + Sync {
    /// The credential a registration creates; `passkey` is left `false` for the caller.
    fn register(
        &self,
        ceremony: Ceremony<'_>,
        response: &AttestationResponse,
    ) -> WebAuthnResult<WebAuthnCredential>;

    /// Checks an assertion by `credential`.
    fn authenticate(
        &self,
        ceremony: Ceremony<'_>,
        credential: &WebAuthnCredential,
        response: &AssertionResponse,
    ) -> WebAuthnResult<Asserted>;
}

/// The built-in verifier: [`register`] and [`authenticate`].
#[derive(Debug, Clone, Copy, Default)]
pub struct NativeVerifier;

impl CeremonyVerifier for NativeVerifier {
    fn register(
        &self,
        ceremony: Ceremony<'_>,
        response: &AttestationResponse,
    ) -> WebAuthnResult<WebAuthnCredential> {
        register(ceremony, response)
    }

    fn authenticate(
        &self,
        ceremony: Ceremony<'_>,
        credential: &WebAuthnCredential,
        response: &AssertionResponse,
    ) -> WebAuthnResult<Asserted> {
        authenticate(ceremony, credential, response)
    }
}

/// Verifies a registration (WebAuthn section 7.1). A policy naming acceptable models registers
/// only an authenticator of one of them whose attestation certificate a root of the policy
/// vouches for: an AAGUID is otherwise the authenticator's own word, also in a `none` or
/// self-attested statement and under a certificate nobody configured.
pub fn register(
    ceremony: Ceremony<'_>,
    response: &AttestationResponse,
) -> WebAuthnResult<WebAuthnCredential> {
    client_data::check(
        &response.client_data_json,
        ceremony::CREATE,
        ceremony.challenge,
        ceremony.relying_party,
    )?;
    let client_data_hash = digest(&SHA256, &response.client_data_json);
    let object = AttestationObject::parse(&response.attestation_object)?;
    let data = AuthenticatorData::parse(&object.authenticator_data)?;
    check_flags(&data, ceremony)?;
    let attested = data.attested.as_ref().ok_or(WebAuthnError::malformed())?;
    if !allowed_algorithms(ceremony.policy).contains(&attested.key.algorithm()) {
        return Err(WebAuthnErrorKind::AlgorithmNotAllowed.into());
    }
    let attested_statement = attestation::verify(
        &object,
        Signed {
            authenticator_data: &object.authenticator_data,
            parsed: &data,
            attested,
            client_data_hash: client_data_hash.as_ref(),
        },
    )?;
    let aaguid = Some(attested.aaguid).filter(|aaguid| !aaguid.is_nil());
    let allowed = &ceremony.policy.acceptable_aaguids;
    let acceptable = match aaguid.filter(|id| allowed.contains(id)) {
        _ if allowed.is_empty() => true,
        Some(listed) => vouched_for(
            &ceremony.policy.attestation_roots,
            attested_statement.x5c.as_deref(),
            listed,
            ceremony.now,
        )?,
        None => false,
    };
    if !acceptable {
        return Err(WebAuthnErrorKind::AuthenticatorNotAllowed.into());
    }
    Ok(WebAuthnCredential {
        credential_id: base64url(attested.credential_id),
        public_key: base64url(attested.public_key),
        aaguid,
        sign_count: data.sign_count,
        transports: response.transports.clone(),
        backup: data.flags.backup()?,
        attestation: attested_statement.format,
        passkey: false,
    })
}

/// Verifies an assertion by `credential` (WebAuthn section 7.2). Which user the credential
/// belongs to, and whether the user handle names them, is the caller's to check.
pub fn authenticate(
    ceremony: Ceremony<'_>,
    credential: &WebAuthnCredential,
    response: &AssertionResponse,
) -> WebAuthnResult<Asserted> {
    if base64url(&response.credential_id) != credential.credential_id {
        return Err(WebAuthnErrorKind::CredentialMismatch.into());
    }
    client_data::check(
        &response.client_data_json,
        ceremony::GET,
        ceremony.challenge,
        ceremony.relying_party,
    )?;
    let data = AuthenticatorData::parse(&response.authenticator_data)?;
    check_flags(&data, ceremony)?;
    let backup = data.flags.backup()?;
    if backup.is_eligible() != credential.backup.is_eligible() {
        return Err(WebAuthnErrorKind::BackupEligibilityChanged.into());
    }
    let key = from_base64url(&credential.public_key)
        .map_err(WebAuthnError::from)
        .and_then(|bytes| CoseKey::parse(&bytes))?;
    let message = [
        response.authenticator_data.as_slice(),
        digest(&SHA256, &response.client_data_json).as_ref(),
    ]
    .concat();
    key.verify(&message, &response.signature)?;
    let counter = match (credential.sign_count, data.sign_count) {
        (0, 0) => Counter::Unsupported,
        (stored, received) if received > stored => Counter::Advanced,
        (stored, received) => Counter::Regressed { stored, received },
    };
    Ok(Asserted {
        credential: WebAuthnCredential {
            sign_count: credential.sign_count.max(data.sign_count),
            backup,
            ..credential.clone()
        },
        counter,
    })
}

fn check_flags(data: &AuthenticatorData<'_>, ceremony: Ceremony<'_>) -> WebAuthnResult<()> {
    let verification_required =
        ceremony.policy.user_verification == Some(WebAuthnRequirement::Required);
    if data.rp_id_hash != ceremony.relying_party.id_hash() {
        Err(WebAuthnErrorKind::RelyingPartyMismatch.into())
    } else if !data.flags.user_present() {
        Err(WebAuthnErrorKind::UserNotPresent.into())
    } else if verification_required && !data.flags.user_verified() {
        Err(WebAuthnErrorKind::UserNotVerified.into())
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use kc_model::{AttestationFormat, BackupState};
    use url::Url;

    use super::*;
    use crate::webauthn::options::{
        CreationOptions, CredentialDescriptor, RequestOptions, UserEntity,
    };
    use crate::webauthn::testkit::SoftwareAuthenticator;

    const ORIGIN: &str = "https://login.example";

    struct Setup {
        policy: WebAuthnPolicy,
        rp: RelyingParty,
    }

    impl Setup {
        fn new(policy: WebAuthnPolicy) -> Self {
            let rp = RelyingParty::new(&policy, &Url::parse(ORIGIN).unwrap()).unwrap();
            Self { policy, rp }
        }

        fn register(
            &self,
            authenticator: &SoftwareAuthenticator,
        ) -> WebAuthnResult<WebAuthnCredential> {
            let challenge = Challenge::generate().unwrap();
            let options = CreationOptions::new(
                &self.policy,
                &self.rp,
                UserEntity::new(b"user", "jane", "jane"),
                &challenge,
                Vec::new(),
            );
            register(
                Ceremony {
                    policy: &self.policy,
                    relying_party: &self.rp,
                    challenge: &challenge,
                    now: kc_model::Timestamp::now(),
                },
                &authenticator.register(&options, ORIGIN),
            )
        }

        fn authenticate(
            &self,
            authenticator: &SoftwareAuthenticator,
            credential: &WebAuthnCredential,
        ) -> WebAuthnResult<Asserted> {
            let challenge = Challenge::generate().unwrap();
            let options = RequestOptions::new(
                &self.policy,
                &self.rp,
                &challenge,
                vec![CredentialDescriptor::of(credential)],
            );
            authenticate(
                Ceremony {
                    policy: &self.policy,
                    relying_party: &self.rp,
                    challenge: &challenge,
                    now: kc_model::Timestamp::now(),
                },
                credential,
                &authenticator.assert(&options, ORIGIN, None),
            )
        }
    }

    #[test]
    fn software_credentials_register_and_count_signatures() {
        let setup = Setup::new(WebAuthnPolicy::default());
        let authenticator = SoftwareAuthenticator::new().with_self_attestation();
        let credential = setup.register(&authenticator).unwrap();
        assert_eq!(credential.attestation, AttestationFormat::Packed);
        assert_eq!(credential.backup, BackupState::SingleDevice);
        let asserted = setup
            .authenticate(&authenticator.clone().with_sign_count(3), &credential)
            .unwrap();
        assert_eq!(asserted.counter, Counter::Advanced);
        assert_eq!(asserted.credential.sign_count, 3);
        let replayed = setup
            .authenticate(&authenticator.with_sign_count(2), &asserted.credential)
            .unwrap();
        assert_eq!(
            replayed.counter,
            Counter::Regressed {
                stored: 3,
                received: 2
            }
        );
        assert_eq!(replayed.credential.sign_count, 3);
    }

    #[test]
    fn required_user_verification_is_enforced() {
        let setup = Setup::new(WebAuthnPolicy::passwordless());
        let unverified = SoftwareAuthenticator::new().with_user_verification(false);
        assert_eq!(
            setup.register(&unverified).map_err(|err| err.kind()),
            Err(WebAuthnErrorKind::UserNotVerified)
        );
        let verified = SoftwareAuthenticator::new().with_backup(BackupState::BackedUp);
        let credential = setup.register(&verified).unwrap();
        assert_eq!(credential.backup, BackupState::BackedUp);
        assert_eq!(
            setup
                .authenticate(&verified.with_user_verification(false), &credential)
                .map_err(|err| err.kind()),
            Err(WebAuthnErrorKind::UserNotVerified)
        );
    }
}
