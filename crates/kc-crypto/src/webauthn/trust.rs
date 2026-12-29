use kc_model::{Timestamp, X509Certificate};
use uuid::Uuid;
use x509_parser::prelude::{FromDer, X509Certificate as ParsedCertificate};

use crate::vocabulary::webauthn::{AAGUID_EXTENSION, AAGUID_LEN, DER_OCTET_STRING};
use crate::webauthn::error::{WebAuthnErrorKind, WebAuthnResult};
use crate::x509::{Certificate, CertificateChain, KeyPurpose, TrustAnchors};

/// Whether one of `roots` vouches at `now` for the attestation certificate leading `x5c`, so
/// that `aaguid` names the authenticator's model on more than its own word. Statements without
/// certificates, policies without usable roots and chains that reach none of them are not
/// vouched for. A certificate naming another AAGUID than the authenticator data fails the
/// registration.
pub(crate) fn vouched_for(
    roots: &[X509Certificate],
    x5c: Option<&[Vec<u8>]>,
    aaguid: Uuid,
    now: Timestamp,
) -> WebAuthnResult<bool> {
    let Some(chain) = x5c.and_then(chain_of) else {
        return Ok(false);
    };
    if certified_aaguid(chain.leaf().der())?.is_some_and(|certified| certified != aaguid) {
        return Err(WebAuthnErrorKind::InvalidAttestation.into());
    }
    Ok(anchors_of(roots)
        .is_some_and(|anchors| anchors.verify(&chain, now, KeyPurpose::Any).is_ok()))
}

fn chain_of(x5c: &[Vec<u8>]) -> Option<CertificateChain> {
    x5c.iter()
        .map(|der| Certificate::from_der(der))
        .collect::<Result<Vec<_>, _>>()
        .and_then(CertificateChain::from_certificates)
        .ok()
}

/// The configured roots as trust anchors; none when the policy has no root or one that does
/// not parse.
fn anchors_of(roots: &[X509Certificate]) -> Option<TrustAnchors> {
    if roots.is_empty() {
        return None;
    }
    roots
        .iter()
        .map(|root| Certificate::from_base64(root.as_str()))
        .collect::<Result<Vec<_>, _>>()
        .and_then(TrustAnchors::new)
        .ok()
}

/// Whether every one of `roots` is a certificate that can serve as a trust anchor.
pub fn usable_attestation_roots(roots: &[X509Certificate]) -> bool {
    roots.is_empty() || anchors_of(roots).is_some()
}

/// The AAGUID the certificate `der` carries in `id-fido-gen-ce-aaguid`, if it has the
/// extension: an octet string of 16 bytes.
fn certified_aaguid(der: &[u8]) -> WebAuthnResult<Option<Uuid>> {
    let invalid = || WebAuthnErrorKind::InvalidAttestation;
    let (_, certificate) = ParsedCertificate::from_der(der).map_err(|_| invalid())?;
    certificate
        .extensions()
        .iter()
        .find(|extension| extension.oid.to_id_string() == AAGUID_EXTENSION)
        .map(|extension| {
            let aaguid = match extension.value.split_first_chunk::<2>() {
                Some((&[DER_OCTET_STRING, length], aaguid))
                    if usize::from(length) == AAGUID_LEN =>
                {
                    aaguid
                }
                _ => return Err(invalid().into()),
            };
            Uuid::from_slice(aaguid).map_err(|_| invalid().into())
        })
        .transpose()
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use kc_model::realm::WebAuthnPolicy;
    use kc_model::{AttestationFormat, Timestamp, WebAuthnCredential};
    use url::Url;

    use super::*;
    use crate::webauthn::options::{CreationOptions, UserEntity};
    use crate::webauthn::testkit::SoftwareAuthenticator;
    use crate::webauthn::{Ceremony, Challenge, RelyingParty, register};

    const NOT_A_CERTIFICATE: &str = "bm90IGEgY2VydGlmaWNhdGU=";
    const ORIGIN: &str = "https://login.example";
    const MODEL: Uuid = Uuid::from_u128(0x5eed);

    /// A policy accepting [`MODEL`] under `roots`.
    fn accepting(roots: Vec<X509Certificate>) -> WebAuthnPolicy {
        WebAuthnPolicy {
            acceptable_aaguids: BTreeSet::from([MODEL]),
            attestation_roots: roots,
            ..WebAuthnPolicy::default()
        }
    }

    fn registered(
        policy: &WebAuthnPolicy,
        authenticator: &SoftwareAuthenticator,
    ) -> Result<WebAuthnCredential, WebAuthnErrorKind> {
        let rp = RelyingParty::new(policy, &Url::parse(ORIGIN).unwrap()).unwrap();
        let challenge = Challenge::generate().unwrap();
        let options = CreationOptions::new(
            policy,
            &rp,
            UserEntity::new(b"user", "jane", "jane"),
            &challenge,
            Vec::new(),
        );
        register(
            Ceremony {
                policy,
                relying_party: &rp,
                challenge: &challenge,
                now: Timestamp::now(),
            },
            &authenticator.register(&options, ORIGIN),
        )
        .map_err(|err| err.kind())
    }

    fn certified() -> SoftwareAuthenticator {
        SoftwareAuthenticator::new()
            .with_aaguid(MODEL)
            .with_attestation_certificate()
    }

    #[test]
    fn listed_models_register_under_a_configured_root() {
        let authenticator = certified();
        let root = authenticator.attestation_certificate().unwrap();
        let credential = registered(&accepting(vec![root]), &authenticator).unwrap();
        assert_eq!(credential.aaguid, Some(MODEL));
        assert_eq!(credential.attestation, AttestationFormat::Packed);
    }

    #[test]
    fn an_aaguid_on_the_authenticators_own_word_is_not_listed() {
        let refused = Err(WebAuthnErrorKind::AuthenticatorNotAllowed);
        let root = certified().attestation_certificate().unwrap();
        let trusting = accepting(vec![root]);
        let unattested = SoftwareAuthenticator::new().with_aaguid(MODEL);
        assert_eq!(registered(&trusting, &unattested), refused);
        let self_attested = unattested.with_self_attestation();
        assert_eq!(registered(&trusting, &self_attested), refused);
        assert_eq!(
            registered(&trusting, &certified()),
            refused,
            "a certificate no configured root vouches for"
        );
        assert_eq!(
            registered(&accepting(Vec::new()), &certified()),
            refused,
            "a policy without roots"
        );
        let other_model = SoftwareAuthenticator::new()
            .with_aaguid(Uuid::from_u128(1))
            .with_attestation_certificate();
        let its_root = other_model.attestation_certificate().unwrap();
        assert_eq!(
            registered(&accepting(vec![its_root]), &other_model),
            refused
        );
    }

    #[test]
    fn policies_without_a_list_register_any_statement() {
        let open = WebAuthnPolicy::default();
        assert!(registered(&open, &SoftwareAuthenticator::new()).is_ok());
        assert!(registered(&open, &SoftwareAuthenticator::new().with_self_attestation()).is_ok());
        assert!(registered(&open, &certified()).is_ok());
    }

    #[test]
    fn nothing_is_vouched_for_without_certificates_or_roots() {
        let aaguid = Uuid::from_u128(7);
        let vouched = |x5c: Option<&[Vec<u8>]>| {
            vouched_for(&[], x5c, aaguid, Timestamp::now()).map_err(|err| err.kind())
        };
        assert_eq!(vouched(None), Ok(false));
        let garbage = vec![b"not der".to_vec()];
        assert_eq!(vouched(Some(&garbage)), Ok(false));
    }

    #[test]
    fn roots_that_do_not_parse_are_not_usable() {
        assert!(usable_attestation_roots(&[]));
        assert!(!usable_attestation_roots(&[X509Certificate::new(
            NOT_A_CERTIFICATE
        )]));
    }
}
