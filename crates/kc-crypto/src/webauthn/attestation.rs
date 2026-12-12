use kc_model::AttestationFormat;
use kc_model::realm::CoseAlgorithm;
use rustls_pki_types::{CertificateDer, SignatureVerificationAlgorithm};
use webpki::{EndEntityCert, aws_lc_rs as algorithms};

use crate::vocabulary::webauthn::{U2F_RESERVED_BYTE, attestation_object, format, statement};
use crate::webauthn::authenticator_data::{AttestedCredential, AuthenticatorData};
use crate::webauthn::cbor::{self, Value, entry};
use crate::webauthn::cose::algorithm_of;
use crate::webauthn::error::{WebAuthnError, WebAuthnErrorKind, WebAuthnResult};

/// An attestation object (WebAuthn section 6.5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AttestationObject {
    pub(crate) format: String,
    pub(crate) statement: Vec<(Value, Value)>,
    pub(crate) authenticator_data: Vec<u8>,
}

impl AttestationObject {
    pub(crate) fn parse(bytes: &[u8]) -> WebAuthnResult<Self> {
        let value = cbor::decode(bytes)?;
        let entries = value.as_map().ok_or(WebAuthnError::malformed())?;
        let member = |name: &str| entry(entries, &Value::Text(name.to_owned()));
        Ok(Self {
            format: member(attestation_object::FORMAT)
                .and_then(Value::as_text)
                .ok_or(WebAuthnError::malformed())?
                .to_owned(),
            statement: member(attestation_object::STATEMENT)
                .and_then(Value::as_map)
                .ok_or(WebAuthnError::malformed())?
                .to_vec(),
            authenticator_data: member(attestation_object::AUTHENTICATOR_DATA)
                .and_then(Value::as_bytes)
                .ok_or(WebAuthnError::malformed())?
                .to_vec(),
        })
    }
}

/// What an attestation statement signs over besides the authenticator data.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Signed<'a> {
    pub(crate) authenticator_data: &'a [u8],
    pub(crate) parsed: &'a AuthenticatorData<'a>,
    pub(crate) attested: &'a AttestedCredential<'a>,
    pub(crate) client_data_hash: &'a [u8],
}

/// A statement whose signature holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Attested {
    pub(crate) format: AttestationFormat,
    /// The certificates of a `packed` statement, the one that signed it first. Who vouches
    /// for them is not checked here. A `fido-u2f` statement has none to offer: U2F
    /// authenticators have no AAGUID a certificate could vouch for.
    pub(crate) x5c: Option<Vec<Vec<u8>>>,
}

/// Verifies the signature of the statement of `object`. Trust anchors are not consulted: see
/// [`crate::webauthn::trust`].
pub(crate) fn verify(object: &AttestationObject, signed: Signed<'_>) -> WebAuthnResult<Attested> {
    let unattested = |format| Attested { format, x5c: None };
    match object.format.as_str() {
        format::NONE if object.statement.is_empty() => Ok(unattested(AttestationFormat::None)),
        format::NONE => Err(WebAuthnErrorKind::InvalidAttestation.into()),
        format::PACKED => packed(&object.statement, signed).map(|x5c| Attested {
            format: AttestationFormat::Packed,
            x5c,
        }),
        format::FIDO_U2F => {
            fido_u2f(&object.statement, signed).map(|()| unattested(AttestationFormat::FidoU2f))
        }
        _ => Err(WebAuthnErrorKind::UnsupportedAttestation.into()),
    }
}

/// The `packed` format (WebAuthn section 8.2): self attestation with the credential key, or a
/// signature by the first certificate of `x5c`, which is returned.
fn packed(
    statement: &[(Value, Value)],
    signed: Signed<'_>,
) -> WebAuthnResult<Option<Vec<Vec<u8>>>> {
    let algorithm = member(statement, statement::ALGORITHM)
        .and_then(Value::as_integer)
        .and_then(|id| i64::try_from(id).ok())
        .ok_or(WebAuthnErrorKind::InvalidAttestation)?;
    let algorithm = algorithm_of(algorithm).ok_or(WebAuthnErrorKind::UnsupportedAlgorithm)?;
    let signature = signature(statement)?;
    let message = [signed.authenticator_data, signed.client_data_hash].concat();
    match certificates(statement)? {
        Some(chain) => {
            let leaf = chain.first().ok_or(WebAuthnErrorKind::InvalidAttestation)?;
            verify_with_certificate(leaf, algorithm, &message, signature)?;
            Ok(Some(chain.into_iter().map(<[u8]>::to_vec).collect()))
        }
        None if algorithm == signed.attested.key.algorithm() => signed
            .attested
            .key
            .verify(&message, signature)
            .map(|()| None)
            .map_err(|_| WebAuthnErrorKind::InvalidAttestation.into()),
        None => Err(WebAuthnErrorKind::InvalidAttestation.into()),
    }
}

/// The `fido-u2f` format (WebAuthn section 8.6): one P-256 certificate signs the U2F
/// registration data.
fn fido_u2f(statement: &[(Value, Value)], signed: Signed<'_>) -> WebAuthnResult<()> {
    let signature = signature(statement)?;
    let point = signed
        .attested
        .key
        .p256_point()
        .ok_or(WebAuthnErrorKind::InvalidAttestation)?;
    let certificate = match certificates(statement)?.as_deref() {
        Some([certificate]) => *certificate,
        _ => return Err(WebAuthnErrorKind::InvalidAttestation.into()),
    };
    let message = [
        &[U2F_RESERVED_BYTE][..],
        signed.parsed.rp_id_hash,
        signed.client_data_hash,
        signed.attested.credential_id,
        point,
    ]
    .concat();
    verify_with_certificate(certificate, CoseAlgorithm::Es256, &message, signature)
}

fn member<'a>(statement: &'a [(Value, Value)], name: &str) -> Option<&'a Value> {
    entry(statement, &Value::Text(name.to_owned()))
}

fn signature(statement: &[(Value, Value)]) -> WebAuthnResult<&[u8]> {
    member(statement, statement::SIGNATURE)
        .and_then(Value::as_bytes)
        .ok_or(WebAuthnErrorKind::InvalidAttestation.into())
}

/// The DER certificates of `x5c`, when present.
fn certificates(statement: &[(Value, Value)]) -> WebAuthnResult<Option<Vec<&[u8]>>> {
    member(statement, statement::CERTIFICATES)
        .map(|value| {
            value
                .as_array()
                .ok_or(WebAuthnErrorKind::InvalidAttestation)?
                .iter()
                .map(|certificate| {
                    certificate
                        .as_bytes()
                        .ok_or(WebAuthnErrorKind::InvalidAttestation.into())
                })
                .collect()
        })
        .transpose()
}

fn verify_with_certificate(
    der: &[u8],
    algorithm: CoseAlgorithm,
    message: &[u8],
    signature: &[u8],
) -> WebAuthnResult<()> {
    let der = CertificateDer::from(der);
    let certificate =
        EndEntityCert::try_from(&der).map_err(|_| WebAuthnErrorKind::InvalidAttestation)?;
    certificate
        .verify_signature(certificate_algorithm(algorithm), message, signature)
        .map_err(|_| WebAuthnErrorKind::InvalidAttestation.into())
}

fn certificate_algorithm(algorithm: CoseAlgorithm) -> &'static dyn SignatureVerificationAlgorithm {
    match algorithm {
        CoseAlgorithm::Es256 => algorithms::ECDSA_P256_SHA256,
        CoseAlgorithm::Es384 => algorithms::ECDSA_P384_SHA384,
        CoseAlgorithm::Es512 => algorithms::ECDSA_P521_SHA512,
        CoseAlgorithm::Rs256 => algorithms::RSA_PKCS1_2048_8192_SHA256,
        CoseAlgorithm::Ps256 => algorithms::RSA_PSS_2048_8192_SHA256_LEGACY_KEY,
        CoseAlgorithm::EdDsa => algorithms::ED25519,
    }
}
