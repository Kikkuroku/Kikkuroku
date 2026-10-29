use std::fmt;
use std::hash::{Hash, Hasher};
use std::sync::Arc;

use chrono::DateTime;
use data_encoding::HEXLOWER;
use kc_model::{KeyAlgorithm, Timestamp};
use x509_parser::certificate::{self, X509Certificate};
use x509_parser::oid_registry::{
    OID_EC_P256, OID_KEY_TYPE_EC_PUBLIC_KEY, OID_NIST_EC_P384, OID_NIST_EC_P521,
    OID_PKCS1_RSAENCRYPTION, OID_SIG_ED25519,
};
use x509_parser::parse_x509_certificate;
use x509_parser::time::ASN1Time;
use x509_parser::x509::SubjectPublicKeyInfo;

use crate::encoding::{base64, base64url, from_base64, pem_blocks, to_pem};
use crate::error::{CryptoError, CryptoResult};
use crate::jwk::{EcCurve, Jwk, JwkParams, OkpCurve, without_leading_zeros};
use crate::jws::VerificationKey;
use crate::vocabulary::jwk::UNCOMPRESSED_POINT;
use crate::vocabulary::pem::CERTIFICATE;
use crate::x509::alt_name::SubjectAltName;
use crate::x509::error::{X509Error, X509ErrorKind, X509Result};
use crate::x509::name::DistinguishedName;
use crate::x509::thumbprint::CertificateThumbprint;

/// A parsed X.509 certificate (RFC 5280). Parsing reads its fields; it does not establish
/// trust, which is what [`TrustAnchors::verify`](crate::x509::TrustAnchors::verify) does.
/// Certificates are equal when their DER is; clones share the parsed fields.
#[derive(Clone)]
pub struct Certificate(Arc<Fields>);

struct Fields {
    der: Vec<u8>,
    subject: DistinguishedName,
    issuer: DistinguishedName,
    serial_number: Vec<u8>,
    validity: Validity,
    alt_names: Vec<SubjectAltName>,
    basic_constraints: BasicConstraints,
    public_key: Option<JwkParams>,
    public_key_info: Vec<u8>,
    thumbprint: CertificateThumbprint,
}

/// The period a certificate is valid in, both ends included.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Validity {
    not_before: Timestamp,
    not_after: Timestamp,
}

/// Whether a certificate may issue others (RFC 5280 section 4.2.1.9).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BasicConstraints {
    /// No basic constraints, or `cA` false.
    EndEntity,
    /// A certificate authority; `max_path_length` limits the intermediates below it.
    Authority { max_path_length: Option<u32> },
}

impl Certificate {
    /// One DER certificate; trailing bytes are rejected.
    pub fn from_der(der: &[u8]) -> X509Result<Self> {
        let (rest, certificate) =
            parse_x509_certificate(der).map_err(|_| X509Error::malformed())?;
        if !rest.is_empty() {
            return Err(X509Error::malformed());
        }
        Ok(Self(Arc::new(Fields {
            der: der.to_vec(),
            subject: DistinguishedName::from_x509(certificate.subject())?,
            issuer: DistinguishedName::from_x509(certificate.issuer())?,
            serial_number: certificate.raw_serial().to_vec(),
            validity: Validity::from_x509(certificate.validity())?,
            alt_names: alt_names(&certificate)?,
            basic_constraints: basic_constraints(&certificate)?,
            public_key: public_key(certificate.public_key()),
            public_key_info: certificate.public_key().raw.to_vec(),
            thumbprint: CertificateThumbprint::of(der),
        })))
    }

    /// Exactly one `CERTIFICATE` block (RFC 7468); text around it is ignored.
    pub fn from_pem(pem: &str) -> X509Result<Self> {
        pem_blocks(pem, CERTIFICATE)
            .ok()
            .and_then(|blocks| <[Vec<u8>; 1]>::try_from(blocks).ok())
            .ok_or_else(X509Error::malformed)
            .and_then(|[der]| Self::from_der(&der))
    }

    /// The standard base64 of the DER, as in `x5c` (RFC 7517 section 4.7) and the
    /// `Client-Cert` header (RFC 9440).
    pub fn from_base64(text: &str) -> X509Result<Self> {
        from_base64(text)
            .map_err(|_| X509Error::malformed())
            .and_then(|der| Self::from_der(&der))
    }

    pub fn der(&self) -> &[u8] {
        &self.0.der
    }

    /// The DER of the subject's `SubjectPublicKeyInfo` (RFC 5280 section 4.1.2.7).
    pub fn public_key_info(&self) -> &[u8] {
        &self.0.public_key_info
    }

    pub fn to_pem(&self) -> String {
        to_pem(CERTIFICATE, self.der())
    }

    pub fn to_base64(&self) -> String {
        base64(self.der())
    }

    pub fn subject(&self) -> &DistinguishedName {
        &self.0.subject
    }

    pub fn issuer(&self) -> &DistinguishedName {
        &self.0.issuer
    }

    /// Big-endian, as encoded.
    pub fn serial_number(&self) -> &[u8] {
        &self.0.serial_number
    }

    /// The serial number in lowercase hexadecimal.
    pub fn serial_number_hex(&self) -> String {
        HEXLOWER.encode(self.serial_number())
    }

    pub fn validity(&self) -> Validity {
        self.0.validity
    }

    /// The DNS, URI, e-mail and IP names of the subject alternative name extension, in order.
    pub fn alt_names(&self) -> &[SubjectAltName] {
        &self.0.alt_names
    }

    pub fn basic_constraints(&self) -> BasicConstraints {
        self.0.basic_constraints
    }

    pub fn thumbprint(&self) -> &CertificateThumbprint {
        &self.0.thumbprint
    }

    /// The subject's public key as a JWK without `kid`, `alg`, `use` and `x5c`, for RSA, EC
    /// P-256, P-384, P-521 and Ed25519 keys.
    pub fn public_jwk(&self) -> X509Result<Jwk> {
        self.0
            .public_key
            .clone()
            .map(|params| Jwk {
                params,
                kid: None,
                alg: None,
                usage: None,
                x5c: None,
            })
            .ok_or(X509Error::new(X509ErrorKind::UnsupportedKey))
    }
}

impl VerificationKey for Certificate {
    fn verify_signature(
        &self,
        algorithm: KeyAlgorithm,
        message: &[u8],
        signature: &[u8],
    ) -> CryptoResult<()> {
        self.public_jwk()
            .map_err(|_| CryptoError::invalid_key("the certificate's key type is not supported"))?
            .verify_signature(algorithm, message, signature)
    }
}

impl PartialEq for Certificate {
    fn eq(&self, other: &Self) -> bool {
        self.der() == other.der()
    }
}

impl Eq for Certificate {}

impl Hash for Certificate {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.der().hash(state);
    }
}

impl fmt::Debug for Certificate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Certificate")
            .field("subject", &self.subject().to_string())
            .field("issuer", &self.issuer().to_string())
            .field("thumbprint", self.thumbprint())
            .finish_non_exhaustive()
    }
}

impl Validity {
    fn from_x509(validity: &certificate::Validity) -> X509Result<Self> {
        Ok(Self {
            not_before: timestamp(validity.not_before)?,
            not_after: timestamp(validity.not_after)?,
        })
    }

    pub fn not_before(&self) -> Timestamp {
        self.not_before
    }

    pub fn not_after(&self) -> Timestamp {
        self.not_after
    }

    pub fn contains(&self, at: Timestamp) -> bool {
        self.not_before <= at && at <= self.not_after
    }

    pub(crate) fn check(&self, at: Timestamp) -> X509Result<()> {
        if at < self.not_before {
            Err(X509ErrorKind::NotYetValid.into())
        } else if at > self.not_after {
            Err(X509ErrorKind::Expired.into())
        } else {
            Ok(())
        }
    }
}

fn timestamp(time: ASN1Time) -> X509Result<Timestamp> {
    DateTime::from_timestamp(time.timestamp(), 0).ok_or_else(X509Error::malformed)
}

fn alt_names(certificate: &X509Certificate<'_>) -> X509Result<Vec<SubjectAltName>> {
    certificate
        .subject_alternative_name()
        .map_err(|_| X509Error::malformed())?
        .map_or_else(
            || Ok(Vec::new()),
            |extension| {
                extension
                    .value
                    .general_names
                    .iter()
                    .filter_map(SubjectAltName::from_general_name)
                    .collect()
            },
        )
}

fn basic_constraints(certificate: &X509Certificate<'_>) -> X509Result<BasicConstraints> {
    certificate
        .basic_constraints()
        .map_err(|_| X509Error::malformed())
        .map(
            |extension| match extension.map(|extension| extension.value) {
                Some(constraints) if constraints.ca => BasicConstraints::Authority {
                    max_path_length: constraints.path_len_constraint,
                },
                _ => BasicConstraints::EndEntity,
            },
        )
}

/// `None` for key types and curves without a JWK representation here.
fn public_key(info: &SubjectPublicKeyInfo<'_>) -> Option<JwkParams> {
    let algorithm = &info.algorithm.algorithm;
    let key = info.subject_public_key.data.as_ref();
    if *algorithm == OID_PKCS1_RSAENCRYPTION {
        rsa_params(info)
    } else if *algorithm == OID_KEY_TYPE_EC_PUBLIC_KEY {
        ec_curve(info).and_then(|curve| ec_params(curve, key))
    } else if *algorithm == OID_SIG_ED25519 {
        Some(JwkParams::Okp {
            crv: OkpCurve::Ed25519,
            x: base64url(key),
        })
    } else {
        None
    }
}

fn rsa_params(info: &SubjectPublicKeyInfo<'_>) -> Option<JwkParams> {
    match info.parsed().ok()? {
        x509_parser::public_key::PublicKey::RSA(key) => Some(JwkParams::Rsa {
            n: base64url(without_leading_zeros(key.modulus)),
            e: base64url(without_leading_zeros(key.exponent)),
        }),
        _ => None,
    }
}

fn ec_curve(info: &SubjectPublicKeyInfo<'_>) -> Option<EcCurve> {
    let curve = info.algorithm.parameters.as_ref()?.as_oid().ok()?;
    [
        (OID_EC_P256, EcCurve::P256),
        (OID_NIST_EC_P384, EcCurve::P384),
        (OID_NIST_EC_P521, EcCurve::P521),
    ]
    .into_iter()
    .find(|(oid, _)| *oid == curve)
    .map(|(_, curve)| curve)
}

/// Uncompressed points only (SEC 1 section 2.3.3).
fn ec_params(curve: EcCurve, point: &[u8]) -> Option<JwkParams> {
    point
        .split_first()
        .filter(|(form, _)| **form == UNCOMPRESSED_POINT)
        .and_then(|(_, coordinates)| coordinates.split_at_checked(curve.coordinate_len()))
        .filter(|(x, y)| x.len() == y.len())
        .map(|(x, y)| JwkParams::Ec {
            crv: curve,
            x: base64url(x),
            y: base64url(y),
        })
}
