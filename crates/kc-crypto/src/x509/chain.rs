use std::fmt;
use std::time::Duration;

use kc_model::Timestamp;
use rustls_pki_types::{CertificateDer, TrustAnchor, UnixTime};
use serde::de::{self, Deserializer};
use serde::{Deserialize, Serialize, Serializer};
use webpki::{
    ALL_VERIFICATION_ALGS, EndEntityCert, ExtendedKeyUsageValidator, KeyPurposeIdIter, KeyUsage,
    VerifiedPath, anchor_from_trusted_cert,
};

use crate::encoding::pem_blocks;
use crate::vocabulary::pem::CERTIFICATE;
use crate::x509::certificate::{BasicConstraints, Certificate};
use crate::x509::error::{X509Error, X509ErrorKind, X509Result};

/// The certificates a party presents: its own (the leaf) first, then certificates that may
/// lead to a trust anchor. Serialized as `x5c` (RFC 7517 section 4.7): an array of the
/// standard base64 of each DER.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CertificateChain {
    leaf: Certificate,
    intermediates: Vec<Certificate>,
}

/// Certificates trusted to issue others, or to stand for themselves (see
/// [`TrustAnchors::verify`]).
#[derive(Clone)]
pub struct TrustAnchors {
    certificates: Vec<Certificate>,
    anchors: Vec<TrustAnchor<'static>>,
}

/// What the leaf of a chain is accepted for (RFC 5280 section 4.2.1.12).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KeyPurpose {
    /// Any extended key usage.
    Any,
    /// TLS client authentication: every certificate on the path with an extended key usage
    /// extension lists `id-kp-clientAuth`.
    ClientAuth,
}

/// The certificates from a leaf to the trust anchor that vouches for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedPath<'a> {
    leaf: &'a Certificate,
    intermediates: Vec<&'a Certificate>,
    anchor: &'a Certificate,
}

struct Purpose(KeyPurpose);

impl CertificateChain {
    pub fn new(leaf: Certificate, intermediates: Vec<Certificate>) -> Self {
        Self {
            leaf,
            intermediates,
        }
    }

    /// The certificates in order, the leaf first; fails when there is none.
    pub fn from_certificates(certificates: Vec<Certificate>) -> X509Result<Self> {
        let mut certificates = certificates.into_iter();
        certificates
            .next()
            .map(|leaf| Self::new(leaf, certificates.collect()))
            .ok_or_else(X509Error::malformed)
    }

    /// Every `CERTIFICATE` block of `pem` (RFC 7468), the leaf first; text around the blocks is
    /// ignored.
    pub fn from_pem(pem: &str) -> X509Result<Self> {
        certificates_in(pem).and_then(Self::from_certificates)
    }

    pub fn leaf(&self) -> &Certificate {
        &self.leaf
    }

    /// The certificates after the leaf, in order.
    pub fn intermediates(&self) -> &[Certificate] {
        &self.intermediates
    }

    /// The leaf, then the intermediates.
    pub fn iter(&self) -> impl Iterator<Item = &Certificate> {
        [&self.leaf].into_iter().chain(&self.intermediates)
    }
}

impl From<Certificate> for CertificateChain {
    fn from(leaf: Certificate) -> Self {
        Self::new(leaf, Vec::new())
    }
}

impl Serialize for CertificateChain {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(self.iter().map(Certificate::to_base64))
    }
}

impl<'de> Deserialize<'de> for CertificateChain {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Vec::<String>::deserialize(deserializer)?
            .iter()
            .map(|encoded| Certificate::from_base64(encoded))
            .collect::<X509Result<Vec<_>>>()
            .and_then(Self::from_certificates)
            .map_err(de::Error::custom)
    }
}

impl TrustAnchors {
    pub fn new(certificates: Vec<Certificate>) -> X509Result<Self> {
        let anchors = certificates
            .iter()
            .map(|certificate| {
                anchor_from_trusted_cert(&CertificateDer::from(certificate.der()))
                    .map(|anchor| anchor.to_owned())
                    .map_err(|_| X509Error::malformed())
            })
            .collect::<X509Result<Vec<_>>>()?;
        Ok(Self {
            certificates,
            anchors,
        })
    }

    /// Every `CERTIFICATE` block of `pem` (RFC 7468); text around the blocks is ignored.
    pub fn from_pem(pem: &str) -> X509Result<Self> {
        certificates_in(pem).and_then(Self::new)
    }

    pub fn certificates(&self) -> &[Certificate] {
        &self.certificates
    }

    /// The trusted certificates as anchors, e.g. for a TLS client's root store.
    pub fn anchors(&self) -> &[TrustAnchor<'static>] {
        &self.anchors
    }

    /// The path from `chain`'s leaf to one of these anchors, valid at `at` for `purpose`.
    ///
    /// A leaf whose thumbprint equals a trusted certificate's stands for itself, the way
    /// self-signed certificates are trusted: only its validity at `at` is checked. Any other
    /// leaf needs a path through `chain`'s intermediates, in any order, to the subject and key
    /// of a trusted certificate. Every certificate on the path must be valid at `at`, signed by
    /// the next one, an authority unless it is the leaf, within the path length and name
    /// constraints of its issuers and the path length of the anchor, and allow `purpose`. The
    /// anchor's validity and other extensions are not checked.
    pub fn verify<'a>(
        &'a self,
        chain: &'a CertificateChain,
        at: Timestamp,
        purpose: KeyPurpose,
    ) -> X509Result<TrustedPath<'a>> {
        let leaf = chain.leaf();
        match self
            .certificates
            .iter()
            .find(|trusted| trusted.thumbprint() == leaf.thumbprint())
        {
            Some(anchor) => leaf.validity().check(at).map(|()| TrustedPath {
                leaf,
                intermediates: Vec::new(),
                anchor,
            }),
            None => self.build_path(chain, at, purpose),
        }
    }

    fn build_path<'a>(
        &'a self,
        chain: &'a CertificateChain,
        at: Timestamp,
        purpose: KeyPurpose,
    ) -> X509Result<TrustedPath<'a>> {
        let leaf = CertificateDer::from(chain.leaf().der());
        let end_entity = EndEntityCert::try_from(&leaf).map_err(|error| rejected(&error))?;
        let intermediates: Vec<CertificateDer<'_>> = chain
            .intermediates()
            .iter()
            .map(|certificate| CertificateDer::from(certificate.der()))
            .collect();
        let within_anchor_path_length = |path: &VerifiedPath<'_>| {
            let length = path.intermediate_certificates().count();
            match self
                .certificate_of(path.anchor())
                .map(Certificate::basic_constraints)
            {
                Some(BasicConstraints::Authority {
                    max_path_length: Some(max),
                }) if u32::try_from(length).map_or(true, |length| length > max) => {
                    Err(webpki::Error::PathLenConstraintViolated)
                }
                _ => Ok(()),
            }
        };
        let path = end_entity
            .verify_for_usage(
                ALL_VERIFICATION_ALGS,
                &self.anchors,
                &intermediates,
                unix_time(at),
                Purpose(purpose),
                None,
                Some(&within_anchor_path_length),
            )
            .map_err(|error| rejected(&error))?;
        let anchor = self.certificate_of(path.anchor());
        let issuers = path
            .intermediate_certificates()
            .map(|issuer| {
                chain
                    .intermediates()
                    .iter()
                    .find(|certificate| certificate.der() == issuer.der().as_ref())
            })
            .collect::<Option<Vec<_>>>();
        anchor
            .zip(issuers)
            .map(|(anchor, intermediates)| TrustedPath {
                leaf: chain.leaf(),
                intermediates,
                anchor,
            })
            .ok_or(X509ErrorKind::UntrustedIssuer.into())
    }

    fn certificate_of(&self, anchor: &TrustAnchor<'_>) -> Option<&Certificate> {
        self.anchors
            .iter()
            .position(|candidate| candidate == anchor)
            .and_then(|index| self.certificates.get(index))
    }
}

impl fmt::Debug for TrustAnchors {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TrustAnchors")
            .field("certificates", &self.certificates)
            .finish_non_exhaustive()
    }
}

impl<'a> TrustedPath<'a> {
    pub fn leaf(&self) -> &'a Certificate {
        self.leaf
    }

    /// From the leaf's issuer towards the anchor; empty when the leaf stands for itself or an
    /// anchor issued it.
    pub fn intermediates(&self) -> &[&'a Certificate] {
        &self.intermediates
    }

    /// The trusted certificate the path ends at; the leaf's twin when the leaf stands for
    /// itself.
    pub fn anchor(&self) -> &'a Certificate {
        self.anchor
    }
}

impl ExtendedKeyUsageValidator for Purpose {
    fn validate(&self, mut purposes: KeyPurposeIdIter<'_, '_>) -> Result<(), webpki::Error> {
        match self.0 {
            KeyPurpose::Any => purposes.try_for_each(|purpose| purpose.map(drop)),
            KeyPurpose::ClientAuth => KeyUsage::client_auth().validate(purposes),
        }
    }
}

fn certificates_in(pem: &str) -> X509Result<Vec<Certificate>> {
    pem_blocks(pem, CERTIFICATE)
        .map_err(|_| X509Error::malformed())?
        .iter()
        .map(|der| Certificate::from_der(der))
        .collect()
}

fn unix_time(at: Timestamp) -> UnixTime {
    UnixTime::since_unix_epoch(Duration::from_secs(
        u64::try_from(at.unix_seconds()).unwrap_or_default(),
    ))
}

fn rejected(error: &webpki::Error) -> X509Error {
    use webpki::Error;
    X509Error::new(match error {
        Error::CertExpired { .. } => X509ErrorKind::Expired,
        Error::CertNotValidYet { .. } => X509ErrorKind::NotYetValid,
        Error::InvalidSignatureForPublicKey
        | Error::SignatureAlgorithmMismatch
        | Error::UnsupportedSignatureAlgorithmContext(_)
        | Error::UnsupportedSignatureAlgorithmForPublicKeyContext(_) => {
            X509ErrorKind::InvalidSignature
        }
        Error::CaUsedAsEndEntity
        | Error::EndEntityUsedAsCa
        | Error::PathLenConstraintViolated
        | Error::NameConstraintViolation => X509ErrorKind::ConstraintViolated,
        Error::RequiredEkuNotFoundContext(_) => X509ErrorKind::PurposeNotAllowed,
        Error::BadDer
        | Error::BadDerTime
        | Error::TrailingData(_)
        | Error::InvalidCertValidity
        | Error::UnsupportedCertVersion
        | Error::UnsupportedCriticalExtension
        | Error::MalformedExtensions
        | Error::ExtensionValueInvalid
        | Error::EmptyEkuExtension => X509ErrorKind::Malformed,
        _ => X509ErrorKind::UntrustedIssuer,
    })
}
