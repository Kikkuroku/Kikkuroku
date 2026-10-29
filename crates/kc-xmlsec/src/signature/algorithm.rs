use aws_lc_rs::digest;
use kc_model::KeyAlgorithm;

use crate::error::{XmlError, XmlResult};
use crate::vocabulary::EXC_C14N;

/// Signature algorithms of XML signatures (XML Signature 1.1, RFC 6931, RFC 9231): asymmetric
/// ones with SHA-2. SAML's HTTP-Redirect binding names them in `SigAlg` too.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SignatureMethod {
    RsaSha256,
    RsaSha384,
    RsaSha512,
    RsaPssSha256,
    RsaPssSha384,
    RsaPssSha512,
    EcdsaSha256,
    EcdsaSha384,
    EcdsaSha512,
    Ed25519,
}

impl SignatureMethod {
    pub const ALL: [Self; 10] = [
        Self::RsaSha256,
        Self::RsaSha384,
        Self::RsaSha512,
        Self::RsaPssSha256,
        Self::RsaPssSha384,
        Self::RsaPssSha512,
        Self::EcdsaSha256,
        Self::EcdsaSha384,
        Self::EcdsaSha512,
        Self::Ed25519,
    ];

    /// The algorithm identifier.
    pub const fn uri(self) -> &'static str {
        match self {
            Self::RsaSha256 => "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
            Self::RsaSha384 => "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384",
            Self::RsaSha512 => "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512",
            Self::RsaPssSha256 => "http://www.w3.org/2007/05/xmldsig-more#sha256-rsa-MGF1",
            Self::RsaPssSha384 => "http://www.w3.org/2007/05/xmldsig-more#sha384-rsa-MGF1",
            Self::RsaPssSha512 => "http://www.w3.org/2007/05/xmldsig-more#sha512-rsa-MGF1",
            Self::EcdsaSha256 => "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256",
            Self::EcdsaSha384 => "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384",
            Self::EcdsaSha512 => "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512",
            Self::Ed25519 => "http://www.w3.org/2021/04/xmldsig-more#eddsa-ed25519",
        }
    }

    /// The method `uri` identifies; SHA-1, DSA and HMAC methods are none of them.
    pub fn parse(uri: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|method| method.uri() == uri)
    }

    /// The JWS algorithm with the same signature format.
    pub const fn key_algorithm(self) -> KeyAlgorithm {
        match self {
            Self::RsaSha256 => KeyAlgorithm::Rs256,
            Self::RsaSha384 => KeyAlgorithm::Rs384,
            Self::RsaSha512 => KeyAlgorithm::Rs512,
            Self::RsaPssSha256 => KeyAlgorithm::Ps256,
            Self::RsaPssSha384 => KeyAlgorithm::Ps384,
            Self::RsaPssSha512 => KeyAlgorithm::Ps512,
            Self::EcdsaSha256 => KeyAlgorithm::Es256,
            Self::EcdsaSha384 => KeyAlgorithm::Es384,
            Self::EcdsaSha512 => KeyAlgorithm::Es512,
            Self::Ed25519 => KeyAlgorithm::EdDsa,
        }
    }

    /// The method keys of `algorithm` sign with; none for symmetric keys.
    pub fn of_key(algorithm: KeyAlgorithm) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|method| method.key_algorithm() == algorithm)
    }

    /// The digest of the same hash size, for references of signatures by this method.
    pub const fn digest(self) -> DigestMethod {
        match self {
            Self::RsaSha384 | Self::RsaPssSha384 | Self::EcdsaSha384 => DigestMethod::Sha384,
            Self::RsaSha512 | Self::RsaPssSha512 | Self::EcdsaSha512 => DigestMethod::Sha512,
            Self::RsaSha256 | Self::RsaPssSha256 | Self::EcdsaSha256 | Self::Ed25519 => {
                DigestMethod::Sha256
            }
        }
    }

    pub(crate) fn from_uri(uri: &str) -> XmlResult<Self> {
        Self::parse(uri)
            .ok_or_else(|| XmlError::unsupported_algorithm(format!("the signature method {uri}")))
    }
}

/// Digest algorithms of references; SHA-1 is not one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DigestMethod {
    Sha256,
    Sha384,
    Sha512,
}

impl DigestMethod {
    pub const ALL: [Self; 3] = [Self::Sha256, Self::Sha384, Self::Sha512];

    pub const fn uri(self) -> &'static str {
        match self {
            Self::Sha256 => "http://www.w3.org/2001/04/xmlenc#sha256",
            Self::Sha384 => "http://www.w3.org/2001/04/xmldsig-more#sha384",
            Self::Sha512 => "http://www.w3.org/2001/04/xmlenc#sha512",
        }
    }

    pub fn parse(uri: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|method| method.uri() == uri)
    }

    pub fn digest(self, data: &[u8]) -> Vec<u8> {
        let algorithm = match self {
            Self::Sha256 => &digest::SHA256,
            Self::Sha384 => &digest::SHA384,
            Self::Sha512 => &digest::SHA512,
        };
        digest::digest(algorithm, data).as_ref().to_vec()
    }

    pub(crate) fn from_uri(uri: &str) -> XmlResult<Self> {
        Self::parse(uri)
            .ok_or_else(|| XmlError::unsupported_algorithm(format!("the digest method {uri}")))
    }
}

/// The transforms of the references this crate signs and verifies, in this order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Transform {
    EnvelopedSignature,
    /// Also the only canonicalization method of `SignedInfo`.
    ExclusiveC14n,
}

impl Transform {
    pub(crate) const fn uri(self) -> &'static str {
        match self {
            Self::EnvelopedSignature => "http://www.w3.org/2000/09/xmldsig#enveloped-signature",
            Self::ExclusiveC14n => EXC_C14N,
        }
    }
}
