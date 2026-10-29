use aws_lc_rs::aead;
use aws_lc_rs::rsa::{
    OAEP_SHA1_MGF1SHA1, OAEP_SHA256_MGF1SHA256, OAEP_SHA384_MGF1SHA384, OAEP_SHA512_MGF1SHA512,
    OaepAlgorithm,
};

use crate::error::{XmlError, XmlResult};
use crate::signature::DigestMethod;

/// How encrypted data is encrypted: AES-GCM (XML Encryption 1.1). AES-CBC, open to padding
/// oracles, and 3DES are not among them.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum DataEncryption {
    Aes128Gcm,
    Aes192Gcm,
    #[default]
    Aes256Gcm,
}

impl DataEncryption {
    pub const ALL: [Self; 3] = [Self::Aes128Gcm, Self::Aes192Gcm, Self::Aes256Gcm];

    pub const fn uri(self) -> &'static str {
        match self {
            Self::Aes128Gcm => "http://www.w3.org/2009/xmlenc11#aes128-gcm",
            Self::Aes192Gcm => "http://www.w3.org/2009/xmlenc11#aes192-gcm",
            Self::Aes256Gcm => "http://www.w3.org/2009/xmlenc11#aes256-gcm",
        }
    }

    pub fn parse(uri: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|method| method.uri() == uri)
    }

    pub(crate) fn from_uri(uri: &str) -> XmlResult<Self> {
        Self::parse(uri)
            .ok_or_else(|| XmlError::unsupported_algorithm(format!("the encryption method {uri}")))
    }

    pub(crate) fn algorithm(self) -> &'static aead::Algorithm {
        match self {
            Self::Aes128Gcm => &aead::AES_128_GCM,
            Self::Aes192Gcm => &aead::AES_192_GCM,
            Self::Aes256Gcm => &aead::AES_256_GCM,
        }
    }
}

/// The hash of RSA-OAEP's digest and of its mask generation function, which must be the same.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum OaepHash {
    Sha1,
    Sha256,
    Sha384,
    Sha512,
}

impl OaepHash {
    const ALL: [Self; 4] = [Self::Sha1, Self::Sha256, Self::Sha384, Self::Sha512];

    /// The digest method naming this hash (`ds:DigestMethod` in `xenc:EncryptionMethod`).
    pub(crate) const fn digest_uri(self) -> &'static str {
        match self {
            Self::Sha1 => "http://www.w3.org/2000/09/xmldsig#sha1",
            Self::Sha256 => DigestMethod::Sha256.uri(),
            Self::Sha384 => DigestMethod::Sha384.uri(),
            Self::Sha512 => DigestMethod::Sha512.uri(),
        }
    }

    /// The mask generation function with this hash (`xenc11:MGF`).
    pub(crate) const fn mgf_uri(self) -> &'static str {
        match self {
            Self::Sha1 => "http://www.w3.org/2009/xmlenc11#mgf1sha1",
            Self::Sha256 => "http://www.w3.org/2009/xmlenc11#mgf1sha256",
            Self::Sha384 => "http://www.w3.org/2009/xmlenc11#mgf1sha384",
            Self::Sha512 => "http://www.w3.org/2009/xmlenc11#mgf1sha512",
        }
    }

    pub(crate) fn from_digest_uri(uri: &str) -> XmlResult<Self> {
        Self::ALL
            .into_iter()
            .find(|hash| hash.digest_uri() == uri)
            .ok_or_else(|| XmlError::unsupported_algorithm(format!("the OAEP digest {uri}")))
    }

    pub(crate) fn from_mgf_uri(uri: &str) -> XmlResult<Self> {
        Self::ALL
            .into_iter()
            .find(|hash| hash.mgf_uri() == uri)
            .ok_or_else(|| XmlError::unsupported_algorithm(format!("the OAEP mask function {uri}")))
    }

    /// The same hash as `kc-crypto` names it.
    pub(crate) const fn of_crypto(self) -> kc_crypto::OaepHash {
        match self {
            Self::Sha1 => kc_crypto::OaepHash::Sha1,
            Self::Sha256 => kc_crypto::OaepHash::Sha256,
            Self::Sha384 => kc_crypto::OaepHash::Sha384,
            Self::Sha512 => kc_crypto::OaepHash::Sha512,
        }
    }

    pub(crate) fn algorithm(self) -> &'static OaepAlgorithm {
        match self {
            Self::Sha1 => &OAEP_SHA1_MGF1SHA1,
            Self::Sha256 => &OAEP_SHA256_MGF1SHA256,
            Self::Sha384 => &OAEP_SHA384_MGF1SHA384,
            Self::Sha512 => &OAEP_SHA512_MGF1SHA512,
        }
    }
}

/// How the data key is encrypted for the recipient: RSA-OAEP. RSA PKCS #1 v1.5 is not among
/// them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum KeyTransport {
    /// `xmlenc#rsa-oaep-mgf1p`: the mask function always uses SHA-1.
    RsaOaepMgf1p,
    /// `xmlenc11#rsa-oaep`: digest and mask function named apart.
    RsaOaep,
}

impl KeyTransport {
    const ALL: [Self; 2] = [Self::RsaOaepMgf1p, Self::RsaOaep];

    pub(crate) const fn uri(self) -> &'static str {
        match self {
            Self::RsaOaepMgf1p => "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p",
            Self::RsaOaep => "http://www.w3.org/2009/xmlenc11#rsa-oaep",
        }
    }

    pub(crate) fn from_uri(uri: &str) -> XmlResult<Self> {
        Self::ALL
            .into_iter()
            .find(|transport| transport.uri() == uri)
            .ok_or_else(|| XmlError::unsupported_algorithm(format!("the key transport {uri}")))
    }

    /// The OAEP hash of a key encrypted this way with the digest `digest` and the mask
    /// function `mgf` (each SHA-1 when not named); only matching hashes are supported.
    pub(crate) fn hash(
        self,
        digest: Option<OaepHash>,
        mgf: Option<OaepHash>,
    ) -> XmlResult<OaepHash> {
        let digest = digest.unwrap_or(OaepHash::Sha1);
        let mgf = match (self, mgf) {
            (Self::RsaOaepMgf1p, Some(_)) => {
                return Err(XmlError::unsupported_algorithm(
                    "a mask function for rsa-oaep-mgf1p",
                ));
            }
            (Self::RsaOaepMgf1p, None) => OaepHash::Sha1,
            (Self::RsaOaep, mgf) => mgf.unwrap_or(OaepHash::Sha1),
        };
        if digest == mgf {
            Ok(digest)
        } else {
            Err(XmlError::unsupported_algorithm(
                "RSA-OAEP with different digest and mask function hashes",
            ))
        }
    }
}
