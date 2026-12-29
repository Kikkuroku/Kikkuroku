use kc_model::{KeyAlgorithm, Timestamp};
use rcgen::{
    CertificateParams, DistinguishedName, DnType, KeyPair, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256,
    PKCS_ECDSA_P384_SHA384, PKCS_ECDSA_P521_SHA512, PKCS_ED25519, PKCS_RSA_SHA256,
    SignatureAlgorithm,
};
use rustls_pki_types::PrivatePkcs8KeyDer;
use time::OffsetDateTime;

use crate::error::{CryptoError, CryptoResult};
use crate::x509::Certificate;

/// How many years a self-signed certificate is valid from its issue.
const LIFETIME_YEARS: i32 = 10;
const LAST_DAY_OF_EVERY_FEBRUARY: u8 = 28;

/// A self-signed certificate of the private key `pkcs8` of `algorithm`, with `common_name` as
/// subject and issuer, for digital signatures from `issued_at` for ten years. Its serial number
/// derives from the public key, so the same inputs give the same certificate except for
/// ECDSA's randomized signature.
pub(crate) fn self_signed(
    pkcs8: &[u8],
    algorithm: KeyAlgorithm,
    common_name: &str,
    issued_at: Timestamp,
) -> CryptoResult<Certificate> {
    let failed = |_| CryptoError::internal("certificate issuance failed");
    let pair = KeyPair::from_pkcs8_der_and_sign_algo(
        &PrivatePkcs8KeyDer::from(pkcs8),
        certificate_signature(algorithm)?,
    )
    .map_err(|_| CryptoError::invalid_key("the private key does not fit the algorithm"))?;
    let issued = params(common_name, issued_at)?
        .self_signed(&pair)
        .map_err(failed)?;
    Certificate::from_der(issued.der())
        .map_err(|_| CryptoError::internal("issued certificate does not parse"))
}

/// How the certificate of a key of `algorithm` is signed.
fn certificate_signature(algorithm: KeyAlgorithm) -> CryptoResult<&'static SignatureAlgorithm> {
    match algorithm {
        KeyAlgorithm::Rs256
        | KeyAlgorithm::Rs384
        | KeyAlgorithm::Rs512
        | KeyAlgorithm::Ps256
        | KeyAlgorithm::Ps384
        | KeyAlgorithm::Ps512 => Ok(&PKCS_RSA_SHA256),
        KeyAlgorithm::Es256 => Ok(&PKCS_ECDSA_P256_SHA256),
        KeyAlgorithm::Es384 => Ok(&PKCS_ECDSA_P384_SHA384),
        KeyAlgorithm::Es512 => Ok(&PKCS_ECDSA_P521_SHA512),
        KeyAlgorithm::EdDsa => Ok(&PKCS_ED25519),
        KeyAlgorithm::Hs256 | KeyAlgorithm::Hs384 | KeyAlgorithm::Hs512 => Err(
            CryptoError::algorithm_mismatch("symmetric keys have no certificate"),
        ),
    }
}

fn params(common_name: &str, issued_at: Timestamp) -> CryptoResult<CertificateParams> {
    let issued_at = OffsetDateTime::from(issued_at.whole_second());
    let mut subject = DistinguishedName::new();
    subject.push(DnType::CommonName, common_name);
    let mut params = CertificateParams::default();
    params.not_before = issued_at;
    params.not_after = expiry(issued_at)?;
    params.distinguished_name = subject;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    Ok(params)
}

/// The same day [`LIFETIME_YEARS`] later, or the 28th when that February has no 29th.
fn expiry(issued_at: OffsetDateTime) -> CryptoResult<OffsetDateTime> {
    let year = issued_at.year().saturating_add(LIFETIME_YEARS);
    issued_at
        .replace_year(year)
        .or_else(|_| {
            issued_at
                .replace_day(LAST_DAY_OF_EVERY_FEBRUARY)
                .and_then(|day| day.replace_year(year))
        })
        .map_err(|_| CryptoError::internal("certificate expiry out of range"))
}
