use chrono::Utc;
use kc_crypto::x509::Certificate;
use kc_crypto::{SigningKey, base64, generate_key};
use kc_model::{KeyAlgorithm, RealmId, RealmKeyId, TenantContext, TenantId};
use miniz_oxide::deflate::compress_to_vec;
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};

pub(crate) const RSA_SHA256: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
const DEFLATE_LEVEL: u8 = 6;

pub(crate) fn signing_key() -> SigningKey {
    let realm = TenantContext::new(TenantId::generate()).realm(RealmId::generate());
    let key = generate_key(
        RealmKeyId::generate(),
        realm,
        KeyAlgorithm::Rs256,
        Utc::now(),
    )
    .unwrap();
    SigningKey::load(&key).unwrap()
}

pub(crate) fn certificate(key: &SigningKey) -> Certificate {
    key.certificate().unwrap().clone()
}

pub(crate) fn encoded(value: &str) -> String {
    utf8_percent_encode(value, NON_ALPHANUMERIC).to_string()
}

pub(crate) fn deflated(xml: &str) -> String {
    encoded(&base64(&compress_to_vec(xml.as_bytes(), DEFLATE_LEVEL)))
}

/// The query of `xml` as a `SAMLRequest` with the relay state and, with a key, `SigAlg` and
/// `Signature`.
pub(crate) fn redirect(xml: &str, relay_state: Option<&str>, key: Option<&SigningKey>) -> String {
    let unsigned = [
        Some(format!("SAMLRequest={}", deflated(xml))),
        relay_state.map(|relay_state| format!("RelayState={relay_state}")),
    ]
    .into_iter()
    .flatten()
    .collect::<Vec<_>>()
    .join("&");
    match key {
        None => unsigned,
        Some(key) => {
            let signed = format!("{unsigned}&SigAlg={}", encoded(RSA_SHA256));
            let signature = base64(&key.sign(signed.as_bytes()).unwrap());
            format!("{signed}&Signature={}", encoded(&signature))
        }
    }
}
