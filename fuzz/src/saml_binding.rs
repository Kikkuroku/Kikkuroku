use std::sync::LazyLock;

use kc_crypto::x509::Certificate;
use kc_crypto::{SigningKey, base64, generate_key};
use kc_model::{
    KeyAlgorithm, ProviderSignatures, RealmId, RealmKeyId, RequestSigning, TenantContext, TenantId,
    X509Certificate,
};
use kc_model::{TimeDelta, Timestamp};
use kc_saml::vocabulary::parameter;
use kc_saml::{AuthnRequest, ExpectedResponse, LogoutRequest, Received};
use kc_xmlsec::Limits;

use crate::xml::{DECRYPTION_KEY, KEY};

const PROVIDER: &str = "https://idp.example/saml";
const REALM: &str = "https://auth.example/realms/main";
const ENDPOINT: &str = "https://auth.example/realms/main/broker/saml/endpoint";
const REQUEST: &str = "ID_request";
const CLOCK_SKEW_SECONDS: i64 = 30;

/// The certificate of a key nothing fuzzed is signed with.
static CERTIFICATE: LazyLock<Certificate> = LazyLock::new(|| {
    let realm = TenantContext::new(TenantId::generate()).realm(RealmId::generate());
    generate_key(
        RealmKeyId::generate(),
        realm,
        KeyAlgorithm::Es256,
        Timestamp::UNIX_EPOCH,
    )
    .and_then(|key| SigningKey::load(&key))
    .ok()
    .and_then(|key| key.certificate().cloned())
    .expect("a fresh key has a certificate")
});

/// Reads `data` as the query of an HTTP-Redirect message and as the message field of an
/// HTTP-POST form, and what either carries as an authentication or logout request. No message
/// received any way verifies with our key, asserts a user for a provider signing with it (with
/// our key decrypting), or is a logout request such a provider sent.
pub fn saml_binding(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let redirect = Received::from_redirect(text, &Limits::default());
    let request = Received::from_post([(parameter::SAML_REQUEST, text)], &Limits::default());
    let response = Received::from_post([(parameter::SAML_RESPONSE, text)], &Limits::default());
    let now = Timestamp::UNIX_EPOCH;
    let expected = ExpectedResponse {
        issuer: PROVIDER,
        audience: REALM,
        recipient: ENDPOINT,
        in_response_to: REQUEST,
        certificates: std::slice::from_ref(&*CERTIFICATE),
        signatures: ProviderSignatures::ResponseOrAssertion,
        now,
        clock_skew: TimeDelta::seconds(CLOCK_SKEW_SECONDS),
        decryption: std::slice::from_ref(&*DECRYPTION_KEY),
        encrypted: false,
    };
    let provider = RequestSigning::Required {
        certificates: vec![X509Certificate::new(base64(CERTIFICATE.der()))],
    };
    for received in [redirect, request, response].into_iter().flatten() {
        let _ = AuthnRequest::read(&received);
        assert!(
            received.verified(&[&*KEY]).is_err(),
            "a fuzzed message verified with our key"
        );
        assert!(
            expected.asserted(&received).is_err(),
            "a fuzzed response asserted a user"
        );
        assert!(
            LogoutRequest::read(&received)
                .and_then(|request| request.validate(&received, &provider, ENDPOINT, now))
                .is_err(),
            "a fuzzed logout request passed for the provider's"
        );
    }
}
