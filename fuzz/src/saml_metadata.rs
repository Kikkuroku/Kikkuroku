use kc_crypto::x509::Certificate;
use kc_model::{AssertionEncryption, RequestSigning};
use kc_saml::ServiceProvider;
use kc_xmlsec::{Limits, parse};

/// Reads `data` as the metadata of a service provider; settings it gives have an assertion
/// consumer, and their certificates parse.
pub fn saml_metadata(data: &[u8]) {
    let Ok(document) = parse(data, &Limits::default()) else {
        return;
    };
    let Ok(provider) = ServiceProvider::from_metadata(&document) else {
        return;
    };
    let settings = provider.settings;
    assert!(
        settings.assertion_consumers.post.is_some()
            || settings.assertion_consumers.redirect.is_some(),
        "metadata gave no assertion consumer"
    );
    let signing = match &settings.requests {
        RequestSigning::Optional => Vec::new(),
        RequestSigning::Required { certificates } => certificates.iter().collect(),
    };
    let encryption = match &settings.encryption {
        AssertionEncryption::Disabled => None,
        AssertionEncryption::Enabled { certificate, .. } => Some(certificate),
    };
    for certificate in signing.into_iter().chain(encryption) {
        assert!(
            Certificate::from_base64(certificate.as_str()).is_ok(),
            "metadata gave a certificate that does not parse"
        );
    }
}
