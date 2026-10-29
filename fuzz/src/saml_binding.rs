use kc_saml::{AuthnRequest, LogoutRequest, Received};
use kc_saml::vocabulary::parameter;
use kc_xmlsec::Limits;

use crate::xml::KEY;

/// Reads `data` as the query of an HTTP-Redirect message and as the message field of an
/// HTTP-POST form, and what either carries as an authentication or logout request; no message
/// received either way verifies with our key.
pub fn saml_binding(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let redirect = Received::from_redirect(text, &Limits::default());
    let post = Received::from_post([(parameter::SAML_REQUEST, text)], &Limits::default());
    for received in [redirect, post].into_iter().flatten() {
        let _ = AuthnRequest::read(&received);
        let _ = LogoutRequest::read(&received);
        assert!(
            received.verified(&[&*KEY]).is_err(),
            "a fuzzed message verified with our key"
        );
    }
}
