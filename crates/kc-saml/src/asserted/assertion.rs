use kc_xmlsec::{Element, Limits, decrypt_element};

use crate::binding::{MessageKind, Received};
use crate::element::{child, children};
use crate::error::{SamlError, SamlResult};
use crate::vocabulary::{ASSERTION_NAMESPACE, PROTOCOL_NAMESPACE, VERSION, saml, samlp, status};

use super::{AssertedUser, ExpectedResponse, signed};

impl ExpectedResponse<'_> {
    /// The user of the response `received` carries, once it is this one:
    ///
    /// - a SAML 2.0 `Response` to the request, from the provider when it names its issuer, to
    ///   the recipient, which it names when it is signed;
    /// - with status Success (else refused as `Denied`);
    /// - with exactly one assertion, encrypted for one of the decryption keys when `encrypted`
    ///   asks for it;
    /// - signed as `signatures` asks by one of the certificates' keys, every signature present
    ///   verifying (else refused as `Signature`), the assertion's within its decrypted form,
    ///   which is not decrypted when the response lacks a signature the provider gives;
    /// - whose assertion the provider issued, with a bearer subject confirmation for the
    ///   recipient, the request and a time not passed, and conditions naming the audience,
    ///   with times the clock skew allows.
    ///
    /// Anything else is refused as `Malformed`.
    pub fn asserted(&self, received: &Received) -> SamlResult<AssertedUser> {
        let response = received.document().root();
        if received.kind() != MessageKind::Response
            || !response
                .name()
                .is(Some(PROTOCOL_NAMESPACE), samlp::RESPONSE)
        {
            return Err(SamlError::malformed("not a response"));
        }
        if response.attribute(None, samlp::VERSION) != Some(VERSION) {
            return Err(SamlError::malformed("only SAML 2.0 responses are taken"));
        }
        match (
            response.attribute(None, samlp::DESTINATION),
            signed(response),
        ) {
            (Some(destination), _) if destination != self.recipient => Err(SamlError::malformed(
                "the response is for another destination",
            )),
            (None, true) => Err(SamlError::malformed(
                "a signed response names its destination",
            )),
            _ => Ok(()),
        }?;
        if response.attribute(None, samlp::IN_RESPONSE_TO) != Some(self.in_response_to) {
            return Err(SamlError::malformed("the response answers another request"));
        }
        if child(response, ASSERTION_NAMESPACE, saml::ISSUER)
            .is_some_and(|issuer| issuer.text().trim() != self.issuer)
        {
            return Err(SamlError::malformed("another provider issued the response"));
        }
        let code = child(response, PROTOCOL_NAMESPACE, samlp::STATUS)
            .and_then(|status| child(status, PROTOCOL_NAMESPACE, samlp::STATUS_CODE))
            .and_then(|code| code.attribute(None, samlp::VALUE))
            .ok_or_else(|| SamlError::malformed("the response has no status"))?;
        if code != status::SUCCESS {
            return Err(SamlError::denied(format!("the provider answered {code}")));
        }
        let plain: Vec<&Element> =
            children(response, ASSERTION_NAMESPACE, saml::ASSERTION).collect();
        let encrypted: Vec<&Element> =
            children(response, ASSERTION_NAMESPACE, saml::ENCRYPTED_ASSERTION).collect();
        let response_signed = self.verified(received.document(), response)?;
        match (&plain[..], &encrypted[..]) {
            ([_], []) if self.encrypted => Err(SamlError::malformed(
                "the provider's assertions come encrypted",
            )),
            ([assertion], []) => {
                let assertion_signed = self.verified(received.document(), assertion)?;
                self.given(response_signed, assertion_signed)?;
                self.checked(assertion)
            }
            ([], [container]) => {
                self.given(response_signed, true)?;
                let decrypted = decrypt_element(container, self.decryption, &Limits::default())
                    .map_err(|_| {
                        SamlError::malformed(
                            "the encrypted assertion does not decrypt with the realm's keys",
                        )
                    })?;
                let assertion = decrypted.root();
                if !assertion
                    .name()
                    .is(Some(ASSERTION_NAMESPACE), saml::ASSERTION)
                {
                    return Err(SamlError::malformed(
                        "the encrypted element is no assertion",
                    ));
                }
                let assertion_signed = self.verified(&decrypted, assertion)?;
                self.given(response_signed, assertion_signed)?;
                self.checked(assertion)
            }
            _ => Err(SamlError::malformed(
                "a response carries exactly one assertion",
            )),
        }
    }
}
