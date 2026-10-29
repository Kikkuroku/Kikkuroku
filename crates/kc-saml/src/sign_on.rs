use kc_crypto::SigningKey;
use kc_model::{NameIdFormat, SamlBinding, Timestamp};
use url::Url;

use crate::binding::MessageKind;
use crate::error::SamlResult;
use crate::outgoing::{Outgoing, send};
use crate::response::{assertion_element, instant, protocol};
use crate::vocabulary::{VERSION, WRITTEN_TRUE, saml, samlp};

/// An authentication request the realm sends an identity provider (SAML Core 3.4.1), asking
/// for the response over HTTP-POST.
#[derive(Debug, Clone, Copy)]
pub struct SignOnRequest<'a> {
    /// A fresh `xs:ID`, which the response answers.
    pub id: &'a str,
    /// The realm's entity ID as service provider.
    pub issuer: &'a str,
    /// The provider's single sign-on service.
    pub destination: &'a Url,
    pub issued_at: Timestamp,
    /// Where the provider posts its response.
    pub assertion_consumer: &'a Url,
    /// The name ID format asked for, with the provider allowed to create one.
    pub name_id: Option<NameIdFormat>,
    /// The provider authenticates the user again.
    pub force_authn: bool,
}

impl SignOnRequest<'_> {
    /// The request with `relay_state`, by `binding`, signed by `signer` when given.
    pub fn send(
        &self,
        signer: Option<&SigningKey>,
        binding: SamlBinding,
        relay_state: Option<&str>,
    ) -> SamlResult<Outgoing> {
        let message = protocol(samlp::AUTHN_REQUEST)
            .with_attribute(saml::ID, self.id)
            .with_attribute(saml::VERSION, VERSION)
            .with_attribute(saml::ISSUE_INSTANT, instant(self.issued_at))
            .with_attribute(samlp::DESTINATION, self.destination.as_str())
            .with_attribute(
                samlp::ASSERTION_CONSUMER_SERVICE_URL,
                self.assertion_consumer.as_str(),
            )
            .with_attribute(samlp::PROTOCOL_BINDING, SamlBinding::HttpPost.uri())
            .with_attribute_if(samlp::FORCE_AUTHN, self.force_authn.then_some(WRITTEN_TRUE))
            .with_child(assertion_element(saml::ISSUER).with_text(self.issuer))
            .with_children(self.name_id.map(|format| {
                protocol(samlp::NAME_ID_POLICY)
                    .with_attribute(samlp::FORMAT, format.uri())
                    .with_attribute(samlp::ALLOW_CREATE, WRITTEN_TRUE)
            }))
            .build();
        send(
            message,
            MessageKind::Request,
            self.destination,
            binding,
            relay_state,
            signer,
        )
    }
}
