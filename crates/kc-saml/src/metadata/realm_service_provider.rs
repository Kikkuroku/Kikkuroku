use kc_crypto::KeyRing;
use kc_model::{NameIdFormat, SamlBinding};
use kc_xmlsec::Element;

use super::{metadata, services, signing_keys};
use crate::vocabulary::{PROTOCOL_NAMESPACE, WRITTEN_FALSE, WRITTEN_TRUE, md};

/// The index of the realm's only assertion consumer.
const CONSUMER_INDEX: &str = "0";

/// The realm as the service provider of a SAML identity provider, as its metadata describes
/// it.
#[derive(Debug, Clone, Copy)]
pub struct RealmServiceProvider<'a> {
    /// The realm's issuer.
    pub entity_id: &'a str,
    /// Where responses go over HTTP-POST, and logout requests and responses over every
    /// binding: the broker endpoint.
    pub endpoint: &'a str,
    pub keys: &'a KeyRing,
    /// The realm signs its authentication requests.
    pub signs_requests: bool,
    /// The realm wants assertions signed, whether or not responses are.
    pub wants_signed_assertions: bool,
    /// The name ID format the realm's requests ask for.
    pub name_id: Option<NameIdFormat>,
}

impl RealmServiceProvider<'_> {
    /// `md:EntityDescriptor` with one `md:SPSSODescriptor` (SAML Metadata 2.0 section 2.4.4):
    /// whether requests are signed and assertions wanted signed; the certificates of the keys
    /// for signing; single logout over HTTP-POST and HTTP-Redirect; the name ID format asked
    /// for; the one assertion consumer, over HTTP-POST.
    pub fn descriptor(&self) -> Element {
        let written = |flag: bool| if flag { WRITTEN_TRUE } else { WRITTEN_FALSE };
        metadata(md::ENTITY_DESCRIPTOR)
            .with_attribute(md::ENTITY_ID, self.entity_id)
            .with_child(
                metadata(md::SP_SSO_DESCRIPTOR)
                    .with_attribute(md::PROTOCOL_SUPPORT, PROTOCOL_NAMESPACE)
                    .with_attribute(md::AUTHN_REQUESTS_SIGNED, written(self.signs_requests))
                    .with_attribute(
                        md::WANT_ASSERTIONS_SIGNED,
                        written(self.wants_signed_assertions),
                    )
                    .with_children(signing_keys(self.keys))
                    .with_children(services(md::SINGLE_LOGOUT_SERVICE, self.endpoint))
                    .with_children(
                        self.name_id
                            .map(|format| metadata(md::NAME_ID_FORMAT).with_text(format.uri())),
                    )
                    .with_child(
                        metadata(md::ASSERTION_CONSUMER_SERVICE)
                            .with_attribute(md::BINDING, SamlBinding::HttpPost.uri())
                            .with_attribute(md::LOCATION, self.endpoint)
                            .with_attribute(md::INDEX, CONSUMER_INDEX)
                            .with_attribute(md::IS_DEFAULT, WRITTEN_TRUE),
                    ),
            )
            .build()
    }
}
