use kc_crypto::KeyRing;
use kc_model::NameIdFormat;
use kc_xmlsec::Element;

use super::{metadata, services, signing_keys};
use crate::vocabulary::{PROTOCOL_NAMESPACE, md};

/// The realm as a SAML identity provider, as its metadata describes it.
#[derive(Debug, Clone, Copy)]
pub struct IdentityProvider<'a> {
    /// The realm's issuer.
    pub entity_id: &'a str,
    /// Where authentication requests go, over every binding.
    pub single_sign_on: &'a str,
    /// Where logout requests and responses go, over every binding.
    pub single_logout: &'a str,
    pub keys: &'a KeyRing,
}

impl IdentityProvider<'_> {
    /// `md:EntityDescriptor` with one `md:IDPSSODescriptor` (SAML Metadata 2.0 section 2.4.3):
    /// the certificates of the keys for signing, active ones first, each named by its `kid`;
    /// single logout and single sign-on over HTTP-POST and HTTP-Redirect; every name ID format.
    pub fn descriptor(&self) -> Element {
        let formats = NameIdFormat::ALL
            .into_iter()
            .map(|format| metadata(md::NAME_ID_FORMAT).with_text(format.uri()));
        metadata(md::ENTITY_DESCRIPTOR)
            .with_attribute(md::ENTITY_ID, self.entity_id)
            .with_child(
                metadata(md::IDP_SSO_DESCRIPTOR)
                    .with_attribute(md::PROTOCOL_SUPPORT, PROTOCOL_NAMESPACE)
                    .with_children(signing_keys(self.keys))
                    .with_children(services(md::SINGLE_LOGOUT_SERVICE, self.single_logout))
                    .with_children(formats)
                    .with_children(services(md::SINGLE_SIGN_ON_SERVICE, self.single_sign_on)),
            )
            .build()
    }
}
