use kc_crypto::KeyRing;
use kc_model::{NameIdFormat, SamlBinding};
use kc_xmlsec::{Element, ElementBuilder, key_info};

use crate::vocabulary::{METADATA_NAMESPACE, PROTOCOL_NAMESPACE, md};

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
        let keys = self.keys.certified().filter_map(|key| {
            key.certificate().map(|certificate| {
                metadata(md::KEY_DESCRIPTOR)
                    .with_attribute(md::USE, md::SIGNING)
                    .with_child(key_info(Some(key.kid()), certificate))
            })
        });
        let formats = NameIdFormat::ALL
            .into_iter()
            .map(|format| metadata(md::NAME_ID_FORMAT).with_text(format.uri()));
        metadata(md::ENTITY_DESCRIPTOR)
            .with_attribute(md::ENTITY_ID, self.entity_id)
            .with_child(
                metadata(md::IDP_SSO_DESCRIPTOR)
                    .with_attribute(md::PROTOCOL_SUPPORT, PROTOCOL_NAMESPACE)
                    .with_children(keys)
                    .with_children(services(md::SINGLE_LOGOUT_SERVICE, self.single_logout))
                    .with_children(formats)
                    .with_children(services(md::SINGLE_SIGN_ON_SERVICE, self.single_sign_on)),
            )
            .build()
    }
}

fn metadata(local: &'static str) -> ElementBuilder {
    ElementBuilder::new(METADATA_NAMESPACE, md::PREFIX, local)
}

/// One `local` endpoint at `location` per binding.
fn services(local: &'static str, location: &str) -> impl Iterator<Item = ElementBuilder> {
    SamlBinding::ALL.into_iter().map(move |binding| {
        metadata(local)
            .with_attribute(md::BINDING, binding.uri())
            .with_attribute(md::LOCATION, location)
    })
}
