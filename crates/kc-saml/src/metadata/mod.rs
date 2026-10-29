//! SAML metadata (SAML Metadata 2.0): the realm's as identity provider and as service
//! provider, and service providers'.

mod identity_provider;
mod realm_service_provider;
mod service_provider;

use kc_crypto::KeyRing;
use kc_model::SamlBinding;
use kc_xmlsec::{ElementBuilder, key_info};

pub use identity_provider::IdentityProvider;
pub use realm_service_provider::RealmServiceProvider;
pub use service_provider::ServiceProvider;

use crate::vocabulary::{METADATA_NAMESPACE, md};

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

/// The certificates of the keys of `keys` for signing, active ones first, each named by its
/// `kid`.
fn signing_keys(keys: &KeyRing) -> impl Iterator<Item = ElementBuilder> + '_ {
    keys.certified().filter_map(|key| {
        key.certificate().map(|certificate| {
            metadata(md::KEY_DESCRIPTOR)
                .with_attribute(md::USE, md::SIGNING)
                .with_child(key_info(Some(key.kid()), certificate))
        })
    })
}
