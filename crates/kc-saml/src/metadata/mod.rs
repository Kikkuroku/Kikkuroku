//! SAML metadata (SAML Metadata 2.0): the realm's as identity provider, and service providers'.

mod identity_provider;
mod service_provider;

pub use identity_provider::IdentityProvider;
pub use service_provider::ServiceProvider;
