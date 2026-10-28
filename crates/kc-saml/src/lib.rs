//! The realm as a SAML 2.0 identity provider: its metadata, and the metadata of service
//! providers.

mod error;
mod metadata;
pub mod vocabulary;

pub use error::{SamlError, SamlErrorKind, SamlResult};
pub use metadata::{IdentityProvider, ServiceProvider};
