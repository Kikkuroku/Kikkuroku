//! The realm as a SAML 2.0 identity provider: its metadata, the metadata of service
//! providers, and messages over the HTTP-Redirect and HTTP-POST bindings.

mod binding;
mod error;
mod metadata;
pub mod vocabulary;

pub use binding::{MessageKind, Received};
pub use error::{SamlError, SamlErrorKind, SamlResult};
pub use metadata::{IdentityProvider, ServiceProvider};
