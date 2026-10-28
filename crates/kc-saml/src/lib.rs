//! The realm as a SAML 2.0 identity provider: its metadata, the metadata of service
//! providers, messages over the HTTP-Redirect and HTTP-POST bindings, and authentication
//! requests.

mod authn_request;
mod binding;
mod element;
mod error;
mod metadata;
pub mod vocabulary;

pub use authn_request::AuthnRequest;
pub use binding::{MessageKind, Received};
pub use error::{SamlError, SamlErrorKind, SamlResult};
pub use metadata::{IdentityProvider, ServiceProvider};
