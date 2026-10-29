//! The realm as a SAML 2.0 identity provider: its metadata, the metadata of service
//! providers, messages over the HTTP-Redirect and HTTP-POST bindings, and authentication
//! requests.

mod attributes;
mod authn_request;
mod binding;
mod cipher;
mod element;
mod error;
mod metadata;
mod name_id;
mod outgoing;
mod response;
mod status;
pub mod vocabulary;

pub use attributes::{MappedAttribute, mapped_attributes};
pub use authn_request::{AuthnRequest, unsolicited};
pub use binding::{MessageKind, Received};
pub use error::{SamlError, SamlErrorKind, SamlResult};
pub use metadata::{IdentityProvider, ServiceProvider};
pub use name_id::{Subject, persistent_name_id};
pub use outgoing::Outgoing;
pub use response::{Assertion, Authentication, NameId, Protection, Response};
pub use status::{Status, StatusCode, StatusDetail};
