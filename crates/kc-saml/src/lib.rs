//! The realm as a SAML 2.0 identity provider: its metadata, the metadata of service
//! providers, messages over the HTTP-Redirect and HTTP-POST bindings, authentication requests
//! and their responses, and single logout.

#![cfg_attr(
    test,
    allow(clippy::arithmetic_side_effects, reason = "tests fail by panicking")
)]

mod asserted;
mod attributes;
mod authn_request;
mod binding;
mod cipher;
mod element;
mod error;
mod logout;
mod metadata;
mod name_id;
mod outgoing;
mod request;
mod response;
mod sign_on;
mod status;
pub mod vocabulary;

pub use asserted::{AssertedAttribute, AssertedName, AssertedUser, ExpectedResponse};
pub use attributes::{MappedAttribute, mapped_attributes};
pub use authn_request::{AuthnRequest, unsolicited};
pub use binding::{MessageKind, Received, SamlMessage};
pub use error::{SamlError, SamlErrorKind, SamlResult};
pub use logout::{LogoutNotice, LogoutRequest};
pub use metadata::{IdentityProvider, RealmServiceProvider, ServiceProvider};
pub use name_id::{Subject, persistent_name_id};
pub use outgoing::Outgoing;
pub use response::{Assertion, Authentication, NameId, Protection, Response};
pub use sign_on::SignOnRequest;
pub use status::{Status, StatusCode, StatusDetail};
