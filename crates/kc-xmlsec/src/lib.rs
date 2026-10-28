//! A strict subset of XML for SAML: parsing that refuses document type declarations, custom
//! entities and processing instructions within size limits, an immutable tree with resolved
//! namespaces, exclusive canonicalization, and enveloped signatures.

mod c14n;
mod error;
mod limits;
mod parse;
mod signature;
mod tree;
pub mod vocabulary;

pub use c14n::canonicalize;
pub use error::{XmlError, XmlErrorKind, XmlResult};
pub use limits::Limits;
pub use parse::parse;
pub use signature::{
    DigestMethod, Placement, SignatureMethod, Verified, sign_enveloped, verify_enveloped,
};
pub use tree::{Attribute, Document, Element, Name, Namespaces, Node};
