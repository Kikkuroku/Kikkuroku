//! A strict subset of XML for SAML: parsing that refuses document type declarations, custom
//! entities and processing instructions within size limits, an immutable tree with resolved
//! namespaces, and exclusive canonicalization.

mod c14n;
mod error;
mod limits;
mod parse;
mod tree;
pub mod vocabulary;

pub use c14n::canonicalize;
pub use error::{XmlError, XmlErrorKind, XmlResult};
pub use limits::Limits;
pub use parse::parse;
pub use tree::{Attribute, Document, Element, Name, Namespaces, Node};
