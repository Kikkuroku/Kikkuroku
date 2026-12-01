//! A strict subset of XML for SAML: parsing that refuses document type declarations, custom
//! entities and processing instructions within size limits, an immutable tree with resolved
//! namespaces built from parsed or written documents, exclusive canonicalization, enveloped
//! signatures, and element encryption.

#![cfg_attr(
    test,
    allow(clippy::arithmetic_side_effects, reason = "tests fail by panicking")
)]

mod build;
mod c14n;
mod encryption;
mod error;
mod limits;
mod parse;
mod signature;
mod tree;
pub mod vocabulary;

pub use build::ElementBuilder;
pub use c14n::{canonicalize, serialize};
pub use encryption::{DataEncryption, MAX_ENCRYPTED_KEYS, decrypt_element, encrypt_element};
pub use error::{XmlError, XmlErrorKind, XmlResult};
pub use limits::Limits;
pub use parse::parse;
pub use signature::{
    DigestMethod, Placement, SignatureMethod, Verified, key_info, sign_enveloped, verify_enveloped,
};
pub use tree::{Attribute, Document, Element, Name, Namespaces, Node};
