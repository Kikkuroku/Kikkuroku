//! Routes registered together with what an OpenAPI 3.1 document says about them, so the two
//! cannot drift apart, and the document assembled from them. Schemas are JSON Schema 2020-12,
//! OpenAPI 3.1's own dialect, shaped for client generators.

mod api;
mod document;
mod model;
mod shape;
#[cfg(feature = "testkit")]
pub mod testkit;
pub mod vocabulary;

pub use api::{
    Api, Content, Doc, Endpoint, Guard, GuardedArgs, Media, Operation, Requirement, SchemaOf,
    delete, get, post, put,
};
pub use document::{Spec, document, swagger_ui};
