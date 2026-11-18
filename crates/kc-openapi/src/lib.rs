//! Routes registered together with what an OpenAPI 3.1 document says about them, so the two
//! cannot drift apart, and the document assembled from them. Schemas are JSON Schema 2020-12,
//! OpenAPI 3.1's own dialect, shaped for client generators.

#![cfg_attr(
    test,
    allow(clippy::arithmetic_side_effects, reason = "tests fail by panicking")
)]

mod api;
mod document;
mod model;
mod shape;
mod swagger;
#[cfg(feature = "testkit")]
pub mod testkit;
pub mod vocabulary;

pub use api::{
    Api, Content, Doc, Endpoint, Guard, GuardedArgs, Media, Operation, Requirement, SchemaOf,
    delete, get, post, put,
};
pub use document::{Spec, document, document_path};
pub use swagger::{swagger_ui, swagger_ui_init, swagger_ui_policy};
