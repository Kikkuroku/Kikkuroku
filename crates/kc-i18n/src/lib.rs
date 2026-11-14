//! Message catalogs and the template engine the login pages and e-mails share: bundles by
//! locale overlaid with a realm's own texts, `{0}` placeholders, and minijinja set up alike.

#![cfg_attr(
    test,
    allow(clippy::arithmetic_side_effects, reason = "tests fail by panicking")
)]

mod catalog;
mod engine;
mod fill;
mod vocabulary;

pub use catalog::{Catalog, CatalogError, language};
pub use engine::{Escaping, Undefined, environment};
pub use fill::fill;
