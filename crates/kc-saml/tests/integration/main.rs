#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::string_slice,
    clippy::unreachable,
    clippy::arithmetic_side_effects,
    reason = "tests fail by panicking"
)]

mod attributes;
mod authn_request;
mod binding;
mod common;
mod identity_provider;
mod logout;
mod name_id;
mod response;
mod service_provider;
mod sign_on;
mod wrapping;
