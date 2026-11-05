#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "tests fail by panicking"
)]

mod examples;
mod identity;
mod mapper;
mod observer;
mod route;
mod sink;
mod support;
mod validator;
