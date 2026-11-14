#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    reason = "tests fail by panicking"
)]

mod approval;
mod authenticator;
mod consent;
mod examples;
mod identity;
mod kafka_events;
mod mapper;
mod observer;
mod required_action;
mod route;
mod share;
mod sink;
mod support;
mod validator;
