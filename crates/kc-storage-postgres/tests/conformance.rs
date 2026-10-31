#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::string_slice,
    clippy::unreachable,
    reason = "tests fail by panicking"
)]

mod concurrency;
mod invalidation;
mod migrations;
mod observer;
mod outages;
mod row_level_security;
mod sealing;
mod support;

kc_storage::conformance_tests!(async support::fresh_store());

/// The storage contract holds while secrets are sealed.
mod sealed {
    kc_storage::conformance_tests!(async crate::support::fresh_sealed_store());
}
