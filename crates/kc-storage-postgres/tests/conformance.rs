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

mod certificates;
mod concurrency;
mod invalidation;
mod migrations;
mod observer;
mod outages;
mod roles;
mod row_level_security;
mod sealing;
mod support;

kc_storage::conformance_tests!(async support::fresh_store());

/// The storage contract holds while secrets are sealed.
mod sealed {
    kc_storage::conformance_tests!(async crate::support::fresh_sealed_store());
}

/// The storage contract holds for a role that only reads and writes rows, the schema's owner
/// having migrated it.
mod least_privilege {
    kc_storage::conformance_tests!(async crate::support::served_store());
}
