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
