//! Metric names, label keys and fixed label values.

use metrics::Unit;

pub(crate) mod metric {
    pub(crate) const HTTP_REQUESTS: &str = "http_server_requests_total";
    pub(crate) const HTTP_REQUEST_DURATION: &str = "http_server_request_duration_seconds";
    pub(crate) const TOKENS_ISSUED: &str = "kc_tokens_issued_total";
    pub(crate) const LOGIN_EVENTS: &str = "kc_login_events_total";
    pub(crate) const ADMIN_EVENTS: &str = "kc_admin_events_total";
    pub(crate) const EVENT_DELIVERIES: &str = "kc_event_deliveries_total";
    pub(crate) const EVENT_OUTBOX_LAG: &str = "kc_event_outbox_lag_seconds";
    pub(crate) const PURGE_RUNS: &str = "kc_purge_runs_total";
    pub(crate) const PURGE_REMOVED: &str = "kc_purge_removed_entries_total";
    pub(crate) const PURGE_DURATION: &str = "kc_purge_duration_seconds";
    pub(crate) const OUTBOX_EMAILS: &str = "kc_outbox_emails_total";
    pub(crate) const CACHE_HITS: &str = "kc_cache_hits_total";
    pub(crate) const CACHE_MISSES: &str = "kc_cache_misses_total";
    pub(crate) const CACHE_EVICTIONS: &str = "kc_cache_evictions_total";
    pub(crate) const CACHE_ENTRIES: &str = "kc_cache_entries";
    pub(crate) const STORAGE_BEGIN_DURATION: &str = "kc_storage_begin_duration_seconds";
    pub(crate) const STORAGE_OPERATION_DURATION: &str = "kc_storage_operation_duration_seconds";
    pub(crate) const STORAGE_COMMIT_DURATION: &str = "kc_storage_commit_duration_seconds";
    pub(crate) const STORAGE_CONFLICTS: &str = "kc_storage_conflicts_total";
    pub(crate) const STORAGE_POOL_CONNECTIONS: &str = "kc_storage_pool_connections";
    pub(crate) const STORAGE_POOL_MAX: &str = "kc_storage_pool_max_connections";
    pub(crate) const PASSWORD_VERIFICATIONS: &str = "kc_password_verifications_total";
    pub(crate) const PASSWORD_HASHES: &str = "kc_password_hashes";
    pub(crate) const PASSWORD_HASHES_MAX: &str = "kc_password_hashes_max";
    pub(crate) const REQUESTS_LIMITED: &str = "kc_requests_limited_total";
    pub(crate) const COMPONENT_CALLS: &str = "kc_component_calls_total";
    pub(crate) const COMPONENT_CALL_DURATION: &str = "kc_component_call_duration_seconds";

    /// Shared by all duration histograms, which get [`super::DURATION_BUCKETS`].
    pub(crate) const DURATION_SUFFIX: &str = "_seconds";
    /// Shared by the storage metrics; their histograms get [`super::STORAGE_BUCKETS`].
    pub(crate) const STORAGE_PREFIX: &str = "kc_storage_";
}

pub(crate) mod label {
    pub(crate) const METHOD: &str = "method";
    pub(crate) const ROUTE: &str = "route";
    pub(crate) const STATUS: &str = "status";
    pub(crate) const GRANT_TYPE: &str = "grant_type";
    pub(crate) const EVENT: &str = "event";
    pub(crate) const ERROR: &str = "error";
    pub(crate) const OUTCOME: &str = "outcome";
    pub(crate) const OPERATION: &str = "operation";
    pub(crate) const RESOURCE: &str = "resource";
    pub(crate) const TENANT: &str = "tenant_id";
    pub(crate) const REALM: &str = "realm_id";
    pub(crate) const SINK: &str = "sink";
    pub(crate) const ENTITY: &str = "entity";
    pub(crate) const CAUSE: &str = "cause";
    pub(crate) const STATE: &str = "state";
    pub(crate) const ALGORITHM: &str = "algorithm";
    pub(crate) const CLASS: &str = "class";
    #[cfg(feature = "wasm")]
    pub(crate) const POINT: &str = "point";
    #[cfg(feature = "wasm")]
    pub(crate) const ORIGIN: &str = "origin";
    #[cfg(feature = "wasm")]
    pub(crate) const COMPONENT: &str = "component";
}

pub(crate) mod value {
    /// Route of requests no route matched.
    pub(crate) const UNMATCHED_ROUTE: &str = "unmatched";
    /// Method outside the standard set.
    pub(crate) const OTHER_METHOD: &str = "_OTHER";
    pub(crate) const NO_ERROR: &str = "";
    /// Event kinds without a serialized name; none exist.
    pub(crate) const UNKNOWN_EVENT: &str = "unknown";
    pub(crate) const SUCCESS: &str = "success";
    pub(crate) const FAILURE: &str = "failure";

    /// Outcomes of event deliveries to sinks.
    pub(crate) mod delivery {
        pub(crate) const DELIVERED: &str = "delivered";
        pub(crate) const RETRIED: &str = "retried";
        pub(crate) const GIVEN_UP: &str = "given_up";
    }

    /// Outcomes of outbox attempts.
    #[cfg(feature = "wasm")]
    pub(crate) mod component_origin {
        pub(crate) const OPERATOR: &str = "operator";
        pub(crate) const REALM: &str = "realm";
    }

    /// Classes of requests a tenant's rate applies to.
    pub(crate) mod request_class {
        pub(crate) const REALM: &str = "realm";
        pub(crate) const ADMIN: &str = "admin";
    }

    pub(crate) mod outbox {
        pub(crate) const SENT: &str = "sent";
        pub(crate) const RETRIED: &str = "retried";
        pub(crate) const GIVEN_UP: &str = "given_up";
    }

    /// Storage work besides repository operations.
    pub(crate) mod storage {
        pub(crate) const BEGIN: &str = "begin";
        pub(crate) const COMMIT: &str = "commit";
    }

    /// States of pooled storage connections.
    pub(crate) mod pool {
        pub(crate) const IDLE: &str = "idle";
        pub(crate) const IN_USE: &str = "in_use";
    }

    /// States of password hashes.
    pub(crate) mod hashes {
        pub(crate) const RUNNING: &str = "running";
        pub(crate) const WAITING: &str = "waiting";
    }

    /// Why the cache removed entries on its own.
    pub(crate) mod eviction {
        pub(crate) const SIZE: &str = "size";
        pub(crate) const EXPIRED: &str = "expired";
    }

    pub(crate) mod status {
        pub(crate) const INFORMATIONAL: &str = "1xx";
        pub(crate) const SUCCESS: &str = "2xx";
        pub(crate) const REDIRECTION: &str = "3xx";
        pub(crate) const CLIENT_ERROR: &str = "4xx";
        pub(crate) const SERVER_ERROR: &str = "5xx";
        /// Codes from 600 on, outside every class.
        pub(crate) const OTHER: &str = "other";
    }
}

/// Upper bounds of the duration histogram buckets, in seconds.
pub(crate) const DURATION_BUCKETS: [f64; 14] = [
    0.005, 0.01, 0.025, 0.05, 0.075, 0.1, 0.25, 0.5, 0.75, 1.0, 2.5, 5.0, 7.5, 10.0,
];

/// Upper bounds of the storage duration histogram buckets, in seconds.
pub(crate) const STORAGE_BUCKETS: [f64; 13] = [
    0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0,
];

pub(crate) const COUNTERS: [(&str, &str); 15] = [
    (
        metric::HTTP_REQUESTS,
        "HTTP requests by method, route template and status class",
    ),
    (
        metric::TOKENS_ISSUED,
        "Token responses issued by the token endpoint, by grant type",
    ),
    (
        metric::LOGIN_EVENTS,
        "Login events by kind and error code (empty on success)",
    ),
    (
        metric::ADMIN_EVENTS,
        "Admin events by operation, resource and error (empty on success)",
    ),
    (
        metric::EVENT_DELIVERIES,
        "Event deliveries by sink and outcome: delivered, retried or given up",
    ),
    (metric::PURGE_RUNS, "Purge job rounds by outcome"),
    (
        metric::PURGE_REMOVED,
        "Expired entries removed by the purge job",
    ),
    (
        metric::OUTBOX_EMAILS,
        "Attempts of the outbox job by outcome: sent, retried or given up",
    ),
    (
        metric::CACHE_HITS,
        "Configuration cache lookups served from memory",
    ),
    (
        metric::CACHE_MISSES,
        "Configuration cache lookups that went to storage",
    ),
    (
        metric::CACHE_EVICTIONS,
        "Configuration cache entries removed by cause: size or expired",
    ),
    (
        metric::STORAGE_CONFLICTS,
        "Storage work that failed on a concurrent change, by operation",
    ),
    (
        metric::PASSWORD_VERIFICATIONS,
        "Passwords checked against stored hashes, by the hash's algorithm",
    ),
    (
        metric::REQUESTS_LIMITED,
        "Requests refused for their tenant's rate on this instance, by class: realm or admin",
    ),
    (
        metric::COMPONENT_CALLS,
        "Calls of WebAssembly components by extension point, origin and outcome",
    ),
];

pub(crate) const GAUGES: [(&str, &str); 6] = [
    (
        metric::EVENT_OUTBOX_LAG,
        "Seconds the oldest queued event has waited for its sink, as of the last round",
    ),
    (
        metric::CACHE_ENTRIES,
        "Configuration cache entries held, approximately",
    ),
    (
        metric::STORAGE_POOL_CONNECTIONS,
        "Open storage connections by state: idle or in use",
    ),
    (
        metric::STORAGE_POOL_MAX,
        "Storage connections the pool opens at most",
    ),
    (
        metric::PASSWORD_HASHES,
        "Password hashes by state: running, or waiting for one of the limited slots",
    ),
    (
        metric::PASSWORD_HASHES_MAX,
        "Password hashes the process computes at most at once",
    ),
];

pub(crate) const HISTOGRAMS: [(&str, Unit, &str); 6] = [
    (
        metric::HTTP_REQUEST_DURATION,
        Unit::Seconds,
        "HTTP request latency by method, route template and status class",
    ),
    (
        metric::PURGE_DURATION,
        Unit::Seconds,
        "Duration of purge job rounds",
    ),
    (
        metric::STORAGE_BEGIN_DURATION,
        Unit::Seconds,
        "Time to begin a storage transaction, the wait for a connection included",
    ),
    (
        metric::STORAGE_OPERATION_DURATION,
        Unit::Seconds,
        "Storage operation latency by entity and operation: read, write or delete",
    ),
    (
        metric::STORAGE_COMMIT_DURATION,
        Unit::Seconds,
        "Time to commit a storage transaction",
    ),
    (
        metric::COMPONENT_CALL_DURATION,
        Unit::Seconds,
        "Duration of calls of WebAssembly components by extension point and origin",
    ),
];
