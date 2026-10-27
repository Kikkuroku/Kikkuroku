//! Metric names, label keys and fixed label values.

use metrics::Unit;

pub(crate) mod metric {
    pub(crate) const HTTP_REQUESTS: &str = "http_server_requests_total";
    pub(crate) const HTTP_REQUEST_DURATION: &str = "http_server_request_duration_seconds";
    pub(crate) const TOKENS_ISSUED: &str = "kc_tokens_issued_total";
    pub(crate) const LOGIN_EVENTS: &str = "kc_login_events_total";
    pub(crate) const ADMIN_EVENTS: &str = "kc_admin_events_total";
    pub(crate) const WEBHOOK_DELIVERIES: &str = "kc_webhook_deliveries_total";
    pub(crate) const PURGE_RUNS: &str = "kc_purge_runs_total";
    pub(crate) const PURGE_REMOVED: &str = "kc_purge_removed_entries_total";
    pub(crate) const PURGE_DURATION: &str = "kc_purge_duration_seconds";
    pub(crate) const OUTBOX_EMAILS: &str = "kc_outbox_emails_total";
    pub(crate) const CACHE_HITS: &str = "kc_cache_hits_total";
    pub(crate) const CACHE_MISSES: &str = "kc_cache_misses_total";

    /// Shared by all duration histograms, which get [`super::DURATION_BUCKETS`].
    pub(crate) const DURATION_SUFFIX: &str = "_seconds";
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

    /// Outcomes of event webhook deliveries.
    pub(crate) mod webhook {
        pub(crate) const DELIVERED: &str = "delivered";
        pub(crate) const REJECTED: &str = "rejected";
        pub(crate) const GIVEN_UP: &str = "given_up";
    }

    /// Outcomes of outbox attempts.
    pub(crate) mod outbox {
        pub(crate) const SENT: &str = "sent";
        pub(crate) const RETRIED: &str = "retried";
        pub(crate) const GIVEN_UP: &str = "given_up";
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

pub(crate) const COUNTERS: [(&str, &str); 10] = [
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
        metric::WEBHOOK_DELIVERIES,
        "Event webhook deliveries by outcome: delivered, rejected or given up",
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
];

pub(crate) const HISTOGRAMS: [(&str, Unit, &str); 2] = [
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
];
