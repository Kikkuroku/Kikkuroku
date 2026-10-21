//! Metric names, label keys and fixed label values.

use metrics::Unit;

pub(crate) mod metric {
    pub(crate) const HTTP_REQUESTS: &str = "http_server_requests_total";
    pub(crate) const HTTP_REQUEST_DURATION: &str = "http_server_request_duration_seconds";

    /// Shared by all duration histograms, which get [`super::DURATION_BUCKETS`].
    pub(crate) const DURATION_SUFFIX: &str = "_seconds";
}

pub(crate) mod label {
    pub(crate) const METHOD: &str = "method";
    pub(crate) const ROUTE: &str = "route";
    pub(crate) const STATUS: &str = "status";
}

pub(crate) mod value {
    /// Route of requests no route matched.
    pub(crate) const UNMATCHED_ROUTE: &str = "unmatched";
    /// Method outside the standard set.
    pub(crate) const OTHER_METHOD: &str = "_OTHER";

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

pub(crate) const COUNTERS: [(&str, &str); 1] = [(
    metric::HTTP_REQUESTS,
    "HTTP requests by method, route template and status class",
)];

pub(crate) const HISTOGRAMS: [(&str, Unit, &str); 1] = [(
    metric::HTTP_REQUEST_DURATION,
    Unit::Seconds,
    "HTTP request latency by method, route template and status class",
)];
