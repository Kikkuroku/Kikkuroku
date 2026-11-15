use std::path::PathBuf;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use url::Url;

use super::defaults;

/// What the server logs, and how.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct LogConfig {
    /// The format of log lines.
    pub format: LogFormat,
    /// `tracing` filter directives, e.g. `info,kc_server=debug`.
    pub filter: String,
}

impl Default for LogConfig {
    fn default() -> Self {
        Self {
            format: LogFormat::Plain,
            filter: defaults::LOG_FILTER.to_owned(),
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum LogFormat {
    /// Lines for people to read.
    #[default]
    Plain,
    /// One JSON object per line, for log collectors.
    Json,
}

/// Traces and the labels of metrics.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct TelemetryConfig {
    /// OTLP/gRPC collector receiving spans; requires the `otel` feature. An `https` endpoint is
    /// reached over TLS.
    pub otlp_endpoint: Option<Url>,
    /// A PEM file of certificate authorities an `https` collector is verified against besides
    /// the Mozilla root store, read at startup.
    pub otlp_trust_anchors: Option<PathBuf>,
    /// The share of traces kept that no sampled caller started; a caller's decision is kept.
    pub sample_ratio: SampleRatio,
    /// Label event counters with the tenant and realm id.
    pub realm_labels: bool,
}

impl Default for TelemetryConfig {
    fn default() -> Self {
        Self {
            otlp_endpoint: None,
            otlp_trust_anchors: None,
            sample_ratio: SampleRatio::ALL,
            realm_labels: false,
        }
    }
}

/// A share from 0 to 1.
#[derive(Debug, Clone, Copy, PartialEq, PartialOrd, Serialize, Deserialize, JsonSchema)]
#[serde(try_from = "f64", into = "f64")]
pub struct SampleRatio(f64);

impl SampleRatio {
    pub const ALL: Self = Self(1.0);

    pub const fn get(self) -> f64 {
        self.0
    }
}

impl Eq for SampleRatio {}

impl TryFrom<f64> for SampleRatio {
    type Error = &'static str;

    fn try_from(ratio: f64) -> Result<Self, Self::Error> {
        (0.0..=1.0)
            .contains(&ratio)
            .then_some(Self(ratio))
            .ok_or(OUT_OF_RANGE_RATIO)
    }
}

impl From<SampleRatio> for f64 {
    fn from(ratio: SampleRatio) -> Self {
        ratio.0
    }
}

const OUT_OF_RANGE_RATIO: &str = "a sample ratio is between 0 and 1";
