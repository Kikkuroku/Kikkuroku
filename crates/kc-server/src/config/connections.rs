use std::num::{NonZeroU64, NonZeroUsize};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::defaults;

/// Bounds on the connections of each listener, the public and the management one. There is
/// no deadline for a whole request: an import may take as long as it needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct ConnectionConfig {
    /// Seconds a connection may take to send the head of a request; also how long it may
    /// stay idle before its first request and between two. Keep it above the idle timeout of
    /// the proxy in front, which otherwise reuses connections the server just closed.
    pub header_timeout_secs: NonZeroU64,
    /// Seconds the body of a request may pause between two chunks.
    pub body_timeout_secs: NonZeroU64,
    /// Connections open at once on each listener; further ones wait to be accepted. Keep it
    /// below the process's limit of open files.
    pub max: NonZeroUsize,
}

impl Default for ConnectionConfig {
    fn default() -> Self {
        Self {
            header_timeout_secs: defaults::CONNECTION_HEADER_TIMEOUT_SECS,
            body_timeout_secs: defaults::CONNECTION_BODY_TIMEOUT_SECS,
            max: defaults::MAX_CONNECTIONS,
        }
    }
}
