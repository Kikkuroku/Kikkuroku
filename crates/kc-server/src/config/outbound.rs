use std::num::{NonZeroU32, NonZeroU64};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use url::Url;

use super::defaults;

/// Talking to identity providers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct BrokeringConfig {
    /// Allows `http` URLs of providers besides `https` (for development).
    pub allow_http: bool,
    /// Per request to a provider.
    pub timeout_secs: NonZeroU64,
    /// Largest answer read from a provider.
    pub max_bytes: usize,
}

impl Default for BrokeringConfig {
    fn default() -> Self {
        Self {
            allow_http: false,
            timeout_secs: defaults::BROKERING_TIMEOUT_SECS,
            max_bytes: defaults::BROKERING_MAX_BYTES,
        }
    }
}

impl BrokeringConfig {
    /// How providers' JWK Sets are fetched: like clients', within these limits.
    pub fn jwks(&self) -> ClientJwksConfig {
        ClientJwksConfig {
            allow_http: self.allow_http,
            timeout_secs: self.timeout_secs,
            max_bytes: self.max_bytes,
            ..ClientJwksConfig::default()
        }
    }
}

/// Fetching the JWK Sets clients publish at their `jwks_uri`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ClientJwksConfig {
    /// Allows `http` URLs besides `https` (for development).
    pub allow_http: bool,
    /// Per request.
    pub timeout_secs: NonZeroU64,
    /// Largest answer read.
    pub max_bytes: usize,
    /// JWK Sets kept, by URL.
    pub cache_entries: u64,
    /// Seconds a fetched JWK Set is used before it is fetched again.
    pub cache_ttl_secs: u64,
    /// Minimum time between refetches for unknown key ids.
    pub min_refresh_interval_secs: u64,
}

impl Default for ClientJwksConfig {
    fn default() -> Self {
        Self {
            allow_http: false,
            timeout_secs: defaults::JWKS_TIMEOUT_SECS,
            max_bytes: defaults::JWKS_MAX_BYTES,
            cache_entries: defaults::JWKS_CACHE_ENTRIES,
            cache_ttl_secs: defaults::JWKS_CACHE_TTL_SECS,
            min_refresh_interval_secs: defaults::JWKS_MIN_REFRESH_INTERVAL_SECS,
        }
    }
}

/// Delivering logout tokens to clients' back-channel logout URIs, and pings to their CIBA
/// notification endpoints.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct BackchannelLogoutConfig {
    /// Allows `http` logout URLs besides `https` (for development).
    pub allow_http: bool,
    /// Seconds a client has to answer one attempt.
    pub timeout_secs: NonZeroU64,
    /// Attempts per logout token, the first included. Only unreachable clients and server
    /// errors are retried.
    pub attempts: NonZeroU32,
    /// Wait before the first retry; every further retry waits twice as long.
    pub backoff_millis: u64,
}

impl Default for BackchannelLogoutConfig {
    fn default() -> Self {
        Self {
            allow_http: false,
            timeout_secs: defaults::BACKCHANNEL_TIMEOUT_SECS,
            attempts: defaults::BACKCHANNEL_ATTEMPTS,
            backoff_millis: defaults::BACKCHANNEL_BACKOFF_MILLIS,
        }
    }
}

/// Getting access tokens for mail servers that sign in with OAuth (`XOAUTH2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct SmtpTokensConfig {
    /// Allows `http` token URLs besides `https` (for development).
    pub allow_http: bool,
    /// Per request to a token endpoint.
    pub timeout_secs: NonZeroU64,
    /// Largest answer read from a token endpoint.
    pub max_bytes: usize,
    /// Grants whose tokens are kept until shortly before they expire.
    pub cache_entries: u64,
}

impl Default for SmtpTokensConfig {
    fn default() -> Self {
        Self {
            allow_http: false,
            timeout_secs: defaults::SMTP_TOKENS_TIMEOUT_SECS,
            max_bytes: defaults::SMTP_TOKENS_MAX_BYTES,
            cache_entries: defaults::SMTP_TOKENS_CACHE_ENTRIES,
        }
    }
}

/// Where backchannel authentication requests are posted for the users' authentication devices.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct AuthenticationChannelConfig {
    /// Where the requests are posted.
    pub url: Url,
    /// Allows an `http` URL besides `https` (for development).
    #[serde(default)]
    pub allow_http: bool,
    /// Seconds the channel has to answer.
    #[serde(default = "defaults::authentication_channel_timeout_secs")]
    pub timeout_secs: NonZeroU64,
}
