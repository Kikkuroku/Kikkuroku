//! Defaults of the settings.

use std::net::Ipv4Addr;
use std::num::{NonZeroU32, NonZeroU64, NonZeroUsize};

pub(super) const BIND_ADDRESS: Ipv4Addr = Ipv4Addr::UNSPECIFIED;
pub(super) const PORT: u16 = 8080;
pub(super) const MANAGEMENT_PORT: u16 = 9000;
pub(super) const SHUTDOWN_DELAY_SECS: u64 = 1;
pub(super) const SHUTDOWN_TIMEOUT_SECS: u64 = 10;
pub(super) const SYSTEM_TENANT: &str = "system";
pub(super) const CACHE_MAX_ENTRIES: u64 = 100_000;
pub(super) const CACHE_TTL_SECS: u64 = 300;
pub(super) const CACHE_USER_TTL_SECS: u64 = 30;
pub(super) const POOL_MAX_CONNECTIONS: NonZeroU32 =
    NonZeroU32::new(40).expect("forty connections are not zero");
pub(super) const POOL_ACQUIRE_TIMEOUT_SECS: NonZeroU64 =
    NonZeroU64::new(5).expect("five seconds are not zero");
pub(super) const POOL_IDLE_TIMEOUT_SECS: NonZeroU64 =
    NonZeroU64::new(600).expect("ten minutes are not zero");
pub(super) const POOL_MAX_LIFETIME_SECS: NonZeroU64 =
    NonZeroU64::new(1800).expect("half an hour is not zero");
pub(super) const STATEMENT_TIMEOUT_SECS: NonZeroU64 =
    NonZeroU64::new(60).expect("a minute is not zero");
pub(super) const LOCK_TIMEOUT_SECS: NonZeroU64 =
    NonZeroU64::new(10).expect("ten seconds are not zero");
pub(super) const IDLE_IN_TRANSACTION_TIMEOUT_SECS: NonZeroU64 =
    NonZeroU64::new(60).expect("a minute is not zero");
pub(super) const STARTUP_TIMEOUT_SECS: u64 = 300;
pub(super) const PURGE_INTERVAL_SECS: NonZeroU64 =
    NonZeroU64::new(300).expect("five minutes are not zero");
pub(super) const FEDERATION_SYNC_INTERVAL_SECS: NonZeroU64 =
    NonZeroU64::new(60).expect("a minute is not zero");
pub(super) const OUTBOX_INTERVAL_SECS: NonZeroU64 =
    NonZeroU64::new(30).expect("thirty seconds are not zero");
pub(super) const OUTBOX_BATCH: NonZeroUsize =
    NonZeroUsize::new(100).expect("a hundred entries are not zero");
pub(super) const OUTBOX_CONCURRENCY: NonZeroUsize =
    NonZeroUsize::new(4).expect("four senders are not zero");
pub(super) const OUTBOX_ATTEMPTS: NonZeroU32 =
    NonZeroU32::new(8).expect("eight attempts are not zero");
pub(super) const OUTBOX_BACKOFF_SECS: u64 = 60;
pub(super) const OUTBOX_MAX_BACKOFF_SECS: u64 = 3600;
pub(super) const LOG_FILTER: &str = "info";
pub(super) const JWKS_TIMEOUT_SECS: NonZeroU64 =
    NonZeroU64::new(5).expect("five seconds are not zero");
pub(super) const JWKS_MAX_BYTES: usize = 64 * 1024;
pub(super) const JWKS_CACHE_ENTRIES: u64 = 10_000;
pub(super) const JWKS_CACHE_TTL_SECS: u64 = 600;
pub(super) const JWKS_MIN_REFRESH_INTERVAL_SECS: u64 = 10;
pub(super) const BACKCHANNEL_TIMEOUT_SECS: NonZeroU64 =
    NonZeroU64::new(5).expect("five seconds are not zero");
pub(super) const BACKCHANNEL_ATTEMPTS: NonZeroU32 =
    NonZeroU32::new(3).expect("three attempts are not zero");
pub(super) const BACKCHANNEL_BACKOFF_MILLIS: u64 = 500;
pub(super) const WEBHOOK_TIMEOUT_SECS: NonZeroU64 =
    NonZeroU64::new(5).expect("five seconds are not zero");
pub(super) const SMTP_TOKENS_TIMEOUT_SECS: NonZeroU64 =
    NonZeroU64::new(10).expect("ten seconds are not zero");
pub(super) const SMTP_TOKENS_MAX_BYTES: usize = 64 * 1024;
pub(super) const SMTP_TOKENS_CACHE_ENTRIES: u64 = 10_000;
pub(super) const BROKERING_TIMEOUT_SECS: NonZeroU64 =
    NonZeroU64::new(10).expect("ten seconds are not zero");
pub(super) const BROKERING_MAX_BYTES: usize = 256 * 1024;
pub(super) const AUTHENTICATION_CHANNEL_TIMEOUT_SECS: NonZeroU64 =
    NonZeroU64::new(5).expect("five seconds are not zero");

pub(super) const fn authentication_channel_timeout_secs() -> NonZeroU64 {
    AUTHENTICATION_CHANNEL_TIMEOUT_SECS
}
pub(super) const COMPONENT_CPU_MILLIS: NonZeroU64 =
    NonZeroU64::new(50).expect("fifty milliseconds are not zero");
pub(super) const COMPONENT_WALL_MILLIS: NonZeroU64 =
    NonZeroU64::new(30_000).expect("half a minute is not zero");
pub(super) const COMPONENT_MEMORY_MIB: NonZeroU32 =
    NonZeroU32::new(64).expect("64 MiB are not zero");
pub(super) const COMPONENT_CONCURRENCY: NonZeroU32 =
    NonZeroU32::new(16).expect("sixteen calls are not zero");
pub(super) const COMPONENT_HTTP_REQUESTS: NonZeroU32 =
    NonZeroU32::new(8).expect("eight requests are not zero");
pub(super) const COMPONENT_HTTP_MAX_BYTES: usize = 1024 * 1024;
pub(super) const COMPONENT_HTTP_TIMEOUT_SECS: NonZeroU64 =
    NonZeroU64::new(10).expect("ten seconds are not zero");
pub(super) const REALM_COMPONENT_MODULE_MAX_BYTES: usize = 8 * 1024 * 1024;
pub(super) const REALM_COMPONENT_CPU_MILLIS: NonZeroU64 =
    NonZeroU64::new(10).expect("ten milliseconds are not zero");
pub(super) const REALM_COMPONENT_WALL_MILLIS: NonZeroU64 =
    NonZeroU64::new(5_000).expect("five seconds are not zero");
pub(super) const REALM_COMPONENT_MEMORY_MIB: NonZeroU32 =
    NonZeroU32::new(16).expect("16 MiB are not zero");
pub(super) const REALM_COMPONENT_COMPILED_MODULES: NonZeroU64 =
    NonZeroU64::new(64).expect("64 modules are not zero");
pub(super) const REALM_COMPONENT_CONCURRENCY: NonZeroU32 =
    NonZeroU32::new(8).expect("eight calls are not zero");
