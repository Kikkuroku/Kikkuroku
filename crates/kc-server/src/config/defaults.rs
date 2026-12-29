//! Defaults of the settings.

use std::net::Ipv4Addr;
use std::num::{NonZeroU32, NonZeroU64, NonZeroUsize};

/// `value`, which the defaults never give as zero; one if it were.
const fn nonzero_u64(value: u64) -> NonZeroU64 {
    match NonZeroU64::new(value) {
        Some(value) => value,
        None => NonZeroU64::MIN,
    }
}

/// `value`, which the defaults never give as zero; one if it were.
const fn nonzero_u32(value: u32) -> NonZeroU32 {
    match NonZeroU32::new(value) {
        Some(value) => value,
        None => NonZeroU32::MIN,
    }
}

/// `value`, which the defaults never give as zero; one if it were.
const fn nonzero_usize(value: usize) -> NonZeroUsize {
    match NonZeroUsize::new(value) {
        Some(value) => value,
        None => NonZeroUsize::MIN,
    }
}

pub(super) const BIND_ADDRESS: Ipv4Addr = Ipv4Addr::UNSPECIFIED;
pub(super) const PORT: u16 = 8080;
/// Health and metrics are for the host itself unless the operator names an address.
pub(super) const MANAGEMENT_BIND_ADDRESS: Ipv4Addr = Ipv4Addr::LOCALHOST;
pub(super) const MANAGEMENT_PORT: u16 = 9000;
/// A year, as the realms' page headers ask by default.
pub(super) const STRICT_TRANSPORT_MAX_AGE_SECS: u64 = 31_536_000;
pub(super) const CONNECTION_HEADER_TIMEOUT_SECS: NonZeroU64 = nonzero_u64(30);
pub(super) const CONNECTION_BODY_TIMEOUT_SECS: NonZeroU64 = nonzero_u64(30);
pub(super) const MAX_CONNECTIONS: NonZeroUsize = nonzero_usize(10_000);
pub(super) const SHUTDOWN_DELAY_SECS: u64 = 1;
pub(super) const SHUTDOWN_TIMEOUT_SECS: u64 = 10;
pub(super) const SYSTEM_TENANT: &str = "system";
pub(super) const THEME_RELOAD_INTERVAL_SECS: NonZeroU64 = nonzero_u64(2);
pub(super) const CACHE_MAX_ENTRIES: u64 = 100_000;
pub(super) const CACHE_MAX_BYTES: u64 = 256 * 1024 * 1024;
pub(super) const CACHE_TTL_SECS: u64 = 300;
pub(super) const CACHE_USER_TTL_SECS: u64 = 30;
pub(super) const POOL_MAX_CONNECTIONS: NonZeroU32 = nonzero_u32(40);
pub(super) const TRANSIT_MOUNT: &str = "transit";
pub(super) const TRANSIT_TIMEOUT_SECS: NonZeroU64 = nonzero_u64(5);
pub(super) const AWS_TIMEOUT_SECS: NonZeroU64 = nonzero_u64(5);
pub(super) const GCP_TIMEOUT_SECS: NonZeroU64 = nonzero_u64(5);
pub(super) const AZURE_TIMEOUT_SECS: NonZeroU64 = nonzero_u64(5);
/// The session of the role the server assumes with a web identity, as `CloudTrail` names it.
pub(super) const AWS_SESSION_NAME: &str = "kikkuroku";
pub(super) const POOL_ACQUIRE_TIMEOUT_SECS: NonZeroU64 = nonzero_u64(5);
pub(super) const POOL_IDLE_TIMEOUT_SECS: NonZeroU64 = nonzero_u64(600);
pub(super) const POOL_MAX_LIFETIME_SECS: NonZeroU64 = nonzero_u64(1800);
pub(super) const STATEMENT_TIMEOUT_SECS: NonZeroU64 = nonzero_u64(60);
pub(super) const LOCK_TIMEOUT_SECS: NonZeroU64 = nonzero_u64(10);
pub(super) const IDLE_IN_TRANSACTION_TIMEOUT_SECS: NonZeroU64 = nonzero_u64(60);
pub(super) const STARTUP_TIMEOUT_SECS: u64 = 300;
pub(super) const PURGE_INTERVAL_SECS: NonZeroU64 = nonzero_u64(300);
pub(super) const FEDERATION_SYNC_INTERVAL_SECS: NonZeroU64 = nonzero_u64(60);
pub(super) const FEDERATION_SYNC_MAX_RUN_SECS: NonZeroU64 = nonzero_u64(1800);
pub(super) const OUTBOX_INTERVAL_SECS: NonZeroU64 = nonzero_u64(30);
pub(super) const OUTBOX_BATCH: NonZeroUsize = nonzero_usize(100);
pub(super) const OUTBOX_CONCURRENCY: NonZeroUsize = nonzero_usize(4);
pub(super) const OUTBOX_ATTEMPTS: NonZeroU32 = nonzero_u32(8);
pub(super) const OUTBOX_BACKOFF_SECS: u64 = 60;
pub(super) const OUTBOX_MAX_BACKOFF_SECS: u64 = 3600;
pub(super) const LOG_FILTER: &str = "info";
pub(super) const JWKS_TIMEOUT_SECS: NonZeroU64 = nonzero_u64(5);
pub(super) const JWKS_MAX_BYTES: usize = 64 * 1024;
pub(super) const JWKS_CACHE_ENTRIES: u64 = 10_000;
pub(super) const JWKS_CACHE_TTL_SECS: u64 = 600;
pub(super) const JWKS_MIN_REFRESH_INTERVAL_SECS: u64 = 10;
pub(super) const BACKCHANNEL_TIMEOUT_SECS: NonZeroU64 = nonzero_u64(5);
pub(super) const BACKCHANNEL_ATTEMPTS: NonZeroU32 = nonzero_u32(3);
pub(super) const BACKCHANNEL_BACKOFF_MILLIS: u64 = 500;
pub(super) const WEBHOOK_TIMEOUT_SECS: NonZeroU64 = nonzero_u64(5);
pub(super) const SMTP_TOKENS_TIMEOUT_SECS: NonZeroU64 = nonzero_u64(10);
pub(super) const SMTP_TOKENS_MAX_BYTES: usize = 64 * 1024;
pub(super) const SMTP_TOKENS_CACHE_ENTRIES: u64 = 10_000;
pub(super) const BREACHED_PASSWORDS_TIMEOUT_SECS: NonZeroU64 = nonzero_u64(3);
/// A scan of the largest module takes seconds.
const MALWARE_SCAN_TIMEOUT_SECS: NonZeroU64 = nonzero_u64(30);

pub(super) const fn malware_scan_timeout_secs() -> NonZeroU64 {
    MALWARE_SCAN_TIMEOUT_SECS
}
/// A padded range answer lists 800 to 1000 suffixes of 40 bytes or so.
pub(super) const BREACHED_PASSWORDS_MAX_BYTES: usize = 256 * 1024;
pub(super) const BROKERING_TIMEOUT_SECS: NonZeroU64 = nonzero_u64(10);
pub(super) const BROKERING_MAX_BYTES: usize = 256 * 1024;
pub(super) const AUTHENTICATION_CHANNEL_TIMEOUT_SECS: NonZeroU64 = nonzero_u64(5);

pub(super) const fn authentication_channel_timeout_secs() -> NonZeroU64 {
    AUTHENTICATION_CHANNEL_TIMEOUT_SECS
}
pub(super) const COMPONENT_CPU_MILLIS: NonZeroU64 = nonzero_u64(50);
pub(super) const COMPONENT_WALL_MILLIS: NonZeroU64 = nonzero_u64(30_000);
pub(super) const COMPONENT_MEMORY_MIB: NonZeroU32 = nonzero_u32(64);
pub(super) const COMPONENT_CONCURRENCY: NonZeroU32 = nonzero_u32(16);
pub(super) const COMPONENT_HTTP_REQUESTS: NonZeroU32 = nonzero_u32(8);
pub(super) const COMPONENT_HTTP_MAX_BYTES: usize = 1024 * 1024;
pub(super) const COMPONENT_REQUEST_MAX_BYTES: NonZeroUsize = nonzero_usize(1024 * 1024);
pub(super) const COMPONENT_HTTP_TIMEOUT_SECS: NonZeroU64 = nonzero_u64(10);
pub(super) const REALM_COMPONENT_MODULE_MAX_BYTES: usize = 8 * 1024 * 1024;
pub(super) const ADMIN_DOCUMENT_MAX_BYTES: usize = kc_admin_api::vocabulary::limit::DOCUMENT_BYTES;
pub(super) const REALM_COMPONENT_CPU_MILLIS: NonZeroU64 = nonzero_u64(10);
pub(super) const REALM_COMPONENT_WALL_MILLIS: NonZeroU64 = nonzero_u64(5_000);
pub(super) const REALM_COMPONENT_MAPPING_WALL_MILLIS: NonZeroU64 = nonzero_u64(500);
pub(super) const REALM_COMPONENT_QUEUE_MILLIS: NonZeroU64 = nonzero_u64(250);
pub(super) const REALM_COMPONENT_MEMORY_MIB: NonZeroU32 = nonzero_u32(16);
pub(super) const REALM_COMPONENT_COMPILED_MODULES: NonZeroU64 = nonzero_u64(64);
pub(super) const REALM_COMPONENT_CONCURRENCY: NonZeroU32 = nonzero_u32(8);
pub(super) const REALM_COMPONENT_WAITING: u32 = 16;

pub(super) const HEALTH_INTERVAL_SECS: NonZeroU64 = nonzero_u64(5);
pub(super) const MAX_CLOCK_SKEW_MILLIS: NonZeroU64 = nonzero_u64(2_000);
pub(super) const POOL_SATURATION_PERCENT: NonZeroU32 = nonzero_u32(90);
pub(super) const OUTBOX_LAG_SECS: NonZeroU64 = nonzero_u64(300);
pub(super) const COMPONENT_FAILURE_PERCENT: NonZeroU32 = nonzero_u32(50);
