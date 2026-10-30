use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::num::{NonZeroU32, NonZeroU64, NonZeroUsize};
use std::path::{Path, PathBuf};
use std::time::Duration;

use figment::Figment;
use figment::providers::{Env, Format, Serialized, Toml};
use kc_model::{ClientIdentifier, ProvidedSecret, Secret, TenantName, Username};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::tenancy::TenantResolution;

/// Names of the configuration sources.
mod source {
    /// Variable holding the path of the TOML file.
    pub(super) const FILE_VARIABLE: &str = "KC_CONFIG";
    pub(super) const ENV_PREFIX: &str = "KC_";
    /// [`FILE_VARIABLE`] without the prefix, so it is not read as a setting.
    pub(super) const FILE_KEY: &str = "CONFIG";
    pub(super) const ENV_SECTION_SEPARATOR: &str = "__";
}

/// Defaults of the settings.
mod defaults {
    use std::net::Ipv4Addr;
    use std::num::{NonZeroU32, NonZeroU64, NonZeroUsize};

    pub(super) const BIND_ADDRESS: Ipv4Addr = Ipv4Addr::UNSPECIFIED;
    pub(super) const PORT: u16 = 8080;
    pub(super) const MANAGEMENT_PORT: u16 = 9000;
    pub(super) const SHUTDOWN_DELAY_SECS: u64 = 1;
    pub(super) const SHUTDOWN_TIMEOUT_SECS: u64 = 10;
    pub(super) const PUBLIC_URL: &str = "http://localhost:8080";
    pub(super) const SYSTEM_TENANT: &str = "system";
    pub(super) const CACHE_MAX_ENTRIES: u64 = 100_000;
    pub(super) const CACHE_TTL_SECS: u64 = 300;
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
}

/// Server configuration: defaults, then an optional TOML file (`KC_CONFIG`), then `KC_`
/// environment variables with `__` as the section separator (`KC_HTTP__BIND=0.0.0.0:80`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ServerConfig {
    pub http: HttpConfig,
    pub management: ManagementConfig,
    pub shutdown: ShutdownConfig,
    pub tenancy: TenancyConfig,
    pub storage: StorageConfig,
    pub cache: Option<CacheConfig>,
    pub bootstrap: BootstrapConfig,
    pub jobs: JobsConfig,
    pub log: LogConfig,
    pub telemetry: TelemetryConfig,
    /// Fetching of clients' `jwks_uri`; `None` accepts inline JWK Sets only.
    pub client_jwks: Option<ClientJwksConfig>,
    /// Delivery of logout tokens and backchannel authentication (CIBA) pings to clients;
    /// `None` sends neither.
    pub backchannel_logout: Option<BackchannelLogoutConfig>,
    /// Posting the events of realms that name the `webhook` sink; `None` leaves that
    /// sink unknown.
    pub event_webhook: Option<WebhookConfig>,
    /// Talking to identity providers; `None` turns brokering off.
    pub brokering: Option<BrokeringConfig>,
    /// Reaching users' authentication devices for backchannel authentication (CIBA); `None`
    /// refuses such requests as unreachable.
    pub authentication_channel: Option<AuthenticationChannelConfig>,
    /// Obtaining access tokens for SMTP's `XOAUTH2`; `None` leaves such mail settings unusable.
    pub smtp_tokens: Option<SmtpTokensConfig>,
    /// A PEM file of certificate authorities SMTP servers are verified against besides the
    /// Mozilla root store, read at startup.
    pub smtp_trust_anchors: Option<PathBuf>,
    /// TLS client certificates passed on by a TLS-terminating proxy (RFC 8705 mutual TLS);
    /// `None` takes none.
    pub client_certificates: Option<ClientCertificateConfig>,
    pub admin: AdminConfig,
    pub account: AccountConfig,
    pub import: ImportConfig,
    /// The sections of compiled-in extensions, by extension name.
    pub extensions: BTreeMap<String, serde_json::Value>,
}

impl ServerConfig {
    pub fn load() -> Result<Self, ConfigError> {
        let file = std::env::var(source::FILE_VARIABLE).ok();
        Self::figment(file.as_deref().map(Path::new))
            .extract()
            .map_err(|e| ConfigError(Box::new(e)))
    }

    fn figment(file: Option<&Path>) -> Figment {
        file.into_iter()
            .fold(
                Figment::from(Serialized::defaults(Self::default())),
                |figment, file| figment.merge(Toml::file(file)),
            )
            .merge(
                Env::prefixed(source::ENV_PREFIX)
                    .ignore(&[source::FILE_KEY])
                    .split(source::ENV_SECTION_SEPARATOR),
            )
    }
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            http: HttpConfig::default(),
            management: ManagementConfig::default(),
            shutdown: ShutdownConfig::default(),
            tenancy: TenancyConfig::default(),
            storage: StorageConfig::Memory,
            cache: Some(CacheConfig::default()),
            bootstrap: BootstrapConfig::default(),
            jobs: JobsConfig::default(),
            log: LogConfig::default(),
            telemetry: TelemetryConfig::default(),
            client_jwks: Some(ClientJwksConfig::default()),
            backchannel_logout: Some(BackchannelLogoutConfig::default()),
            event_webhook: None,
            brokering: Some(BrokeringConfig::default()),
            authentication_channel: None,
            smtp_tokens: Some(SmtpTokensConfig::default()),
            smtp_trust_anchors: None,
            client_certificates: None,
            admin: AdminConfig::default(),
            account: AccountConfig::default(),
            import: ImportConfig::default(),
            extensions: BTreeMap::new(),
        }
    }
}

/// Where TLS client certificates come from: a header set by a TLS-terminating proxy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientCertificateConfig {
    pub header: CertificateHeader,
    /// The proxies' addresses; the header is ignored on requests from other peers.
    pub trusted_proxies: BTreeSet<IpAddr>,
    /// A PEM file of the authorities `tls_client_auth` certificates must chain to, read at
    /// startup; without it the proxy's verification is relied on.
    #[serde(default)]
    pub trust_anchors: Option<PathBuf>,
}

/// How the proxy passes the certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CertificateHeader {
    /// `Client-Cert` and `Client-Cert-Chain` (RFC 9440).
    Rfc9440,
    /// `ssl-client-cert` with nginx's `$ssl_client_escaped_cert` (URL-encoded PEM).
    Nginx,
}

/// What the server publishes about its admin API; nothing by default.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AdminConfig {
    /// Serve the admin API's OpenAPI document at `/admin/v1/openapi.json` and the JSON Schema of
    /// realm documents at `/admin/v1/realm-document.schema.json`.
    pub openapi: bool,
    /// Serve Swagger UI for that document at `/admin/v1/swagger-ui`; serves the document too.
    pub swagger_ui: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AccountConfig {
    /// Serve the account API's OpenAPI document at `/account/v1/openapi.json`.
    pub openapi: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpConfig {
    pub bind: SocketAddr,
    /// The URL clients use to reach the server; issuers are derived from it.
    pub public_url: Url,
}

impl Default for HttpConfig {
    fn default() -> Self {
        Self {
            bind: SocketAddr::from((defaults::BIND_ADDRESS, defaults::PORT)),
            public_url: Url::parse(defaults::PUBLIC_URL).expect("valid default URL"),
        }
    }
}

/// The management listener: metrics and health, kept off the public port.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagementConfig {
    pub bind: SocketAddr,
    /// Also serves the health endpoints on the public port.
    pub health_on_public_port: bool,
}

/// How the server stops on `SIGTERM` or Ctrl-C.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ShutdownConfig {
    /// How long readiness fails while requests are still served, so that load balancers stop
    /// sending new ones.
    pub delay_secs: u64,
    /// How long requests in flight may take to finish once the listeners stop accepting.
    pub timeout_secs: u64,
}

impl Default for ShutdownConfig {
    fn default() -> Self {
        Self {
            delay_secs: defaults::SHUTDOWN_DELAY_SECS,
            timeout_secs: defaults::SHUTDOWN_TIMEOUT_SECS,
        }
    }
}

impl Default for ManagementConfig {
    fn default() -> Self {
        Self {
            bind: SocketAddr::from((defaults::BIND_ADDRESS, defaults::MANAGEMENT_PORT)),
            health_on_public_port: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TenancyConfig {
    pub resolution: TenantResolution,
    /// Tenant hosting the operators' `master` realm.
    pub system_tenant: TenantName,
}

impl Default for TenancyConfig {
    fn default() -> Self {
        Self {
            resolution: TenantResolution::Path,
            system_tenant: TenantName::parse(defaults::SYSTEM_TENANT).expect("valid name"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum StorageConfig {
    Memory,
    Postgres {
        url: Secret,
        /// Sealing the secrets rows hold; `None` stores them as they are.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        encryption: Option<EncryptionConfig>,
    },
}

/// The key encryption keys wrapping the data keys that seal secrets at rest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptionConfig {
    /// Wraps new data keys.
    pub key: KeyFileConfig,
    /// Keys that wrapped data keys before `key`, unwrapping those still.
    #[serde(default)]
    pub previous: Vec<KeyFileConfig>,
}

/// A key encryption key read at startup from a file holding the base64 of its 32 bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyFileConfig {
    pub id: KeyId,
    pub file: PathBuf,
}

/// Names a key encryption key next to every data key it wraps, so a key keeps its id: up to
/// [`MAX_KEY_ID_CHARS`] printable ASCII characters other than space.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct KeyId(String);

impl KeyId {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for KeyId {
    type Error = String;

    fn try_from(id: String) -> Result<Self, Self::Error> {
        let printable = !id.is_empty() && id.bytes().all(|byte| byte.is_ascii_graphic());
        if !printable {
            return Err(UNPRINTABLE_KEY_ID.to_owned());
        }
        if id.len() > MAX_KEY_ID_CHARS {
            return Err(format!("{LONG_KEY_ID} {MAX_KEY_ID_CHARS} characters"));
        }
        Ok(Self(id))
    }
}

impl From<KeyId> for String {
    fn from(id: KeyId) -> Self {
        id.0
    }
}

impl fmt::Display for KeyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// The most characters of a [`KeyId`].
pub const MAX_KEY_ID_CHARS: usize = 128;
const UNPRINTABLE_KEY_ID: &str =
    "a key id is printable ASCII characters other than space, at least one";
const LONG_KEY_ID: &str = "a key id has at most";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CacheConfig {
    pub max_entries: u64,
    /// Upper bound for staleness when an invalidation from another instance is lost.
    pub ttl_secs: u64,
    pub invalidation: CacheInvalidation,
}

impl Default for CacheConfig {
    fn default() -> Self {
        Self {
            max_entries: defaults::CACHE_MAX_ENTRIES,
            ttl_secs: defaults::CACHE_TTL_SECS,
            invalidation: CacheInvalidation::default(),
        }
    }
}

/// How the instances sharing a storage tell each other about committed configuration changes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CacheInvalidation {
    /// Within this process only: a single instance.
    #[default]
    Local,
    /// PostgreSQL `LISTEN/NOTIFY` on the storage database; needs the `postgres` storage.
    Postgres,
}

impl From<CacheConfig> for kc_cache::CacheConfig {
    fn from(config: CacheConfig) -> Self {
        Self {
            max_entries: config.max_entries,
            time_to_live: Some(Duration::from_secs(config.ttl_secs)),
        }
    }
}

/// An initial administrator, created in the system tenant's `master` realm when missing.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootstrapConfig {
    pub admin_username: Option<Username>,
    pub admin_password: Option<Secret>,
    /// A confidential client whose service account holds `realm-admin`, for automation through
    /// the client credentials grant.
    pub admin_client: Option<AdminClientConfig>,
}

/// The bootstrap admin client.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminClientConfig {
    pub client_id: ClientIdentifier,
    pub secret: ProvidedSecret,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientJwksConfig {
    /// Allows `http` URLs besides `https` (for development).
    pub allow_http: bool,
    pub timeout_secs: NonZeroU64,
    pub max_bytes: usize,
    pub cache_entries: u64,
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthenticationChannelConfig {
    pub url: Url,
    /// Allows an `http` URL besides `https` (for development).
    #[serde(default)]
    pub allow_http: bool,
    /// Seconds the channel has to answer.
    #[serde(default = "defaults::authentication_channel_timeout_secs")]
    pub timeout_secs: NonZeroU64,
}

/// Realm documents imported at startup, before serving.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ImportConfig {
    /// One directory per tenant, named like the tenant, holding realm documents (`*.json`,
    /// `*.yaml`, `*.yml`); `None` imports nothing.
    pub directory: Option<PathBuf>,
    pub existing: ExistingRealms,
}

/// What a startup import does with the realms of its documents that exist already.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExistingRealms {
    /// Leaves them as they are, so restarts change nothing.
    #[default]
    Skip,
    /// Converges them to the document: its entities overwrite theirs, and what earlier imports
    /// created and the document leaves out is deleted.
    Converge,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct JobsConfig {
    pub purge_interval_secs: NonZeroU64,
    /// Seconds between looks for user federation providers due for a sync.
    pub federation_sync_interval_secs: NonZeroU64,
    /// The job that sends queued e-mails.
    pub outbox: OutboxConfig,
    /// The job that delivers queued events to their sinks.
    pub events: OutboxConfig,
}

impl Default for JobsConfig {
    fn default() -> Self {
        Self {
            purge_interval_secs: defaults::PURGE_INTERVAL_SECS,
            federation_sync_interval_secs: defaults::FEDERATION_SYNC_INTERVAL_SECS,
            outbox: OutboxConfig::default(),
            events: OutboxConfig::default(),
        }
    }
}

/// How an outbox job delivers what is queued.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct OutboxConfig {
    /// Seconds between rounds when no request wakes the job earlier.
    pub interval_secs: NonZeroU64,
    /// Entries taken per tenant and round.
    pub batch: NonZeroUsize,
    /// Entries of one tenant delivered at the same time.
    pub concurrency: NonZeroUsize,
    /// Attempts per entry, the first included. Only failures that may pass are retried.
    pub attempts: NonZeroU32,
    /// Wait before the first retry; every further retry waits twice as long. An entry still
    /// being delivered is due again after it, so it exceeds the time a delivery may take.
    pub backoff_secs: u64,
    pub max_backoff_secs: u64,
}

impl Default for OutboxConfig {
    fn default() -> Self {
        Self {
            interval_secs: defaults::OUTBOX_INTERVAL_SECS,
            batch: defaults::OUTBOX_BATCH,
            concurrency: defaults::OUTBOX_CONCURRENCY,
            attempts: defaults::OUTBOX_ATTEMPTS,
            backoff_secs: defaults::OUTBOX_BACKOFF_SECS,
            max_backoff_secs: defaults::OUTBOX_MAX_BACKOFF_SECS,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogConfig {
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

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogFormat {
    #[default]
    Plain,
    Json,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TelemetryConfig {
    /// OTLP/gRPC collector receiving spans; requires the `otel` feature.
    pub otlp_endpoint: Option<Url>,
    /// The share of traces kept that no sampled caller started; a caller's decision is kept.
    pub sample_ratio: SampleRatio,
    /// Label event counters with the tenant and realm id.
    pub realm_labels: bool,
}

impl Default for TelemetryConfig {
    fn default() -> Self {
        Self {
            otlp_endpoint: None,
            sample_ratio: SampleRatio::ALL,
            realm_labels: false,
        }
    }
}

/// A share from 0 to 1.
#[derive(Debug, Clone, Copy, PartialEq, PartialOrd, Serialize, Deserialize)]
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

/// Where the `webhook` sink posts events, signed as Standard Webhooks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebhookConfig {
    pub url: Url,
    pub secret: WebhookSecret,
    #[serde(default)]
    pub delivery: WebhookDeliveryConfig,
}

/// How one attempt posts an event; the event outbox job (`jobs.events`) retries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct WebhookDeliveryConfig {
    /// Allows an `http` URL besides `https` (for development).
    pub allow_http: bool,
    /// Seconds the receiver has to answer one attempt.
    pub timeout_secs: NonZeroU64,
}

impl Default for WebhookDeliveryConfig {
    fn default() -> Self {
        Self {
            allow_http: false,
            timeout_secs: defaults::WEBHOOK_TIMEOUT_SECS,
        }
    }
}

/// The key events are signed with: `whsec_` and base64, as Standard Webhooks generate secrets,
/// or any other text, whose bytes are the key. `Debug` is redacted.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct WebhookSecret {
    text: Secret,
    key: Vec<u8>,
}

impl WebhookSecret {
    pub fn key(&self) -> &[u8] {
        &self.key
    }
}

impl TryFrom<String> for WebhookSecret {
    type Error = String;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        let key = match text.strip_prefix(WEBHOOK_SECRET_PREFIX) {
            Some(encoded) => kc_crypto::from_base64(encoded).map_err(|err| err.to_string())?,
            None => text.as_bytes().to_vec(),
        };
        if key.is_empty() {
            return Err(EMPTY_WEBHOOK_SECRET.to_owned());
        }
        Ok(Self {
            text: Secret::new(text),
            key,
        })
    }
}

impl From<WebhookSecret> for String {
    fn from(secret: WebhookSecret) -> Self {
        secret.text.expose().to_owned()
    }
}

impl fmt::Debug for WebhookSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("WebhookSecret").field(&self.text).finish()
    }
}

/// Before the base64 of a Standard Webhooks secret.
const WEBHOOK_SECRET_PREFIX: &str = "whsec_";
const EMPTY_WEBHOOK_SECRET: &str = "a webhook secret is not empty";

#[derive(Debug)]
pub struct ConfigError(Box<figment::Error>);

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid configuration: {}", self.0)
    }
}

impl Error for ConfigError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(self.0.as_ref())
    }
}

#[cfg(test)]
mod tests {
    use figment::Jail;

    use super::*;

    const CONFIG_FILE: &str = "kc.toml";
    const AUDIT: &str = "audit";
    const AUDIT_SECTION: &str = "[extensions.audit]\nurl = \"https://audit.example\"\n";
    const AUDIT_URL: &str = "https://audit.example";
    const AUDIT_MODE_VARIABLE: &str = "KC_EXTENSIONS__AUDIT__MODE";
    const AUDIT_MODE: &str = "nightly";
    const URL_KEY: &str = "url";
    const MODE_KEY: &str = "mode";

    #[test]
    #[expect(
        clippy::result_large_err,
        reason = "figment::Jail returns figment errors"
    )]
    fn extension_sections_come_from_the_file_and_the_environment() {
        Jail::expect_with(|jail| {
            jail.create_file(CONFIG_FILE, AUDIT_SECTION)?;
            jail.set_env(AUDIT_MODE_VARIABLE, AUDIT_MODE);
            let config: ServerConfig =
                ServerConfig::figment(Some(Path::new(CONFIG_FILE))).extract()?;
            let section = &config.extensions[AUDIT];
            assert_eq!(section[URL_KEY], serde_json::json!(AUDIT_URL));
            assert_eq!(section[MODE_KEY], serde_json::json!(AUDIT_MODE));
            Ok(())
        });
    }

    #[test]
    #[expect(
        clippy::result_large_err,
        reason = "figment::Jail returns figment errors"
    )]
    fn environment_overrides_file_and_defaults() {
        Jail::expect_with(|jail| {
            jail.create_file("kc.toml", "[http]\nbind = \"127.0.0.1:9000\"\n[storage]\nkind = \"postgres\"\nurl = \"postgres://db\"\n")?;
            jail.set_env("KC_HTTP__PUBLIC_URL", "https://auth.example.com");
            jail.set_env("KC_TENANCY__RESOLUTION__MODE", "host");
            jail.set_env("KC_TENANCY__RESOLUTION__DOMAIN", "auth.example.com");
            jail.set_env("KC_BACKCHANNEL_LOGOUT__ATTEMPTS", "5");
            let config: ServerConfig =
                ServerConfig::figment(Some(Path::new("kc.toml"))).extract()?;
            assert_eq!(config.http.bind, SocketAddr::from(([127, 0, 0, 1], 9000)));
            assert_eq!(config.http.public_url.as_str(), "https://auth.example.com/");
            assert!(matches!(config.storage, StorageConfig::Postgres { .. }));
            assert!(matches!(
                config.tenancy.resolution,
                TenantResolution::Host { .. }
            ));
            assert_eq!(config.jobs, JobsConfig::default());
            assert_eq!(config.management, ManagementConfig::default());
            assert_eq!(
                config
                    .backchannel_logout
                    .map(|backchannel| (backchannel.attempts.get(), backchannel.timeout_secs)),
                Some((5, defaults::BACKCHANNEL_TIMEOUT_SECS))
            );
            Ok(())
        });
    }

    #[test]
    #[expect(
        clippy::result_large_err,
        reason = "figment::Jail returns figment errors"
    )]
    fn storage_encryption_keys_come_from_the_file_and_the_environment() {
        Jail::expect_with(|jail| {
            jail.create_file(
                CONFIG_FILE,
                "[storage]\nkind = \"postgres\"\nurl = \"postgres://db\"\n[storage.encryption.key]\nid = \"2026-10\"\nfile = \"/run/keys/2026-10\"\n",
            )?;
            jail.set_env(
                "KC_STORAGE__ENCRYPTION__PREVIOUS",
                "[{id=\"2026-01\",file=\"/run/keys/2026-01\"}]",
            );
            let config: ServerConfig =
                ServerConfig::figment(Some(Path::new(CONFIG_FILE))).extract()?;
            let key = |id: &str, file: &str| KeyFileConfig {
                id: KeyId::try_from(id.to_owned()).unwrap(),
                file: PathBuf::from(file),
            };
            assert_eq!(
                config.storage,
                StorageConfig::Postgres {
                    url: Secret::new("postgres://db"),
                    encryption: Some(EncryptionConfig {
                        key: key("2026-10", "/run/keys/2026-10"),
                        previous: vec![key("2026-01", "/run/keys/2026-01")],
                    }),
                }
            );
            Ok(())
        });
    }

    #[test]
    fn key_ids_are_printable_and_short() {
        assert!(KeyId::try_from("kms:eu-1/2026-10".to_owned()).is_ok());
        assert!(KeyId::try_from(String::new()).is_err());
        assert!(KeyId::try_from("2026 10".to_owned()).is_err());
        assert!(KeyId::try_from("k\u{e9}y".to_owned()).is_err());
        assert!(KeyId::try_from("k".repeat(MAX_KEY_ID_CHARS)).is_ok());
        assert!(KeyId::try_from("k".repeat(MAX_KEY_ID_CHARS + 1)).is_err());
    }

    #[test]
    #[expect(
        clippy::result_large_err,
        reason = "figment::Jail returns figment errors"
    )]
    fn management_and_telemetry_are_configurable() {
        Jail::expect_with(|jail| {
            jail.create_file(
                "kc.toml",
                "[management]\nbind = \"127.0.0.1:9100\"\n[telemetry]\notlp_endpoint = \"http://collector:4317\"\n",
            )?;
            jail.set_env("KC_MANAGEMENT__HEALTH_ON_PUBLIC_PORT", "true");
            let config: ServerConfig =
                ServerConfig::figment(Some(Path::new("kc.toml"))).extract()?;
            assert_eq!(
                config.management,
                ManagementConfig {
                    bind: SocketAddr::from(([127, 0, 0, 1], 9100)),
                    health_on_public_port: true,
                }
            );
            assert_eq!(
                config.telemetry.otlp_endpoint.map(String::from).as_deref(),
                Some("http://collector:4317/")
            );
            assert_eq!(ServerConfig::default().management.bind.port(), 9000);
            assert_eq!(config.telemetry.sample_ratio, SampleRatio::ALL);

            jail.set_env("KC_TELEMETRY__SAMPLE_RATIO", "0.25");
            jail.set_env("KC_SHUTDOWN__DELAY_SECS", "5");
            let sampled: ServerConfig =
                ServerConfig::figment(Some(Path::new("kc.toml"))).extract()?;
            assert_eq!(sampled.telemetry.sample_ratio.get(), 0.25);
            assert_eq!(sampled.shutdown.delay_secs, 5);
            jail.set_env("KC_TELEMETRY__SAMPLE_RATIO", "1.5");
            assert!(
                ServerConfig::figment(Some(Path::new("kc.toml")))
                    .extract::<ServerConfig>()
                    .is_err()
            );
            Ok(())
        });
    }

    #[test]
    #[expect(
        clippy::result_large_err,
        reason = "figment::Jail returns figment errors"
    )]
    fn job_intervals_and_request_timeouts_are_longer_than_zero() {
        Jail::expect_with(|jail| {
            for variable in [
                "KC_JOBS__PURGE_INTERVAL_SECS",
                "KC_JOBS__OUTBOX__INTERVAL_SECS",
                "KC_BROKERING__TIMEOUT_SECS",
            ] {
                jail.set_env(variable, "0");
                assert!(
                    ServerConfig::figment(None)
                        .extract::<ServerConfig>()
                        .is_err(),
                    "{variable}"
                );
                jail.set_env(variable, "7");
                ServerConfig::figment(None).extract::<ServerConfig>()?;
            }
            Ok(())
        });
    }

    #[test]
    #[expect(
        clippy::result_large_err,
        reason = "figment::Jail returns figment errors"
    )]
    fn cache_invalidation_is_configurable() {
        Jail::expect_with(|jail| {
            jail.create_file(
                "kc.toml",
                "[cache]
max_entries = 10
",
            )?;
            jail.set_env("KC_CACHE__INVALIDATION", "postgres");
            let config: ServerConfig =
                ServerConfig::figment(Some(Path::new("kc.toml"))).extract()?;
            assert_eq!(
                config.cache,
                Some(CacheConfig {
                    max_entries: 10,
                    invalidation: CacheInvalidation::Postgres,
                    ..CacheConfig::default()
                })
            );
            assert_eq!(
                ServerConfig::default()
                    .cache
                    .map(|cache| cache.invalidation),
                Some(CacheInvalidation::Local)
            );
            Ok(())
        });
    }

    #[test]
    #[expect(
        clippy::result_large_err,
        reason = "figment::Jail returns figment errors"
    )]
    fn the_authentication_channel_needs_only_a_url() {
        const URL_VARIABLE: &str = "KC_AUTHENTICATION_CHANNEL__URL";
        const URL: &str = "https://devices.example/ciba";
        Jail::expect_with(|jail| {
            assert_eq!(ServerConfig::default().authentication_channel, None);
            jail.set_env(URL_VARIABLE, URL);
            let config: ServerConfig = ServerConfig::figment(None).extract()?;
            assert_eq!(
                config.authentication_channel,
                Some(AuthenticationChannelConfig {
                    url: Url::parse(URL).unwrap(),
                    allow_http: false,
                    timeout_secs: defaults::AUTHENTICATION_CHANNEL_TIMEOUT_SECS,
                })
            );
            Ok(())
        });
    }

    #[test]
    fn webhook_secrets_are_standard_webhooks_secrets_or_plain_text() {
        const ENCODED: &str = "whsec_c2VjcmV0LWtleS1ieXRlcw==";
        const DECODED: &[u8] = b"secret-key-bytes";
        const PLAIN: &str = "plain-shared-secret";
        assert_eq!(
            WebhookSecret::try_from(ENCODED.to_owned()).unwrap().key(),
            DECODED
        );
        assert_eq!(
            WebhookSecret::try_from(PLAIN.to_owned()).unwrap().key(),
            PLAIN.as_bytes()
        );
        assert!(WebhookSecret::try_from("whsec_not base64!".to_owned()).is_err());
        assert!(WebhookSecret::try_from(String::new()).is_err());
        let shown = format!("{:?}", WebhookSecret::try_from(PLAIN.to_owned()).unwrap());
        assert!(!shown.contains(PLAIN), "{shown}");
    }
}
