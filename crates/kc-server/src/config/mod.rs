mod admin_ui;
mod administration;
mod aws_kms;
mod azure_key_vault;
mod components;
mod connections;
mod defaults;
mod destinations;
mod encryption;
mod gcp_kms;
mod health;
mod impersonation;
mod jobs;
mod listeners;
mod mail;
mod malware;
mod outbound;
mod passwords;
mod public_url;
mod reference;
mod schema;
mod secrets;
mod storage;
mod telemetry;
#[cfg(test)]
mod tests;
mod theme;
mod webhook;

use std::collections::BTreeMap;
use std::error::Error;
use std::ffi::OsStr;
use std::fmt;
use std::path::{Path, PathBuf};

use figment::Figment;
use figment::providers::{Env, Format, Json, Serialized, Toml};
use kc_model::TenantLimits;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

pub use self::admin_ui::{AdminUiConfig, BrowserUrl};
pub use self::administration::{
    AccountConfig, AdminClientConfig, AdminConfig, BootstrapConfig, ExistingRealms, ImportConfig,
};
pub use self::aws_kms::{AwsCredentialsConfig, AwsKmsConfig, AwsName, AwsRegion};
pub use self::azure_key_vault::{AzureCredentialsConfig, AzureKeyVaultConfig, AzureName};
pub use self::components::{ComponentsConfig, RealmComponentsConfig, RegistryConfig};
pub use self::connections::ConnectionConfig;
pub use self::destinations::{OutboundConfig, PlaintextConnections};
pub use self::encryption::{
    EncryptionConfig, KeyConfig, KeyId, KeySource, MAX_KEY_ID_CHARS, TransitAuth, TransitConfig,
    TransitPath,
};
pub use self::gcp_kms::{GcpCredentialsConfig, GcpKeyName, GcpKmsConfig};
pub use self::health::HealthConfig;
pub use self::impersonation::ImpersonationConfig;
pub use self::jobs::{JobsConfig, OutboxConfig};
pub use self::listeners::{
    CertificateHeader, ClientCertificateConfig, ForwardedHeader, HttpConfig, ManagementConfig,
    ProxyConfig, ShutdownConfig, StrictTransportConfig, TenancyConfig,
};
pub use self::mail::MailLimitsConfig;
pub use self::malware::MalwareScanningConfig;
pub use self::outbound::{
    AuthenticationChannelConfig, BackchannelLogoutConfig, BrokeringConfig, ClientJwksConfig,
    SmtpTokensConfig,
};
pub use self::passwords::{BreachedPasswordsConfig, PasswordHashingConfig};
pub use self::public_url::PublicUrl;
#[cfg(feature = "wasm")]
pub(crate) use self::reference::resolve as resolve_reference;
pub use self::schema::schema;
pub use self::storage::{
    CacheConfig, CacheInvalidation, Migrations, PoolConfig, PrivilegedRole, StorageConfig,
};
pub use self::telemetry::{LogConfig, LogFormat, SampleRatio, TelemetryConfig};
pub use self::theme::ThemeConfig;
pub use self::webhook::{WebhookConfig, WebhookDeliveryConfig, WebhookSecret};

/// Names of the configuration sources.
mod source {
    /// Variable holding the path of the configuration file.
    pub(super) const FILE_VARIABLE: &str = "KC_CONFIG";
    /// The extension of a configuration file in JSON; any other is read as TOML.
    pub(super) const JSON_EXTENSION: &str = "json";
    pub(super) const ENV_PREFIX: &str = "KC_";
    /// [`FILE_VARIABLE`] without the prefix, so it is not read as a setting.
    pub(super) const FILE_KEY: &str = "CONFIG";
    pub(super) const ENV_SECTION_SEPARATOR: &str = "__";
    /// Before the path of a file holding a secret setting.
    pub(super) const FILE_REFERENCE: &str = "file:";
    /// Before the name of an environment variable holding a secret setting.
    pub(super) const ENV_REFERENCE: &str = "env:";
}

/// Server configuration: defaults, then an optional TOML or JSON file (`KC_CONFIG`), then `KC_`
/// environment variables with `__` as the section separator (`KC_HTTP__BIND=0.0.0.0:80`).
/// Secret settings (the database URL, the bootstrap password and client secret, the webhook
/// secret) may instead name a file (`file:/run/secrets/db-url`) or an environment variable
/// (`env:DATABASE_URL`) holding the value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct ServerConfig {
    /// The public listener: login pages, the protocols' endpoints and the APIs.
    pub http: HttpConfig,
    /// The management listener: health probes and metrics, kept off the public port.
    pub management: ManagementConfig,
    /// Bounds on the connections of both listeners.
    pub connections: ConnectionConfig,
    /// How the server stops on `SIGTERM` or Ctrl-C.
    pub shutdown: ShutdownConfig,
    /// How requests name their tenant.
    pub tenancy: TenancyConfig,
    /// Where data is kept: `memory` (development) or `postgres`.
    pub storage: StorageConfig,
    /// The cache each instance keeps of configuration and users.
    pub cache: Option<CacheConfig>,
    /// The first administrator and an automation client, created when missing.
    pub bootstrap: BootstrapConfig,
    /// The background jobs.
    pub jobs: JobsConfig,
    /// How the instance watches its own health.
    pub health: HealthConfig,
    /// What is logged, and how.
    pub log: LogConfig,
    /// Traces and the labels of metrics.
    pub telemetry: TelemetryConfig,
    /// Fetching of clients' `jwks_uri`; without it, only JWK Sets given inline are accepted.
    pub client_jwks: Option<ClientJwksConfig>,
    /// Delivery of logout tokens and backchannel authentication (CIBA) pings to clients;
    /// without it, neither is sent.
    pub backchannel_logout: Option<BackchannelLogoutConfig>,
    /// Posting the events of realms that name the `webhook` sink; without it, that sink is
    /// unknown.
    pub event_webhook: Option<WebhookConfig>,
    /// Talking to identity providers; without it, brokering is off.
    pub brokering: Option<BrokeringConfig>,
    /// Reaching users' authentication devices for backchannel authentication (CIBA); without it,
    /// such requests are refused as unreachable.
    pub authentication_channel: Option<AuthenticationChannelConfig>,
    /// Obtaining access tokens for SMTP's `XOAUTH2`; without it, such mail settings cannot be
    /// used.
    pub smtp_tokens: Option<SmtpTokensConfig>,
    /// A PEM file of certificate authorities SMTP servers are verified against besides the
    /// Mozilla root store, read at startup.
    pub smtp_trust_anchors: Option<PathBuf>,
    /// TLS client certificates passed on by a TLS-terminating proxy (RFC 8705 mutual TLS);
    /// without it, none are taken.
    pub client_certificates: Option<ClientCertificateConfig>,
    /// The addresses requests on realms' behalf may go to.
    pub outbound: OutboundConfig,
    /// The admin API.
    pub admin: AdminConfig,
    /// The account API.
    pub account: AccountConfig,
    /// Impersonating users.
    pub impersonation: ImpersonationConfig,
    /// The login pages' theme.
    pub theme: ThemeConfig,
    /// Hashing passwords.
    pub password_hashing: PasswordHashingConfig,
    /// Where realms refusing breached passwords ask about them; without it, such passwords
    /// pass unchecked.
    pub breached_passwords: Option<BreachedPasswordsConfig>,
    /// What uploaded images and modules are scanned with; without it, they are stored
    /// unscanned.
    pub malware_scanning: Option<MalwareScanningConfig>,
    /// How much e-mail one address gets and one organization sends.
    pub mail_limits: MailLimitsConfig,
    /// What every tenant may use unless its own limits, set through the admin API and applied
    /// at once on every instance, say otherwise; unset limits are unlimited.
    pub limits: TenantLimits,
    /// Realm documents imported at startup.
    pub import: ImportConfig,
    /// The operator's WebAssembly components.
    pub components: ComponentsConfig,
    /// The sections of extensions, compiled-in ones and components, by extension name.
    pub extensions: BTreeMap<String, serde_json::Value>,
}

impl ServerConfig {
    /// Reads the configuration file and the files secret settings name synchronously: load
    /// before the runtime starts.
    pub fn load() -> Result<Self, ConfigError> {
        let file = std::env::var(source::FILE_VARIABLE).ok();
        Self::figment(file.as_deref().map(Path::new))
            .extract()
            .map_err(|e| ConfigError(Box::new(e)))
    }

    fn figment(file: Option<&Path>) -> Figment {
        let environment = Env::prefixed(source::ENV_PREFIX)
            .ignore(&[source::FILE_KEY])
            .split(source::ENV_SECTION_SEPARATOR);
        let settings = file
            .into_iter()
            .fold(
                Figment::from(Serialized::defaults(Self::default())),
                |figment, file| FileFormat::of(file).merged(figment, file),
            )
            .merge(&environment);
        secrets::verbatim(&environment)
            .into_iter()
            .fold(settings, |settings, (key, secret)| {
                settings.merge(Serialized::default(&key, secret))
            })
    }
}

/// The format of the configuration file, by its extension.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FileFormat {
    Toml,
    Json,
}

impl FileFormat {
    fn of(file: &Path) -> Self {
        if file
            .extension()
            .and_then(OsStr::to_str)
            .is_some_and(|extension| extension.eq_ignore_ascii_case(source::JSON_EXTENSION))
        {
            Self::Json
        } else {
            Self::Toml
        }
    }

    fn merged(self, figment: Figment, file: &Path) -> Figment {
        match self {
            Self::Toml => figment.merge(Toml::file(file)),
            Self::Json => figment.merge(Json::file(file)),
        }
    }
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            http: HttpConfig::default(),
            management: ManagementConfig::default(),
            connections: ConnectionConfig::default(),
            shutdown: ShutdownConfig::default(),
            tenancy: TenancyConfig::default(),
            storage: StorageConfig::Memory,
            cache: Some(CacheConfig::default()),
            bootstrap: BootstrapConfig::default(),
            jobs: JobsConfig::default(),
            health: HealthConfig::default(),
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
            outbound: OutboundConfig::default(),
            admin: AdminConfig::default(),
            account: AccountConfig::default(),
            impersonation: ImpersonationConfig::default(),
            theme: ThemeConfig::default(),
            password_hashing: PasswordHashingConfig::default(),
            breached_passwords: Some(BreachedPasswordsConfig::default()),
            malware_scanning: None,
            mail_limits: MailLimitsConfig::default(),
            limits: TenantLimits::default(),
            import: ImportConfig::default(),
            components: ComponentsConfig::default(),
            extensions: BTreeMap::new(),
        }
    }
}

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
