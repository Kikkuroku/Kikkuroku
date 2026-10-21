use std::error::Error;
use std::fmt;
use std::net::SocketAddr;
use std::path::Path;
use std::time::Duration;

use figment::Figment;
use figment::providers::{Env, Format, Serialized, Toml};
use kc_model::{Secret, TenantName, Username};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::tenancy::TenantResolution;

/// Server configuration: defaults, then an optional TOML file (`KC_CONFIG`), then `KC_`
/// environment variables with `__` as the section separator (`KC_HTTP__BIND=0.0.0.0:80`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ServerConfig {
    pub http: HttpConfig,
    pub tenancy: TenancyConfig,
    pub storage: StorageConfig,
    pub cache: Option<CacheConfig>,
    pub bootstrap: BootstrapConfig,
    pub jobs: JobsConfig,
    pub log: LogConfig,
}

impl ServerConfig {
    pub fn load() -> Result<Self, ConfigError> {
        let file = std::env::var("KC_CONFIG").ok();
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
            .merge(Env::prefixed("KC_").ignore(&["CONFIG"]).split("__"))
    }
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            http: HttpConfig::default(),
            tenancy: TenancyConfig::default(),
            storage: StorageConfig::Memory,
            cache: Some(CacheConfig::default()),
            bootstrap: BootstrapConfig::default(),
            jobs: JobsConfig::default(),
            log: LogConfig::default(),
        }
    }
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
            bind: SocketAddr::from(([0, 0, 0, 0], 8080)),
            public_url: Url::parse("http://localhost:8080").expect("valid default URL"),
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
            system_tenant: TenantName::parse("system").expect("valid name"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum StorageConfig {
    Memory,
    Postgres { url: Secret },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CacheConfig {
    pub max_entries: u64,
    pub ttl_secs: u64,
}

impl Default for CacheConfig {
    fn default() -> Self {
        Self {
            max_entries: 100_000,
            ttl_secs: 300,
        }
    }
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
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobsConfig {
    pub purge_interval_secs: u64,
}

impl Default for JobsConfig {
    fn default() -> Self {
        Self {
            purge_interval_secs: 300,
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
            filter: "info".to_owned(),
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
            Ok(())
        });
    }
}
