use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::path::PathBuf;

use ipnet::IpNet;
use kc_model::TenantName;
use serde::{Deserialize, Serialize};
use url::Url;

use super::defaults;
use crate::tenancy::TenantResolution;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpConfig {
    pub bind: SocketAddr,
    /// The URL clients use to reach the server; issuers are derived from it.
    pub public_url: Url,
    #[serde(default)]
    pub proxies: ProxyConfig,
}

impl Default for HttpConfig {
    fn default() -> Self {
        Self {
            bind: SocketAddr::from((defaults::BIND_ADDRESS, defaults::PORT)),
            public_url: Url::parse(defaults::PUBLIC_URL).expect("valid default URL"),
            proxies: ProxyConfig::default(),
        }
    }
}

/// The proxies in front of the server (load balancers, ingress controllers, TLS terminators):
/// what they forward about the client is believed from them only.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ProxyConfig {
    /// Their networks, e.g. `10.0.0.0/8` or `192.0.2.7/32`; none trusts no peer, and every
    /// request's client is its peer.
    pub trusted: BTreeSet<IpNet>,
    /// The header they name the client in.
    pub header: ForwardedHeader,
}

/// The header proxies forward the client's address in.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ForwardedHeader {
    /// `X-Forwarded-For`, a comma-separated list of addresses.
    #[default]
    XForwardedFor,
    /// `Forwarded` (RFC 7239), its `for` parameters.
    Forwarded,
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

/// Where TLS client certificates come from: a header set by a TLS-terminating proxy, believed
/// on requests from the trusted proxies (`http.proxies.trusted`) only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientCertificateConfig {
    pub header: CertificateHeader,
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
