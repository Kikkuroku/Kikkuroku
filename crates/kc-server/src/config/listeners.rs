use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::path::PathBuf;

use super::PublicUrl;
use super::{defaults, reference};
use crate::tenancy::TenantResolution;
use ipnet::IpNet;
use kc_model::{Secret, TenantName};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// The public listener: login pages, the protocols' endpoints and the APIs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct HttpConfig {
    /// The address and port to listen on.
    pub bind: SocketAddr,
    /// The URL clients use to reach the server; issuers are derived from it.
    pub public_url: PublicUrl,
    /// The proxies in front of the server.
    #[serde(default)]
    pub proxies: ProxyConfig,
    /// `Strict-Transport-Security` on answers that set none, when `public_url` is https;
    /// `null` leaves it to the proxy in front.
    pub strict_transport_security: Option<StrictTransportConfig>,
}

impl Default for HttpConfig {
    fn default() -> Self {
        Self {
            bind: SocketAddr::from((defaults::BIND_ADDRESS, defaults::PORT)),
            public_url: PublicUrl::localhost(defaults::PORT),
            proxies: ProxyConfig::default(),
            strict_transport_security: Some(StrictTransportConfig::default()),
        }
    }
}

/// What `Strict-Transport-Security` asks of browsers: to reach the host, and with
/// `include_subdomains` its subdomains, over https only for `max_age_secs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct StrictTransportConfig {
    /// How long browsers keep to https, in seconds.
    pub max_age_secs: u64,
    /// Whether the host's subdomains are covered too.
    pub include_subdomains: bool,
}

impl Default for StrictTransportConfig {
    fn default() -> Self {
        Self {
            max_age_secs: defaults::STRICT_TRANSPORT_MAX_AGE_SECS,
            include_subdomains: true,
        }
    }
}

/// The proxies in front of the server (load balancers, ingress controllers, TLS terminators):
/// what they forward about the client is believed from them only.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct ProxyConfig {
    /// Their networks, e.g. `10.0.0.0/8` or `192.0.2.7/32`; none trusts no peer, and every
    /// request's client is its peer.
    #[schemars(with = "BTreeSet<String>")]
    pub trusted: BTreeSet<IpNet>,
    /// The header they name the client in.
    pub header: ForwardedHeader,
}

/// The header proxies forward the client's address in.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ForwardedHeader {
    /// `X-Forwarded-For`, a comma-separated list of addresses.
    #[default]
    XForwardedFor,
    /// `Forwarded` (RFC 7239), its `for` parameters.
    Forwarded,
}

/// The management listener: metrics and health, kept off the public port.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ManagementConfig {
    /// The address and port to listen on.
    pub bind: SocketAddr,
    /// Also serves the health endpoints on the public port.
    pub health_on_public_port: bool,
    /// The bearer token `/metrics` asks for; unset, metrics are served to anyone reaching the
    /// listener. Health stays open for the platform's probes.
    #[serde(default, deserialize_with = "reference::optional_secret")]
    #[schemars(extend("x-secret" = true))]
    pub metrics_token: Option<Secret>,
}

/// How the server stops on `SIGTERM` or Ctrl-C.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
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
            bind: SocketAddr::from((defaults::MANAGEMENT_BIND_ADDRESS, defaults::MANAGEMENT_PORT)),
            health_on_public_port: false,
            metrics_token: None,
        }
    }
}

impl ManagementConfig {
    /// Whether anyone who reaches the listener from another host reads `/metrics`: it listens
    /// beyond loopback and asks for no token.
    #[must_use]
    pub fn opens_metrics_to_the_network(&self) -> bool {
        !self.bind.ip().is_loopback() && self.metrics_token.is_none()
    }
}

/// How requests name their tenant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TenancyConfig {
    /// By a path segment (`/t/{tenant}/…`) or by the host (`{tenant}.{domain}`).
    pub resolution: TenantResolution,
    /// Tenant hosting the operators' `master` realm.
    pub system_tenant: TenantName,
}

impl Default for TenancyConfig {
    fn default() -> Self {
        Self {
            resolution: TenantResolution::Path,
            system_tenant: TenantName::from_builtin(defaults::SYSTEM_TENANT),
        }
    }
}

/// Where TLS client certificates come from: a header set by a TLS-terminating proxy, believed
/// on requests from the trusted proxies (`http.proxies.trusted`) only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ClientCertificateConfig {
    /// How the proxy passes the certificate.
    pub header: CertificateHeader,
    /// A PEM file of the authorities `tls_client_auth` certificates must chain to, read at
    /// startup; without it the proxy's verification is relied on.
    #[serde(default)]
    pub trust_anchors: Option<PathBuf>,
}

/// How the proxy passes the certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum CertificateHeader {
    /// `Client-Cert` and `Client-Cert-Chain` (RFC 9440).
    Rfc9440,
    /// `ssl-client-cert` with nginx's `$ssl_client_escaped_cert` (URL-encoded PEM).
    Nginx,
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    fn listening_on(address: Ipv4Addr, metrics_token: Option<&str>) -> ManagementConfig {
        ManagementConfig {
            bind: SocketAddr::from((address, defaults::MANAGEMENT_PORT)),
            metrics_token: metrics_token.map(Secret::new),
            ..ManagementConfig::default()
        }
    }

    #[test]
    fn the_management_listener_is_for_the_host_itself_by_default() {
        let management = ManagementConfig::default();
        assert!(management.bind.ip().is_loopback());
        assert_eq!(management.bind.port(), defaults::MANAGEMENT_PORT);
        assert!(!management.opens_metrics_to_the_network());
    }

    #[test]
    fn metrics_are_open_to_the_network_beyond_loopback_without_a_token() {
        const TOKEN: &str = "a-metrics-token-of-the-operator";
        assert!(listening_on(Ipv4Addr::UNSPECIFIED, None).opens_metrics_to_the_network());
        assert!(!listening_on(Ipv4Addr::UNSPECIFIED, Some(TOKEN)).opens_metrics_to_the_network());
        assert!(!listening_on(Ipv4Addr::LOCALHOST, None).opens_metrics_to_the_network());
    }
}
