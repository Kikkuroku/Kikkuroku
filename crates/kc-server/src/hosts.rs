use std::net::IpAddr;

use async_trait::async_trait;
use kc_model::DomainName;
use kc_oidc::registration::HostResolver;

/// Any port: only the addresses of a lookup are used.
const ANY_PORT: u16 = 0;

/// Resolves host names through the system's resolver.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct SystemHosts;

#[async_trait]
impl HostResolver for SystemHosts {
    async fn addresses(&self, name: &DomainName) -> Vec<IpAddr> {
        tokio::net::lookup_host((name.as_str(), ANY_PORT))
            .await
            .map(|addresses| addresses.map(|address| address.ip()).collect())
            .unwrap_or_default()
    }
}
