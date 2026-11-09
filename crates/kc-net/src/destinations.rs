use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use ipnet::IpNet;
use tokio::net::TcpStream;
use url::{Host, Url};

use crate::address::public;
use crate::error::Unreachable;

const IPV6_OPEN: char = '[';
const IPV6_CLOSE: char = ']';

/// The addresses the server connects to on realms' behalf: public ones, and those of the
/// networks the operator allows. The default allows public addresses only.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Destinations {
    allowed: Arc<[IpNet]>,
}

impl Destinations {
    /// Public addresses and those of `allowed`.
    pub fn new(allowed: impl IntoIterator<Item = IpNet>) -> Self {
        Self {
            allowed: allowed.into_iter().collect(),
        }
    }

    #[must_use]
    pub fn allows(&self, address: IpAddr) -> bool {
        let address = address.to_canonical();
        public(address)
            || self
                .allowed
                .iter()
                .any(|network| network.contains(&address))
    }

    /// Whether `host` may be connected to: an address when it is allowed, a name always, as
    /// its addresses are checked when it resolves ([`Self::addresses`]).
    #[must_use]
    pub fn allows_host(&self, host: &Host<&str>) -> bool {
        match host {
            Host::Ipv4(address) => self.allows(IpAddr::V4(*address)),
            Host::Ipv6(address) => self.allows(IpAddr::V6(*address)),
            Host::Domain(_) => true,
        }
    }

    /// Whether `url` names a host that may be connected to ([`Self::allows_host`]).
    #[must_use]
    pub fn allows_url(&self, url: &Url) -> bool {
        url.host().is_some_and(|host| self.allows_host(&host))
    }

    /// The allowed addresses of `host`, a name or an address (IPv6 in brackets or not), with
    /// `port`; refused when there are none.
    pub async fn addresses(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>, Unreachable> {
        let name = host
            .trim_start_matches(IPV6_OPEN)
            .trim_end_matches(IPV6_CLOSE);
        let allowed: Vec<SocketAddr> = tokio::net::lookup_host((name, port))
            .await
            .map_err(|error| Unreachable::unresolved(host, error))?
            .filter(|address| self.allows(address.ip()))
            .collect();
        if allowed.is_empty() {
            Err(Unreachable::refused(host))
        } else {
            Ok(allowed)
        }
    }

    /// A connection to the first allowed address of `host` that answers, each tried within
    /// `timeout`.
    pub async fn connect(&self, host: &str, port: u16, timeout: Duration) -> io::Result<TcpStream> {
        let mut failure = None;
        for address in self.addresses(host, port).await.map_err(io::Error::other)? {
            match tokio::time::timeout(timeout, TcpStream::connect(address)).await {
                Ok(Ok(stream)) => return Ok(stream),
                Ok(Err(error)) => failure = Some(error),
                Err(_) => failure = Some(io::ErrorKind::TimedOut.into()),
            }
        }
        Err(failure.unwrap_or_else(|| io::ErrorKind::AddrNotAvailable.into()))
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use tokio::net::TcpListener;

    use super::*;
    use crate::error::UnreachableKind;

    const TIMEOUT: Duration = Duration::from_secs(5);

    fn loopback() -> Destinations {
        Destinations::new(["127.0.0.0/8".parse().unwrap()])
    }

    #[test]
    fn public_addresses_and_allowed_networks_are_allowed() {
        let destinations = Destinations::new(["10.20.0.0/16".parse().unwrap()]);
        for allowed in [
            "1.1.1.1",
            "10.20.3.4",
            "::ffff:10.20.3.4",
            "2606:4700::1111",
        ] {
            assert!(destinations.allows(allowed.parse().unwrap()), "{allowed}");
        }
        for refused in [
            "10.21.0.1",
            "127.0.0.1",
            "169.254.169.254",
            "::1",
            "fd00::1",
        ] {
            assert!(!destinations.allows(refused.parse().unwrap()), "{refused}");
        }
        assert!(!Destinations::default().allows("10.20.3.4".parse().unwrap()));
    }

    #[test]
    fn hosts_are_addresses_checked_now_or_names_checked_as_they_resolve() {
        let destinations = Destinations::default();
        assert!(!destinations.allows_host(&Host::Ipv4(Ipv4Addr::new(169, 254, 169, 254))));
        assert!(!destinations.allows_host(&Host::Ipv6("::1".parse().unwrap())));
        assert!(destinations.allows_host(&Host::Ipv4(Ipv4Addr::new(1, 1, 1, 1))));
        assert!(destinations.allows_host(&Host::Domain("localhost")));
        let url = |text: &str| Url::parse(text).unwrap();
        assert!(!destinations.allows_url(&url("https://169.254.169.254/latest")));
        assert!(!destinations.allows_url(&url("https://[::ffff:127.0.0.1]/")));
        assert!(destinations.allows_url(&url("https://idp.example.com/")));
    }

    #[tokio::test]
    async fn names_resolve_to_allowed_addresses_only() {
        let refused = Destinations::default().addresses("localhost", 389).await;
        assert_eq!(refused.unwrap_err().kind(), UnreachableKind::Refused);
        let addresses = loopback().addresses("127.0.0.1", 389).await.unwrap();
        assert_eq!(addresses, [SocketAddr::from((Ipv4Addr::LOCALHOST, 389))]);
        let bracketed = Destinations::new(["::1/128".parse().unwrap()])
            .addresses("[::1]", 636)
            .await
            .unwrap();
        assert_eq!(bracketed, ["[::1]:636".parse().unwrap()]);
        let unresolved = loopback().addresses("nothing.invalid", 389).await;
        assert_eq!(unresolved.unwrap_err().kind(), UnreachableKind::Unresolved);
    }

    #[tokio::test]
    async fn connections_go_to_allowed_addresses_only() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let host = Ipv4Addr::LOCALHOST.to_string();
        let connected = loopback().connect(&host, port, TIMEOUT).await.unwrap();
        assert_eq!(connected.peer_addr().unwrap().port(), port);
        let refused = Destinations::default().connect(&host, port, TIMEOUT).await;
        assert!(refused.is_err());
    }
}
