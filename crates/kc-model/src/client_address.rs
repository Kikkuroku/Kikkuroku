use std::net::IpAddr;

/// Where a request came from, as the server resolved it: the peer, or behind trusted proxies
/// the client address they forwarded; unknown when they forwarded none that reads as one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ClientAddress(Option<IpAddr>);

impl ClientAddress {
    #[must_use]
    pub const fn new(ip: Option<IpAddr>) -> Self {
        Self(ip)
    }

    #[must_use]
    pub const fn ip(self) -> Option<IpAddr> {
        self.0
    }
}
