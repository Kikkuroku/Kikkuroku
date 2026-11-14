use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use kc_net::{Destinations, Unreachable, UnreachableKind};

use crate::error::{EmailError, EmailErrorKind, EmailResult};

/// The address a connection to `host` goes to: the first that `destinations` allow, resolved
/// within `limit`. Certificates are still verified for `host`.
pub(super) async fn address(
    destinations: &Destinations,
    host: &str,
    port: u16,
    limit: Duration,
) -> EmailResult<IpAddr> {
    tokio::time::timeout(limit, destinations.addresses(host, port))
        .await
        .map_err(|elapsed| EmailError::new(EmailErrorKind::Timeout, elapsed))?
        .map_err(unreachable)?
        .first()
        .map(SocketAddr::ip)
        .ok_or_else(|| EmailError::new(EmailErrorKind::Unavailable, host.to_owned()))
}

pub(super) fn unreachable(error: Unreachable) -> EmailError {
    let kind = match error.kind() {
        UnreachableKind::Unresolved => EmailErrorKind::Unavailable,
        UnreachableKind::Refused | UnreachableKind::Unencrypted => EmailErrorKind::Configuration,
    };
    EmailError::new(kind, error)
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    const LIMIT: Duration = Duration::from_secs(5);
    const SUBMISSION: u16 = 587;

    #[tokio::test]
    async fn connections_go_to_an_allowed_address_only() {
        let loopback = Destinations::new(["127.0.0.0/8".parse().unwrap()]);
        let allowed = address(&loopback, "127.0.0.1", SUBMISSION, LIMIT).await;
        assert_eq!(allowed.unwrap(), IpAddr::V4(Ipv4Addr::LOCALHOST));
        let refused = address(&Destinations::default(), "127.0.0.1", SUBMISSION, LIMIT).await;
        assert_eq!(refused.unwrap_err().kind(), EmailErrorKind::Configuration);
        let unresolved = address(&loopback, "smtp.invalid", SUBMISSION, LIMIT).await;
        assert_eq!(unresolved.unwrap_err().kind(), EmailErrorKind::Unavailable);
    }
}
