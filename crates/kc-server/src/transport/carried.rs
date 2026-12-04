//! What the Keycloak-compatible routes pass on to the native routes they call in process.

use std::net::SocketAddr;

use axum::extract::ConnectInfo;
use axum::http::Extensions;
use kc_admin_compat::Carried;
use kc_model::ClientAddress;

use super::Transport;

/// How a request reached the server and from where, as established once for the request: the
/// native routes hold a call made for it to the realm's TLS requirement and record its client's
/// address, exactly as if the caller had asked them directly.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ConnectionFacts;

impl Carried for ConnectionFacts {
    fn carried(&self, request: &Extensions) -> Extensions {
        let carried = with::<Transport>(Extensions::new(), request);
        let carried = with::<ClientAddress>(carried, request);
        with::<ConnectInfo<SocketAddr>>(carried, request)
    }
}

/// `carried` with the `T` of `request`, if it has one.
fn with<T: Clone + Send + Sync + 'static>(carried: Extensions, request: &Extensions) -> Extensions {
    let mut carried = carried;
    if let Some(fact) = request.get::<T>() {
        carried.insert(fact.clone());
    }
    carried
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use super::*;
    use crate::transport::{Origin, Scheme};

    /// Something only the outer request's own routing means.
    #[derive(Debug, Clone, Copy)]
    struct Routing;

    #[test]
    fn the_connection_is_carried_and_nothing_else() {
        let client = IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1));
        let transport = Transport {
            scheme: Scheme::Http,
            origin: Origin::External,
        };
        let mut request = Extensions::new();
        request.insert(transport);
        request.insert(ClientAddress::new(Some(client)));
        request.insert(ConnectInfo(SocketAddr::new(client, 50_000)));
        request.insert(Routing);

        let carried = ConnectionFacts.carried(&request);
        assert_eq!(carried.get::<Transport>(), Some(&transport));
        assert_eq!(
            carried.get::<ClientAddress>(),
            Some(&ClientAddress::new(Some(client)))
        );
        assert!(carried.get::<ConnectInfo<SocketAddr>>().is_some());
        assert!(carried.get::<Routing>().is_none());
        assert!(ConnectionFacts.carried(&Extensions::new()).is_empty());
    }
}
