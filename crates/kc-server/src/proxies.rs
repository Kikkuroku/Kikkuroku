//! The client address of a request behind trusted proxies.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use axum::extract::rejection::ExtensionRejection;
use axum::extract::{ConnectInfo, Request, State};
use axum::http::HeaderMap;
use axum::http::header::FORWARDED;
use axum::middleware::Next;
use axum::response::Response;
use kc_model::ClientAddress;

use crate::config::{ForwardedHeader, ProxyConfig};
use crate::state::AppState;
use crate::transport::Transport;

/// Names and separators of the forwarding headers.
mod vocabulary {
    pub(super) const X_FORWARDED_FOR: &str = "x-forwarded-for";
    /// Between the hops of a header, and of its repeated fields.
    pub(super) const HOP_SEPARATOR: char = ',';
    /// Between the parameters of a `Forwarded` hop.
    pub(super) const PARAMETER_SEPARATOR: char = ';';
    pub(super) const VALUE_SEPARATOR: char = '=';
    /// The `Forwarded` parameter naming the client side of a hop.
    pub(super) const FOR: &str = "for";
    pub(super) const QUOTE: char = '"';
    pub(super) const IPV6_OPEN: char = '[';
    pub(super) const IPV6_CLOSE: char = ']';
    pub(super) const PORT_SEPARATOR: char = ':';
}

/// The most hops of a forwarding header read, from the right; a chain of more trusted
/// proxies leaves the client unknown.
const MAX_HOPS: usize = 32;

/// One hop of a forwarding header: the address of the side it came from, or something that is
/// none (`unknown`, an obfuscated identifier, garbage).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Hop {
    Address(IpAddr),
    Unreadable,
}

impl ProxyConfig {
    /// Whether `peer` is one of the trusted proxies.
    pub(crate) fn trusts(&self, peer: IpAddr) -> bool {
        self.trusted.iter().any(|network| network.contains(&peer))
    }

    /// The client of a request from `peer`: `peer` itself unless it is a trusted proxy.
    /// Otherwise the forwarding header is read from the right, the end the proxies append to:
    /// the client is the first hop that is no trusted proxy, unknown when that hop is not an
    /// address; the leftmost hop when every hop is a trusted proxy; `peer` without hops.
    pub(crate) fn client(&self, peer: IpAddr, headers: &HeaderMap) -> Option<IpAddr> {
        if !self.trusts(peer) {
            return Some(peer);
        }
        let hops = hops(self.header, headers);
        let outermost = hops
            .iter()
            .rev()
            .take(MAX_HOPS)
            .find(|hop| !matches!(hop, Hop::Address(proxy) if self.trusts(*proxy)));
        match (outermost, hops.first()) {
            (Some(Hop::Address(client)), _) => Some(*client),
            (None, _) if hops.len() > MAX_HOPS => None,
            (None, Some(Hop::Address(first))) => Some(*first),
            (None, None) => Some(peer),
            (Some(Hop::Unreadable), _) | (None, Some(Hop::Unreadable)) => None,
        }
    }
}

/// The hops of `header` in `headers`, left to right, over all its fields.
fn hops(header: ForwardedHeader, headers: &HeaderMap) -> Vec<Hop> {
    let name = match header {
        ForwardedHeader::XForwardedFor => vocabulary::X_FORWARDED_FOR,
        ForwardedHeader::Forwarded => FORWARDED.as_str(),
    };
    headers
        .get_all(name)
        .iter()
        .flat_map(|field| match field.to_str() {
            Ok(text) => text
                .split(vocabulary::HOP_SEPARATOR)
                .map(|hop| match header {
                    ForwardedHeader::XForwardedFor => node(hop),
                    ForwardedHeader::Forwarded => forwarded_for(hop),
                })
                .collect(),
            Err(_) => vec![Hop::Unreadable],
        })
        .collect()
}

/// The `for` parameter of a `Forwarded` hop (RFC 7239 section 4).
fn forwarded_for(hop: &str) -> Hop {
    hop.split(vocabulary::PARAMETER_SEPARATOR)
        .filter_map(|pair| pair.split_once(vocabulary::VALUE_SEPARATOR))
        .find(|(name, _)| name.trim().eq_ignore_ascii_case(vocabulary::FOR))
        .map_or(Hop::Unreadable, |(_, value)| node(value))
}

/// A node (RFC 7239 section 6): an IPv4 address, a bracketed IPv6 address or, as
/// `X-Forwarded-For` writes it, a bare one; each optionally with a port; quoted or not.
fn node(text: &str) -> Hop {
    let text = text.trim();
    let text = text
        .strip_prefix(vocabulary::QUOTE)
        .and_then(|quoted| quoted.strip_suffix(vocabulary::QUOTE))
        .unwrap_or(text);
    let address = if let Some(bracketed) = text.strip_prefix(vocabulary::IPV6_OPEN) {
        bracketed
            .split_once(vocabulary::IPV6_CLOSE)
            .filter(|(_, rest)| {
                rest.is_empty()
                    || rest
                        .strip_prefix(vocabulary::PORT_SEPARATOR)
                        .is_some_and(is_port)
            })
            .and_then(|(address, _)| address.parse::<Ipv6Addr>().ok())
            .map(IpAddr::V6)
    } else {
        text.parse::<IpAddr>().ok().or_else(|| {
            text.split_once(vocabulary::PORT_SEPARATOR)
                .filter(|(_, port)| is_port(port))
                .and_then(|(address, _)| address.parse::<Ipv4Addr>().ok())
                .map(IpAddr::V4)
        })
    };
    address.map_or(Hop::Unreadable, Hop::Address)
}

fn is_port(text: &str) -> bool {
    text.parse::<u16>().is_ok()
}

/// Records where the request came from ([`ClientAddress`]) and how it reached the server
/// ([`Transport`], when the peer is known) for the handlers.
pub(crate) async fn client_address(
    State(state): State<AppState>,
    peer: Result<ConnectInfo<SocketAddr>, ExtensionRejection>,
    mut request: Request,
    next: Next,
) -> Response {
    let proxies = &state.config().http.proxies;
    let peer = peer.ok().map(|ConnectInfo(peer)| peer.ip());
    let client = peer.and_then(|peer| proxies.client(peer, request.headers()));
    let transport = peer.map(|peer| Transport::of(proxies, peer, client, request.headers()));
    request.extensions_mut().insert(ClientAddress::new(client));
    if let Some(transport) = transport {
        request.extensions_mut().insert(transport);
    }
    next.run(request).await
}

#[cfg(test)]
mod tests {
    use axum::http::HeaderValue;

    use super::*;

    const PROXY: &str = "10.0.0.5";
    const INNER_PROXY: &str = "10.1.0.9";
    const CLIENT: &str = "203.0.113.7";
    const SPOOFED: &str = "198.51.100.1";

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    fn proxies(header: ForwardedHeader) -> ProxyConfig {
        ProxyConfig {
            trusted: [
                "10.0.0.0/16".parse().unwrap(),
                "10.1.0.9/32".parse().unwrap(),
            ]
            .into(),
            header,
        }
    }

    fn headers(name: &str, fields: &[&str]) -> HeaderMap {
        fields.iter().fold(HeaderMap::new(), |mut headers, field| {
            headers.append(
                axum::http::HeaderName::from_bytes(name.as_bytes()).unwrap(),
                HeaderValue::from_str(field).unwrap(),
            );
            headers
        })
    }

    fn client(peer: &str, fields: &[&str]) -> Option<IpAddr> {
        proxies(ForwardedHeader::XForwardedFor)
            .client(ip(peer), &headers(vocabulary::X_FORWARDED_FOR, fields))
    }

    #[test]
    fn untrusted_peers_are_the_client_whatever_they_forward() {
        assert_eq!(client(SPOOFED, &[CLIENT]), Some(ip(SPOOFED)));
        assert_eq!(client(CLIENT, &[]), Some(ip(CLIENT)));
    }

    #[test]
    fn the_client_is_the_first_hop_from_the_right_that_is_no_trusted_proxy() {
        assert_eq!(client(PROXY, &[CLIENT]), Some(ip(CLIENT)));
        assert_eq!(
            client(PROXY, &[&[SPOOFED, CLIENT, INNER_PROXY].join(", ")]),
            Some(ip(CLIENT)),
            "what the client claims on the left is not believed"
        );
        assert_eq!(
            client(PROXY, &[&[SPOOFED, CLIENT].join(","), INNER_PROXY]),
            Some(ip(CLIENT)),
            "repeated fields are one list"
        );
        assert_eq!(client(PROXY, &[]), Some(ip(PROXY)), "no hops");
        assert_eq!(
            client(PROXY, &[&[INNER_PROXY, PROXY].join(",")]),
            Some(ip(INNER_PROXY)),
            "every hop a trusted proxy: the leftmost"
        );
        assert_eq!(client(PROXY, &["1.2.3.4:5678"]), Some(ip("1.2.3.4")));
        assert_eq!(client(PROXY, &["2001:db8::1"]), Some(ip("2001:db8::1")));
    }

    #[test]
    fn unreadable_hops_leave_the_client_unknown() {
        assert_eq!(client(PROXY, &["unknown"]), None);
        assert_eq!(client(PROXY, &[&["garbage", INNER_PROXY].join(",")]), None);
        assert_eq!(
            client(PROXY, &[&["garbage", CLIENT].join(",")]),
            Some(ip(CLIENT)),
            "what lies left of the client does not matter"
        );
        let long: Vec<&str> = std::iter::repeat_n(INNER_PROXY, MAX_HOPS + 1).collect();
        assert_eq!(client(PROXY, &[&long.join(",")]), None);
    }

    #[test]
    fn forwarded_names_the_client_in_its_for_parameters() {
        let forwarded = |fields: &[&str]| {
            proxies(ForwardedHeader::Forwarded).client(ip(PROXY), &headers("forwarded", fields))
        };
        assert_eq!(
            forwarded(&[r#"for=198.51.100.1;proto=https, For="[2001:db8::7]:4711";by=10.0.0.5"#]),
            Some(ip("2001:db8::7"))
        );
        assert_eq!(
            forwarded(&["for=203.0.113.7:1234", "for=10.1.0.9"]),
            Some(ip(CLIENT))
        );
        assert_eq!(forwarded(&["for=_hidden"]), None);
        assert_eq!(forwarded(&["proto=https"]), None, "no for parameter");
        assert_eq!(forwarded(&[r#"for="[2001:db8::7"#]), None);
    }
}
