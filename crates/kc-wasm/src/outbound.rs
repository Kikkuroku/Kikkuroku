use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use reqwest::header::{HOST, HeaderMap, HeaderName, HeaderValue};
use reqwest::redirect::Policy;
use url::{Host, Url};

use crate::bindings::event_sink::kikkuroku::extension::http::{HttpError, Request, Response};
use crate::error::{WasmError, WasmErrorKind, WasmResult};

const HTTPS: &str = "https";
const HTTP: &str = "http";
const SUBDOMAINS: &str = "*.";
const SUBDOMAIN_SEPARATOR: char = '.';
const NO_PUBLIC_ADDRESS: &str = "the host resolves to no address the server reaches";
const USER_AGENT: &str = concat!("kikkuroku-component/", env!("CARGO_PKG_VERSION"));
/// Headers a request may carry.
const HEADERS: usize = 64;

/// How components reach the network over HTTP.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HttpLimits {
    /// Requests one call may send.
    pub requests: u32,
    /// The largest answer read, in bytes.
    pub response_bytes: usize,
    /// How long one request may take.
    pub timeout: Duration,
    /// Allows `http` URLs besides `https`, for development.
    pub allow_http: bool,
    /// Allows loopback, private, link-local and other addresses that are not public.
    pub private_networks: bool,
}

impl Default for HttpLimits {
    fn default() -> Self {
        Self {
            requests: 8,
            response_bytes: 1 << 20,
            timeout: Duration::from_secs(10),
            allow_http: false,
            private_networks: false,
        }
    }
}

/// The client components send with: no redirects, no proxy, and names resolved to public
/// addresses only unless private networks are allowed, so a request connects to an address
/// that was checked.
pub(crate) fn client(limits: &HttpLimits) -> WasmResult<reqwest::Client> {
    let builder = reqwest::Client::builder()
        .redirect(Policy::none())
        .no_proxy()
        .timeout(limits.timeout)
        .user_agent(USER_AGENT);
    let builder = if limits.private_networks {
        builder
    } else {
        builder.dns_resolver(Arc::new(PublicOnly))
    };
    builder
        .build()
        .map_err(|error| WasmError::new(WasmErrorKind::Host, error))
}

/// Resolves names to their public addresses only.
struct PublicOnly;

impl Resolve for PublicOnly {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().to_owned();
        Box::pin(async move {
            let addresses = public_addresses(&host).await?;
            Ok(Box::new(addresses.into_iter()) as Addrs)
        })
    }
}

async fn public_addresses(
    host: &str,
) -> Result<Vec<SocketAddr>, Box<dyn std::error::Error + Send + Sync>> {
    let addresses: Vec<SocketAddr> = tokio::net::lookup_host((host, 0))
        .await?
        .filter(|address| public(address.ip()))
        .collect();
    if addresses.is_empty() {
        Err(NO_PUBLIC_ADDRESS.into())
    } else {
        Ok(addresses)
    }
}

/// Whether `address` is on the public internet: not loopback, private, link-local (cloud
/// metadata included), shared, reserved, documentation, multicast or unspecified.
pub(crate) fn public(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(v4) => public_v4(v4),
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or_else(|| public_v6(v6), public_v4),
    }
}

fn public_v4(address: Ipv4Addr) -> bool {
    let [first, second, third, _] = address.octets();
    let shared = first == 100 && (64..128).contains(&second);
    let protocol_assignments = first == 192 && second == 0 && third == 0;
    let benchmarking = first == 198 && (second == 18 || second == 19);
    let reserved = first == 0 || first >= 240;
    !(address.is_loopback()
        || address.is_private()
        || address.is_link_local()
        || address.is_unspecified()
        || address.is_broadcast()
        || address.is_multicast()
        || address.is_documentation()
        || shared
        || protocol_assignments
        || benchmarking
        || reserved)
}

/// Whether `address` is global unicast (`2000::/3`) outside the ranges set aside in it
/// (protocol assignments with Teredo, documentation); NAT64 and 6to4 addresses lead to the IPv4
/// address they embed, which decides.
fn public_v6(address: Ipv6Addr) -> bool {
    match address.segments() {
        [0x64, 0xff9b, 0, 0, 0, 0, high, low] | [0x2002, high, low, ..] => {
            public_v4(embedded(high, low))
        }
        [first, second, ..] => {
            let global = first & 0xe000 == 0x2000;
            let protocol_assignments = first == 0x2001 && second < 0x0200;
            let documentation =
                (first == 0x2001 && second == 0x0db8) || (first == 0x3fff && second < 0x1000);
            global && !protocol_assignments && !documentation
        }
    }
}

fn embedded(high: u16, low: u16) -> Ipv4Addr {
    Ipv4Addr::from(u32::from(high) << 16 | u32::from(low))
}

/// Whether `host` is one of `declared`: a name, an address, or `*.example.com` for the
/// subdomains of `example.com`. Compared in lower case.
pub(crate) fn declared(declared: &[String], host: &str) -> bool {
    let host = host.to_lowercase();
    declared.iter().any(|pattern| {
        let pattern = pattern.to_lowercase();
        match pattern.strip_prefix(SUBDOMAINS) {
            Some(domain) => host
                .strip_suffix(domain)
                .and_then(|label| label.strip_suffix(SUBDOMAIN_SEPARATOR))
                .is_some_and(|label| !label.is_empty()),
            None => host == pattern,
        }
    })
}

/// What one call may still send, and the rules it sends by.
pub(crate) struct Calls {
    client: reqwest::Client,
    hosts: Arc<[String]>,
    limits: HttpLimits,
    left: u32,
}

impl Calls {
    pub(crate) fn new(client: reqwest::Client, hosts: Arc<[String]>, limits: HttpLimits) -> Self {
        Self {
            client,
            hosts,
            left: limits.requests,
            limits,
        }
    }

    pub(crate) async fn send(&mut self, request: Request) -> Result<Response, HttpError> {
        if self.left == 0 {
            return Err(HttpError::Refused(format!(
                "a call sends at most {} requests",
                self.limits.requests
            )));
        }
        self.left = self.left.saturating_sub(1);
        let url = self.allowed(&request.url).await?;
        let method = reqwest::Method::from_bytes(request.method.as_bytes())
            .map_err(|error| HttpError::Refused(error.to_string()))?;
        let headers = headers(&request.headers)?;
        let response = self
            .client
            .request(method, url)
            .headers(headers)
            .body(request.body)
            .send()
            .await
            .map_err(|error| HttpError::Unavailable(error.without_url().to_string()))?;
        let status = response.status().as_u16();
        let headers = response
            .headers()
            .iter()
            .filter_map(|(name, value)| {
                value
                    .to_str()
                    .ok()
                    .map(|value| (name.as_str().to_owned(), value.to_owned()))
            })
            .collect();
        let body = limited(response, self.limits.response_bytes).await?;
        Ok(Response {
            status,
            headers,
            body,
        })
    }

    /// `url` when the rules allow it: its scheme, a host the component declared, and an address
    /// the server reaches.
    async fn allowed(&self, url: &str) -> Result<Url, HttpError> {
        let refused = |reason: &str| HttpError::Refused(reason.to_owned());
        let url = Url::parse(url).map_err(|error| HttpError::Refused(error.to_string()))?;
        let scheme_allowed =
            url.scheme() == HTTPS || (self.limits.allow_http && url.scheme() == HTTP);
        if !scheme_allowed {
            return Err(refused("only https URLs are allowed"));
        }
        let host = url
            .host_str()
            .ok_or_else(|| refused("the URL names no host"))?;
        if !declared(
            &self.hosts,
            host.trim_start_matches('[').trim_end_matches(']'),
        ) {
            return Err(HttpError::Refused(format!(
                "the component did not declare the host {host}"
            )));
        }
        if !self.limits.private_networks {
            let reachable = match url.host() {
                Some(Host::Ipv4(address)) => public(IpAddr::V4(address)),
                Some(Host::Ipv6(address)) => public(IpAddr::V6(address)),
                Some(Host::Domain(name)) => public_addresses(name).await.is_ok(),
                None => false,
            };
            if !reachable {
                return Err(refused(NO_PUBLIC_ADDRESS));
            }
        }
        Ok(url)
    }
}

/// What a request of a component carries as headers, `Host` left out; at most `HEADERS`.
fn headers(headers: &[(String, String)]) -> Result<HeaderMap, HttpError> {
    let refused = |error: &dyn std::fmt::Display| HttpError::Refused(error.to_string());
    if headers.len() > HEADERS {
        return Err(HttpError::Refused(format!(
            "a request carries at most {HEADERS} headers"
        )));
    }
    headers
        .iter()
        .filter(|(name, _)| !name.eq_ignore_ascii_case(HOST.as_str()))
        .try_fold(HeaderMap::new(), |mut map, (name, value)| {
            map.try_append(
                HeaderName::from_bytes(name.as_bytes()).map_err(|error| refused(&error))?,
                HeaderValue::from_str(value).map_err(|error| refused(&error))?,
            )
            .map_err(|error| refused(&error))?;
            Ok(map)
        })
}

/// The body of `response`, refused once it grows past `limit` bytes.
async fn limited(mut response: reqwest::Response, limit: usize) -> Result<Vec<u8>, HttpError> {
    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|error| HttpError::Unavailable(error.without_url().to_string()))?
    {
        if body.len().saturating_add(chunk.len()) > limit {
            return Err(HttpError::TooLarge);
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    proptest! {
        #[test]
        fn ipv6_forms_of_an_ipv4_address_are_public_as_it_is(bits in any::<u32>()) {
            let v4 = Ipv4Addr::from(bits);
            let [a, b, c, d] = v4.octets();
            let [high, low] = [u16::from_be_bytes([a, b]), u16::from_be_bytes([c, d])];
            let forms = [
                v4.to_ipv6_mapped(),
                Ipv6Addr::new(0x64, 0xff9b, 0, 0, 0, 0, high, low),
                Ipv6Addr::new(0x2002, high, low, 0, 0, 0, 0, 1),
            ];
            for v6 in forms {
                prop_assert_eq!(public(IpAddr::V6(v6)), public(IpAddr::V4(v4)), "{}", v6);
            }
        }
    }

    #[test]
    fn only_public_addresses_are_public() {
        for address in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "255.255.255.255",
            "224.0.0.1",
            "192.0.2.1",
            "198.18.0.1",
            "240.0.0.1",
            "::1",
            "::",
            "fd00::1",
            "fe80::1",
            "2001:db8::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "::7f00:1",
            "64:ff9b::a9fe:a9fe",
            "64:ff9b::a00:1",
            "64:ff9b:1::1",
            "2002:7f00:1::1",
            "2002:a00:1::",
            "2001::1",
            "2001:2::1",
            "3fff::1",
            "fec0::1",
            "100::1",
            "5f00::1",
        ] {
            assert!(!public(address.parse().unwrap()), "{address}");
        }
        for address in [
            "93.184.215.14",
            "1.1.1.1",
            "2606:4700:4700::1111",
            "::ffff:8.8.8.8",
            "64:ff9b::808:808",
            "2002:808:808::1",
            "2a00:1450:4001::200e",
        ] {
            assert!(public(address.parse().unwrap()), "{address}");
        }
    }

    #[test]
    fn requests_carry_few_headers_without_host() {
        let header = |name: &str| (name.to_owned(), "value".to_owned());
        let carried = headers(&[header("Host"), header("accept"), header("accept")]).unwrap();
        assert_eq!(carried.len(), 2);
        assert!(carried.get(HOST).is_none());
        let many: Vec<(String, String)> = (0..=HEADERS).map(|_| header("accept")).collect();
        assert!(headers(&many).is_err());
        assert!(headers(&many[1..]).is_ok());
        assert!(headers(&[header("bad name")]).is_err());
    }

    #[test]
    fn hosts_match_names_addresses_and_subdomains() {
        let hosts = ["api.example.com".to_owned(), "*.corp.example".to_owned()];
        assert!(declared(&hosts, "API.example.com"));
        assert!(declared(&hosts, "hooks.corp.example"));
        assert!(declared(&hosts, "a.b.corp.example"));
        assert!(
            !declared(&hosts, "corp.example"),
            "the domain itself is not a subdomain"
        );
        assert!(!declared(&hosts, "evilcorp.example"));
        assert!(!declared(&hosts, "example.com"));
        assert!(!declared(&hosts, "api.example.com.evil"));
    }
}
