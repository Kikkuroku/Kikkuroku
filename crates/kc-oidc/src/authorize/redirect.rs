use std::net::IpAddr;

use kc_model::OidcSettings;
use url::{Host, Url};

use crate::vocabulary::redirect_uri;

/// Whether `uri` is one of the client's redirect URIs: exactly, or, for a loopback redirect URI
/// of a native app (`http` to `localhost` or an IP literal of the loopback interface), on any
/// port, as the app listens on whichever port it gets (RFC 8252 section 7.3, RFC 9700 section
/// 2.1).
pub(super) fn registered(settings: &OidcSettings, uri: &Url) -> bool {
    settings.redirect_uris.contains(uri)
        || (loopback(uri)
            && settings
                .redirect_uris
                .iter()
                .any(|registered| loopback(registered) && same_but_port(registered, uri)))
}

fn loopback(uri: &Url) -> bool {
    let address = match uri.host() {
        Some(Host::Ipv4(address)) => Some(IpAddr::V4(address)),
        Some(Host::Ipv6(address)) => Some(IpAddr::V6(address)),
        Some(Host::Domain(_)) | None => None,
    };
    let named = uri.host_str() == Some(redirect_uri::LOCALHOST);
    uri.scheme() == redirect_uri::HTTP
        && (named || address.is_some_and(|address| address.is_loopback()))
}

fn same_but_port(registered: &Url, given: &Url) -> bool {
    registered.host() == given.host()
        && registered.path() == given.path()
        && registered.query() == given.query()
        && registered.fragment() == given.fragment()
        && registered.username() == given.username()
        && registered.password() == given.password()
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    fn settings(uris: &[&str]) -> OidcSettings {
        OidcSettings {
            redirect_uris: uris
                .iter()
                .map(|uri| Url::parse(uri).unwrap())
                .collect::<BTreeSet<_>>(),
            ..OidcSettings::default()
        }
    }

    fn accepts(registered: &[&str], given: &str) -> bool {
        super::registered(&settings(registered), &Url::parse(given).unwrap())
    }

    #[test]
    fn loopback_redirect_uris_take_any_port() {
        let native = ["http://127.0.0.1/callback", "http://[::1]:8080/callback"];
        assert!(accepts(&native, "http://127.0.0.1:51004/callback"));
        assert!(accepts(&native, "http://127.0.0.1/callback"));
        assert!(accepts(&native, "http://[::1]:61000/callback"));
        assert!(!accepts(&native, "http://127.0.0.1:51004/elsewhere"));
        assert!(!accepts(&native, "http://127.0.0.1:51004/callback?x=1"));
        assert!(
            !accepts(&native, "http://[::1]:61000/callback/"),
            "the path stays exact"
        );
        assert!(accepts(
            &["http://localhost/cb"],
            "http://localhost:8080/cb"
        ));
        assert!(
            !accepts(&["http://localhost/cb"], "http://127.0.0.1:8080/cb"),
            "a name and an address are different hosts"
        );
    }

    #[test]
    fn other_redirect_uris_match_exactly() {
        let web = ["https://app.example.com/cb", "http://app.localhost/cb"];
        assert!(accepts(&web, "https://app.example.com/cb"));
        assert!(!accepts(&web, "https://app.example.com:8443/cb"));
        assert!(
            !accepts(&web, "http://app.localhost:8080/cb"),
            "only localhost itself"
        );
        assert!(
            !accepts(&["http://127.0.0.1/cb"], "http://127.0.0.2:80/cb"),
            "another loopback address"
        );
        assert!(
            !accepts(&["https://127.0.0.1/cb"], "https://127.0.0.1:9443/cb"),
            "native loopback redirects are http"
        );
    }
}
