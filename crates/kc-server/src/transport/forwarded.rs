//! The scheme a client used, as trusted proxies forward it.

use axum::http::HeaderMap;
use axum::http::header::FORWARDED;

use super::Scheme;
use crate::config::ForwardedHeader;

/// Names and separators of the forwarding headers.
mod vocabulary {
    pub(super) const X_FORWARDED_PROTO: &str = "x-forwarded-proto";
    pub(super) const HOP_SEPARATOR: char = ',';
    pub(super) const PARAMETER_SEPARATOR: char = ';';
    pub(super) const VALUE_SEPARATOR: char = '=';
    /// The `Forwarded` parameter naming the scheme of a hop.
    pub(super) const PROTO: &str = "proto";
    pub(super) const QUOTE: char = '"';
    pub(super) const HTTPS: &str = "https";
}

/// The scheme `headers` forward in `header`'s style: `https` only when every scheme they name
/// is, so a client cannot add one the proxies did not write; `http` without any. In a
/// `Forwarded` header the last hop, the one the nearest proxy appended, has to name its
/// scheme: one named only by earlier hops may be the client's own.
pub(super) fn scheme(header: ForwardedHeader, headers: &HeaderMap) -> Scheme {
    let hops: Vec<Option<String>> = match header {
        ForwardedHeader::XForwardedFor => values(headers, vocabulary::X_FORWARDED_PROTO)
            .map(|value| Some(value.trim().to_owned()))
            .collect(),
        ForwardedHeader::Forwarded => values(headers, FORWARDED.as_str()).map(proto).collect(),
    };
    let written_by_proxy = hops.last().is_some_and(Option::is_some);
    let encrypted = written_by_proxy
        && hops
            .iter()
            .flatten()
            .all(|scheme| scheme.eq_ignore_ascii_case(vocabulary::HTTPS));
    if encrypted {
        Scheme::Https
    } else {
        Scheme::Http
    }
}

/// The comma-separated values of every field `name` in `headers`; an unreadable field is one
/// value that is no scheme.
fn values<'a>(headers: &'a HeaderMap, name: &str) -> impl Iterator<Item = &'a str> {
    headers.get_all(name).iter().flat_map(|field| {
        field
            .to_str()
            .unwrap_or_default()
            .split(vocabulary::HOP_SEPARATOR)
    })
}

/// The `proto` parameter of a `Forwarded` hop (RFC 7239 section 5.4), unquoted.
fn proto(hop: &str) -> Option<String> {
    hop.split(vocabulary::PARAMETER_SEPARATOR)
        .filter_map(|pair| pair.split_once(vocabulary::VALUE_SEPARATOR))
        .find(|(name, _)| name.trim().eq_ignore_ascii_case(vocabulary::PROTO))
        .map(|(_, value)| value.trim().trim_matches(vocabulary::QUOTE).to_owned())
}

#[cfg(test)]
mod tests {
    use axum::http::HeaderValue;

    use super::*;

    fn headers(pairs: &[(&'static str, &'static str)]) -> HeaderMap {
        pairs
            .iter()
            .fold(HeaderMap::new(), |mut headers, (name, value)| {
                headers.append(*name, HeaderValue::from_static(value));
                headers
            })
    }

    #[test]
    fn only_schemes_every_proxy_forwarded_as_https_count() {
        let x = |pairs| scheme(ForwardedHeader::XForwardedFor, &headers(pairs));
        assert_eq!(x(&[("x-forwarded-proto", "https")]), Scheme::Https);
        assert_eq!(x(&[("x-forwarded-proto", "HTTPS, https")]), Scheme::Https);
        assert_eq!(x(&[("x-forwarded-proto", "https, http")]), Scheme::Http);
        assert_eq!(
            x(&[
                ("x-forwarded-proto", "https"),
                ("x-forwarded-proto", "http")
            ]),
            Scheme::Http
        );
        assert_eq!(x(&[]), Scheme::Http);
        let forwarded = |pairs| scheme(ForwardedHeader::Forwarded, &headers(pairs));
        assert_eq!(
            forwarded(&[("forwarded", "for=192.0.2.60;proto=https;by=203.0.113.43")]),
            Scheme::Https
        );
        assert_eq!(
            forwarded(&[(
                "forwarded",
                "for=192.0.2.60;proto=\"https\", for=10.0.0.1;proto=http"
            )]),
            Scheme::Http
        );
        assert_eq!(forwarded(&[("forwarded", "for=192.0.2.60")]), Scheme::Http);
        assert_eq!(
            forwarded(&[("forwarded", "for=6.6.6.6;proto=https, for=198.51.100.7")]),
            Scheme::Http,
            "the hop the proxy appended names no scheme"
        );
        assert_eq!(
            forwarded(&[
                ("forwarded", "for=6.6.6.6;proto=https"),
                ("forwarded", "for=198.51.100.7")
            ]),
            Scheme::Http
        );
        assert_eq!(
            forwarded(&[("forwarded", "for=6.6.6.6, for=198.51.100.7;proto=https")]),
            Scheme::Https
        );
        assert_eq!(
            forwarded(&[("x-forwarded-proto", "https")]),
            Scheme::Http,
            "the other style's header is not read"
        );
    }
}
