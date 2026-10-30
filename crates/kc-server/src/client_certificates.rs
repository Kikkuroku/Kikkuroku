use std::net::IpAddr;

use axum::http::HeaderMap;
use kc_crypto::x509::{Certificate, CertificateChain, TrustAnchors, X509Result};
use percent_encoding::percent_decode_str;

use crate::config::{CertificateHeader, ClientCertificateConfig, ProxyConfig};

/// Names of the headers proxies pass certificates in.
mod header {
    pub(super) const CLIENT_CERT: &str = "client-cert";
    pub(super) const CLIENT_CERT_CHAIN: &str = "client-cert-chain";
    pub(super) const NGINX_CLIENT_CERT: &str = "ssl-client-cert";
}

/// Delimits an RFC 8941 byte sequence.
const BYTE_SEQUENCE: char = ':';
/// Between the members of an RFC 8941 list.
const LIST_SEPARATOR: char = ',';

/// TLS client certificates from a trusted proxy, and the authorities `tls_client_auth`
/// certificates must chain to.
#[derive(Debug, Clone)]
pub struct ClientCertificates {
    header: CertificateHeader,
    proxies: ProxyConfig,
    trust: Option<TrustAnchors>,
}

impl ClientCertificates {
    /// Certificates in `header`, believed from `proxies`' trusted peers.
    #[must_use]
    pub fn new(
        header: CertificateHeader,
        proxies: ProxyConfig,
        trust: Option<TrustAnchors>,
    ) -> Self {
        Self {
            header,
            proxies,
            trust,
        }
    }

    /// The certificates `config` describes, from `proxies`, with its trust anchors read.
    pub async fn load(
        config: &ClientCertificateConfig,
        proxies: &ProxyConfig,
    ) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        let trust = match &config.trust_anchors {
            Some(path) => Some(TrustAnchors::from_pem(
                &tokio::fs::read_to_string(path).await?,
            )?),
            None => None,
        };
        Ok(Self::new(config.header, proxies.clone(), trust))
    }

    pub fn trust(&self) -> Option<&TrustAnchors> {
        self.trust.as_ref()
    }

    /// The certificate chain a trusted proxy passed on for a request from `peer`; a header
    /// that does not parse counts as none.
    #[must_use]
    pub fn presented(&self, peer: Option<IpAddr>, headers: &HeaderMap) -> Option<CertificateChain> {
        let trusted = peer.is_some_and(|peer| self.proxies.trusts(peer));
        if !trusted {
            return None;
        }
        let text = |name: &str| headers.get(name).and_then(|value| value.to_str().ok());
        let parsed = match self.header {
            CertificateHeader::Rfc9440 => text(header::CLIENT_CERT).map(|leaf| {
                let intermediates = text(header::CLIENT_CERT_CHAIN)
                    .map(|chain| {
                        chain
                            .split(LIST_SEPARATOR)
                            .map(byte_sequence)
                            .collect::<X509Result<Vec<_>>>()
                    })
                    .transpose()?
                    .unwrap_or_default();
                byte_sequence(leaf).map(|leaf| CertificateChain::new(leaf, intermediates))
            }),
            CertificateHeader::Nginx => text(header::NGINX_CLIENT_CERT).map(|escaped| {
                let pem = percent_decode_str(escaped).decode_utf8_lossy();
                Certificate::from_pem(&pem).map(CertificateChain::from)
            }),
        };
        parsed.and_then(|chain| {
            chain
                .inspect_err(
                    |error| tracing::debug!(%error, "unreadable client certificate header"),
                )
                .ok()
        })
    }
}

/// A certificate as an RFC 8941 byte sequence: base64 DER between colons.
fn byte_sequence(item: &str) -> X509Result<Certificate> {
    Certificate::from_base64(item.trim().trim_matches(BYTE_SEQUENCE))
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use axum::http::HeaderValue;
    use ipnet::IpNet;
    use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};

    use super::*;

    const PROXY: Ipv4Addr = Ipv4Addr::LOCALHOST;
    const STRANGER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 7);
    const GARBAGE: &str = ":bm90IGEgY2VydGlmaWNhdGU=:";

    fn certificate() -> Certificate {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let issued = rcgen::CertificateParams::default()
            .self_signed(&key)
            .unwrap();
        Certificate::from_der(issued.der()).unwrap()
    }

    fn certificates(header: CertificateHeader) -> ClientCertificates {
        ClientCertificates::new(
            header,
            ProxyConfig {
                trusted: [IpNet::from(IpAddr::V4(PROXY))].into(),
                ..ProxyConfig::default()
            },
            None,
        )
    }

    fn headers(name: &'static str, value: &str) -> HeaderMap {
        [(name, HeaderValue::from_str(value).unwrap())]
            .into_iter()
            .map(|(name, value)| (axum::http::HeaderName::from_static(name), value))
            .collect()
    }

    #[test]
    fn rfc_9440_headers_carry_the_chain() {
        let leaf = certificate();
        let intermediate = certificate();
        let item = |certificate: &Certificate| {
            format!("{BYTE_SEQUENCE}{}{BYTE_SEQUENCE}", certificate.to_base64())
        };
        let sent = [
            (header::CLIENT_CERT, item(&leaf)),
            (
                header::CLIENT_CERT_CHAIN,
                [item(&intermediate), item(&intermediate)].join(&LIST_SEPARATOR.to_string()),
            ),
        ]
        .into_iter()
        .map(|(name, value)| {
            (
                axum::http::HeaderName::from_static(name),
                HeaderValue::from_str(&value).unwrap(),
            )
        })
        .collect::<HeaderMap>();
        let presented = certificates(CertificateHeader::Rfc9440)
            .presented(Some(IpAddr::V4(PROXY)), &sent)
            .unwrap();
        assert_eq!(presented.leaf(), &leaf);
        assert_eq!(presented.intermediates().len(), 2);
        assert!(
            certificates(CertificateHeader::Rfc9440)
                .presented(Some(IpAddr::V4(STRANGER)), &sent)
                .is_none()
        );
        assert!(
            certificates(CertificateHeader::Rfc9440)
                .presented(
                    Some(IpAddr::V4(PROXY)),
                    &headers(header::CLIENT_CERT, GARBAGE)
                )
                .is_none()
        );
    }

    #[test]
    fn nginx_headers_carry_an_escaped_pem() {
        let leaf = certificate();
        let escaped = utf8_percent_encode(&leaf.to_pem(), NON_ALPHANUMERIC).to_string();
        let presented = certificates(CertificateHeader::Nginx)
            .presented(
                Some(IpAddr::V4(PROXY)),
                &headers(header::NGINX_CLIENT_CERT, &escaped),
            )
            .unwrap();
        assert_eq!(presented.leaf(), &leaf);
    }
}
