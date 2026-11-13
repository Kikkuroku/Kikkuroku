use opentelemetry_otlp::tonic_types::transport::{Certificate, ClientTlsConfig};

/// What an `https` collector's certificate may chain to: the Mozilla root store, and the
/// certificate authorities of `anchors` (PEM) when given.
pub(super) fn collector_tls(anchors: Option<&[u8]>) -> ClientTlsConfig {
    let roots = ClientTlsConfig::new().with_webpki_roots();
    match anchors {
        Some(pem) => roots.ca_certificate(Certificate::from_pem(pem)),
        None => roots,
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, TcpListener};
    use std::sync::Arc;
    use std::time::Duration;

    use opentelemetry::trace::{Tracer as _, TracerProvider as _};
    use rcgen::{CertificateParams, KeyPair};
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use rustls::{ServerConfig, ServerConnection};
    use tokio::sync::mpsc;
    use url::Url;

    use super::super::otel::provider;

    const HOST: &str = "localhost";
    const TRACER: &str = "collector-tls";
    const SPAN: &str = "probe";
    const WAIT: Duration = Duration::from_secs(20);

    struct Authority {
        certificate: CertificateDer<'static>,
        key: Vec<u8>,
        pem: String,
    }

    fn authority() -> Authority {
        let key = KeyPair::generate().unwrap();
        let issued = CertificateParams::new(vec![HOST.to_owned()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        Authority {
            certificate: issued.der().clone(),
            key: key.serialize_der(),
            pem: issued.pem(),
        }
    }

    /// A collector at `localhost` presenting `authority`'s certificate: its endpoint, and
    /// whether the first client to connect finished the TLS handshake.
    fn collector(authority: &Authority) -> (Url, mpsc::UnboundedReceiver<bool>) {
        let config = Arc::new(
            ServerConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![authority.certificate.clone()],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(authority.key.clone())),
            )
            .unwrap(),
        );
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let (handshakes, finished) = mpsc::unbounded_channel();
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut connection = ServerConnection::new(config).unwrap();
            let done = loop {
                if !connection.is_handshaking() {
                    break true;
                }
                if connection.complete_io(&mut stream).is_err() {
                    break false;
                }
            };
            handshakes.send(done).ok();
        });
        let endpoint = Url::parse(&format!("https://{HOST}:{port}")).unwrap();
        (endpoint, finished)
    }

    /// Whether exporting a span to a collector of `authority`, trusting `anchors`, got through
    /// the TLS handshake.
    async fn handshake(authority: &Authority, anchors: Option<&[u8]>) -> bool {
        let (endpoint, mut finished) = collector(authority);
        let provider = provider(&endpoint, 1.0, anchors).unwrap();
        provider.tracer(TRACER).in_span(SPAN, |_| {});
        tokio::task::spawn_blocking(move || provider.force_flush().ok());
        tokio::time::timeout(WAIT, finished.recv())
            .await
            .unwrap()
            .unwrap()
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn collectors_are_reached_over_tls_trusting_the_configured_authorities() {
        let authority = authority();
        assert!(handshake(&authority, Some(authority.pem.as_bytes())).await);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn collectors_of_unknown_authorities_are_refused() {
        assert!(!handshake(&authority(), None).await);
    }
}
