use std::sync::Arc;

use kc_crypto::x509::{Certificate, TrustAnchors};
use kc_model::X509Certificate;
use rustls::crypto::aws_lc_rs;
use rustls::{ClientConfig, RootCertStore};

use crate::error::{LdapError, LdapResult};

/// The TLS client settings trusting `certificates`, or the public web's roots without any.
pub(crate) fn client_config(certificates: &[X509Certificate]) -> LdapResult<Arc<ClientConfig>> {
    let roots = if certificates.is_empty() {
        webpki_roots::TLS_SERVER_ROOTS.to_vec()
    } else {
        trusted(certificates)?.anchors().to_vec()
    };
    ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .map_err(|err| LdapError::configuration(err.to_string()))
        .map(|builder| {
            Arc::new(
                builder
                    .with_root_certificates(RootCertStore { roots })
                    .with_no_client_auth(),
            )
        })
}

fn trusted(certificates: &[X509Certificate]) -> LdapResult<TrustAnchors> {
    certificates
        .iter()
        .map(|certificate| Certificate::from_base64(certificate.as_str()))
        .collect::<Result<Vec<_>, _>>()
        .and_then(TrustAnchors::new)
        .map_err(|err| {
            LdapError::configuration(format!("a trusted certificate cannot be used: {err}"))
        })
}
