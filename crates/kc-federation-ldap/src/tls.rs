use std::sync::Arc;

use kc_crypto::x509::Certificate;
use kc_model::X509Certificate;
use rustls::crypto::aws_lc_rs;
use rustls::{ClientConfig, RootCertStore};
use rustls_pki_types::CertificateDer;

use crate::error::{LdapError, LdapResult};

/// The TLS client settings trusting `certificates`, or the public web's roots without any.
pub(crate) fn client_config(certificates: &[X509Certificate]) -> LdapResult<Arc<ClientConfig>> {
    let roots = if certificates.is_empty() {
        RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        }
    } else {
        RootCertStore {
            roots: certificates
                .iter()
                .map(anchor)
                .collect::<LdapResult<Vec<_>>>()?,
        }
    };
    ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .map_err(|err| LdapError::configuration(err.to_string()))
        .map(|builder| Arc::new(builder.with_root_certificates(roots).with_no_client_auth()))
}

fn anchor(certificate: &X509Certificate) -> LdapResult<rustls_pki_types::TrustAnchor<'static>> {
    let refused = |reason: String| {
        LdapError::configuration(format!("a trusted certificate cannot be used: {reason}"))
    };
    let parsed =
        Certificate::from_base64(certificate.as_str()).map_err(|err| refused(err.to_string()))?;
    let der = CertificateDer::from(parsed.der().to_vec());
    webpki::anchor_from_trusted_cert(&der)
        .map(|anchor| anchor.to_owned())
        .map_err(|err| refused(err.to_string()))
}
