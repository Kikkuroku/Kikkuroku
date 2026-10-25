use std::fmt;

use lettre::transport::smtp::client::{Certificate, TlsParametersBuilder};
use rustls_pki_types::CertificateDer;
use rustls_pki_types::pem::PemObject;

use crate::error::{EmailError, EmailErrorKind, EmailResult};

/// Certificate authorities SMTP servers are verified against besides the Mozilla root store,
/// e.g. a company's own.
#[derive(Clone, Default)]
pub struct TrustAnchors {
    extra: Vec<Certificate>,
}

impl TrustAnchors {
    /// The certificates of the PEM blocks in `pem`; at least one.
    pub fn from_pem(pem: &[u8]) -> EmailResult<Self> {
        let extra = CertificateDer::pem_slice_iter(pem)
            .map(|der| {
                der.map_err(configuration)
                    .and_then(|der| Certificate::from_der(der.to_vec()).map_err(configuration))
            })
            .collect::<EmailResult<Vec<_>>>()?;
        if extra.is_empty() {
            return Err(EmailError::new(
                EmailErrorKind::Configuration,
                NO_CERTIFICATES,
            ));
        }
        Ok(Self { extra })
    }

    pub(super) fn apply(&self, builder: TlsParametersBuilder) -> TlsParametersBuilder {
        self.extra
            .iter()
            .cloned()
            .fold(builder, TlsParametersBuilder::add_root_certificate)
    }
}

impl fmt::Debug for TrustAnchors {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TrustAnchors")
            .field("extra", &self.extra.len())
            .finish()
    }
}

const NO_CERTIFICATES: &str = "no certificates in the PEM";

fn configuration(err: impl std::error::Error + Send + Sync + 'static) -> EmailError {
    EmailError::new(EmailErrorKind::Configuration, err)
}
