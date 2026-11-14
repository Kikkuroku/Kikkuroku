use kc_core::malware::{MalwareScanner, ScanVerdict};
use kc_core::security_log;

use crate::error::AdminError;
use crate::violation::Refusal;

/// Fails unless `content` passes `scanner`, when the installation has one: malicious content is
/// refused (400), and content the scanner could not judge is not taken (503).
pub(crate) async fn admitted(
    scanner: Option<&dyn MalwareScanner>,
    content: &[u8],
) -> Result<(), AdminError> {
    let Some(scanner) = scanner else {
        return Ok(());
    };
    match scanner.scan(content).await {
        Ok(ScanVerdict::Clean) => Ok(()),
        Ok(ScanVerdict::Infected(signature)) => {
            security_log::record_malware(&signature);
            Err(AdminError::invalid(&Refusal::Malware { signature }))
        }
        Err(error) => {
            tracing::warn!(%error, "an upload could not be scanned");
            Err(AdminError::scanner_unavailable())
        }
    }
}

#[cfg(test)]
mod tests {
    use async_trait::async_trait;
    use kc_core::malware::ScanError;

    use super::*;
    use crate::error::AdminErrorKind;

    const MARKER: &[u8] = b"EICAR";

    /// Finds [`MARKER`]; fails on empty content.
    #[derive(Debug)]
    struct Marker;

    #[async_trait]
    impl MalwareScanner for Marker {
        async fn scan(&self, content: &[u8]) -> Result<ScanVerdict, ScanError> {
            if content.is_empty() {
                Err(ScanError::new("nothing to scan"))
            } else if content.windows(MARKER.len()).any(|window| window == MARKER) {
                Ok(ScanVerdict::Infected("Test-Signature".to_owned()))
            } else {
                Ok(ScanVerdict::Clean)
            }
        }
    }

    #[tokio::test]
    async fn uploads_pass_the_scanner_or_are_refused() {
        assert!(admitted(Some(&Marker), b"a drawing").await.is_ok());
        assert!(admitted(None, b"an EICAR test file").await.is_ok());
        let kind = |result: Result<(), AdminError>| result.err().map(|error| error.kind());
        assert_eq!(
            kind(admitted(Some(&Marker), b"an EICAR test file").await),
            Some(AdminErrorKind::InvalidRequest)
        );
        assert_eq!(
            kind(admitted(Some(&Marker), b"").await),
            Some(AdminErrorKind::Unavailable)
        );
    }
}
