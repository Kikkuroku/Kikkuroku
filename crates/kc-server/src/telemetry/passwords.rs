use std::sync::Arc;

use kc_crypto::{HashVerifier, PasswordHash};

use super::names::{label, metric};

/// Counts the passwords `verifier` checks by the algorithm of the stored hash, so the hashes
/// still waiting for their rehash show.
pub(crate) struct MeasuredVerifier(pub(crate) Arc<dyn HashVerifier>);

impl HashVerifier for MeasuredVerifier {
    fn handles(&self, algorithm: &str) -> bool {
        self.0.handles(algorithm)
    }

    fn accepts(&self, hash: &PasswordHash) -> bool {
        self.0.accepts(hash)
    }

    fn verify(&self, hash: &PasswordHash, password: &str) -> bool {
        metrics::counter!(
            metric::PASSWORD_VERIFICATIONS,
            label::ALGORITHM => hash.algorithm.as_str().to_owned(),
        )
        .increment(1);
        self.0.verify(hash, password)
    }
}

#[cfg(test)]
mod tests {
    use kc_crypto::{HashVerifiers, PasswordHashing};
    use metrics_exporter_prometheus::PrometheusBuilder;

    use super::*;

    const CHEAP: PasswordHashing = PasswordHashing {
        memory_kib: 64,
        iterations: 1,
        parallelism: 1,
    };
    const VERIFIED: &str = r#"kc_password_verifications_total{algorithm="argon2id"} 2"#;

    #[test]
    fn checked_passwords_are_counted_by_algorithm() {
        let recorder = PrometheusBuilder::new().build_recorder();
        let handle = recorder.handle();
        let hash = CHEAP.hash("correct horse").unwrap();
        metrics::with_local_recorder(&recorder, || {
            let verifiers =
                HashVerifiers::built_in().wrapped(|verifier| Arc::new(MeasuredVerifier(verifier)));
            assert!(verifiers.verify(&hash, "correct horse"));
            assert!(!verifiers.verify(&hash, "wrong horse"));
        });
        let rendered = handle.render();
        assert!(rendered.lines().any(|line| line == VERIFIED), "{rendered}");
    }
}
