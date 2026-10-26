use std::time::Duration;

use kc_storage::{StorageError, StorageObserver, Work};

use super::names::{label, metric, value};

/// Records the latency of storage work and counts the work that failed on a concurrent change.
#[derive(Debug, Clone, Copy, Default)]
pub struct StorageMetrics;

impl StorageObserver for StorageMetrics {
    fn observe(&self, work: Work, elapsed: Duration, error: Option<&StorageError>) {
        match work {
            Work::Begin => metrics::histogram!(metric::STORAGE_BEGIN_DURATION).record(elapsed),
            Work::Operation(entity, access) => metrics::histogram!(
                metric::STORAGE_OPERATION_DURATION,
                label::ENTITY => entity.as_str(),
                label::OPERATION => access.as_str(),
            )
            .record(elapsed),
            Work::Commit => metrics::histogram!(metric::STORAGE_COMMIT_DURATION).record(elapsed),
        }
        if error.is_some_and(StorageError::is_retryable) {
            metrics::counter!(metric::STORAGE_CONFLICTS, label::OPERATION => operation(work))
                .increment(1);
        }
    }
}

fn operation(work: Work) -> &'static str {
    match work {
        Work::Begin => value::storage::BEGIN,
        Work::Operation(_, access) => access.as_str(),
        Work::Commit => value::storage::COMMIT,
    }
}

#[cfg(test)]
mod tests {
    use kc_model::EntityKind;
    use kc_storage::Access;
    use metrics_exporter_prometheus::PrometheusBuilder;

    use super::*;

    const ELAPSED: Duration = Duration::from_millis(3);
    const CONFLICT: &str = "could not serialize access";
    const ENTITY_LABEL: &str = r#"entity="client scope""#;
    const READ_LABEL: &str = r#"operation="read""#;
    const COMMIT_CONFLICT: &str = r#"kc_storage_conflicts_total{operation="commit"} 1"#;

    #[test]
    fn operations_are_timed_and_conflicts_counted() {
        let recorder = PrometheusBuilder::new().build_recorder();
        let handle = recorder.handle();
        metrics::with_local_recorder(&recorder, || {
            let observer = StorageMetrics;
            observer.observe(
                Work::Operation(EntityKind::ClientScope, Access::Read),
                ELAPSED,
                None,
            );
            observer.observe(
                Work::Commit,
                ELAPSED,
                Some(&StorageError::conflict(CONFLICT)),
            );
        });
        let rendered = handle.render();
        let operation = rendered
            .lines()
            .find(|line| line.starts_with(metric::STORAGE_OPERATION_DURATION))
            .unwrap();
        assert!(
            operation.contains(ENTITY_LABEL) && operation.contains(READ_LABEL),
            "{operation}"
        );
        let conflicts = rendered
            .lines()
            .find(|line| line.starts_with(metric::STORAGE_CONFLICTS) && !line.starts_with('#'))
            .unwrap();
        assert_eq!(conflicts, COMMIT_CONFLICT);
    }
}
