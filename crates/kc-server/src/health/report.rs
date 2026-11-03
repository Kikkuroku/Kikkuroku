use serde::Serialize;

/// How a check stands; ordered from best to worst.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Status {
    Up,
    Degraded,
    Down,
}

/// Whether a check takes the instance out of rotation when it is down.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Gate {
    Readiness,
    Report,
}

/// What one check found.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CheckReport {
    name: String,
    status: Status,
    gate: Gate,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
}

impl CheckReport {
    /// Up on success, else down for the reason given.
    pub(crate) fn of(name: &str, gate: Gate, outcome: Result<(), String>) -> Self {
        match outcome {
            Ok(()) => Self::up(name, gate),
            Err(reason) => Self::down(name, gate, reason),
        }
    }

    pub(crate) fn up(name: &str, gate: Gate) -> Self {
        Self {
            name: name.to_owned(),
            status: Status::Up,
            gate,
            reason: None,
        }
    }

    pub(crate) fn down(name: &str, gate: Gate, reason: String) -> Self {
        Self {
            name: name.to_owned(),
            status: Status::Down,
            gate,
            reason: Some(reason),
        }
    }

    /// A problem worth reporting that never gates readiness.
    pub(crate) fn degraded(name: &str, reason: String) -> Self {
        Self {
            name: name.to_owned(),
            status: Status::Degraded,
            gate: Gate::Report,
            reason: Some(reason),
        }
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn status(&self) -> Status {
        self.status
    }

    pub fn gate(&self) -> Gate {
        self.gate
    }

    pub fn reason(&self) -> Option<&str> {
        self.reason.as_deref()
    }

    fn fails_readiness(&self) -> bool {
        self.gate == Gate::Readiness && self.status == Status::Down
    }

    fn without_reason(self) -> Self {
        Self {
            reason: None,
            ..self
        }
    }
}

/// The instance's health: the worst status of its checks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HealthReport {
    status: Status,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    checks: Vec<CheckReport>,
}

impl HealthReport {
    pub fn of(checks: Vec<CheckReport>) -> Self {
        let status = checks
            .iter()
            .map(CheckReport::status)
            .max()
            .unwrap_or(Status::Up);
        Self { status, checks }
    }

    /// The report with `check` added.
    #[must_use]
    pub fn with(self, check: CheckReport) -> Self {
        Self::of(self.checks.into_iter().chain([check]).collect())
    }

    /// The same statuses without why checks failed, for listeners anyone reaches.
    #[must_use]
    pub fn without_reasons(self) -> Self {
        Self {
            checks: self
                .checks
                .into_iter()
                .map(CheckReport::without_reason)
                .collect(),
            ..self
        }
    }

    pub fn status(&self) -> Status {
        self.status
    }

    pub fn checks(&self) -> &[CheckReport] {
        &self.checks
    }

    /// Ready unless a check gating readiness is down.
    pub fn ready(&self) -> bool {
        !self.checks.iter().any(CheckReport::fails_readiness)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NAME: &str = "probe";
    const REASON: &str = "broken";

    #[test]
    fn the_worst_check_sets_the_status() {
        let report = HealthReport::of(vec![
            CheckReport::up(NAME, Gate::Readiness),
            CheckReport::degraded(NAME, REASON.to_owned()),
        ]);
        assert_eq!(report.status(), Status::Degraded);
        assert!(report.ready());
        assert_eq!(HealthReport::of(Vec::new()).status(), Status::Up);
    }

    #[test]
    fn only_a_gating_check_that_is_down_fails_readiness() {
        let reported = HealthReport::of(vec![CheckReport::down(
            NAME,
            Gate::Report,
            REASON.to_owned(),
        )]);
        assert_eq!(reported.status(), Status::Down);
        assert!(reported.ready());
        let gating = reported.with(CheckReport::down(NAME, Gate::Readiness, REASON.to_owned()));
        assert!(!gating.ready());
    }

    #[test]
    fn reasons_can_be_left_out() {
        let report = HealthReport::of(vec![CheckReport::down(
            NAME,
            Gate::Readiness,
            REASON.to_owned(),
        )])
        .without_reasons();
        assert!(report.checks().iter().all(|check| check.reason().is_none()));
        assert_eq!(report.status(), Status::Down);
    }
}
