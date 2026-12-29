//! Leases of the jobs that one instance runs at a time.

use serde::{Deserialize, Serialize};

use crate::Timestamp;
use crate::ids::InstanceId;
use crate::names::{bounded, identifier, name_types, trimmed};

/// The most characters of a [`JobName`].
const MAX_JOB_NAME: usize = 128;

name_types! {
    /// Names a job: letters, digits, `.`, `_` and `-`.
    JobName {
        field: "job name",
        normalize: trimmed,
        validate: |field, v| bounded(field, v, MAX_JOB_NAME).and_then(|()| identifier(field, v)),
    }
}

/// An instance's claim to run a job alone until `expires_at`. Its holder renews it while it
/// runs the job; another instance takes it once it expired, or once the holder released it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobLease {
    pub job: JobName,
    pub holder: InstanceId,
    pub expires_at: Timestamp,
}

impl JobLease {
    #[must_use]
    pub fn new(job: JobName, holder: InstanceId, expires_at: Timestamp) -> Self {
        Self {
            job,
            holder,
            expires_at,
        }
    }

    /// Whether the lease no longer holds at `now`.
    #[must_use]
    pub fn expired(&self, now: Timestamp) -> bool {
        self.expires_at <= now
    }

    /// Whether `holder` may take this lease at `now`: it holds it already, or it expired.
    #[must_use]
    pub fn yields_to(&self, holder: InstanceId, now: Timestamp) -> bool {
        self.holder == holder || self.expired(now)
    }
}

#[cfg(test)]
mod tests {
    use crate::{TimeDelta, Timestamp};

    use super::*;

    #[test]
    fn leases_yield_to_their_holder_and_to_anyone_once_expired() {
        let now = Timestamp::now();
        let (holder, other) = (InstanceId::generate(), InstanceId::generate());
        let lease = JobLease::new(
            JobName::parse("purge").unwrap(),
            holder,
            now + TimeDelta::minutes(1),
        );
        assert!(lease.yields_to(holder, now));
        assert!(!lease.yields_to(other, now));
        assert!(lease.yields_to(other, now + TimeDelta::minutes(1)));
        assert!(JobName::parse("purge:all").is_err());
        assert!(JobName::parse("").is_err());
    }
}
