use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, TimeDelta, Utc};
use kc_model::SaturatingTime;
use kc_storage::Store;

use super::report::{CheckReport, Gate};
use super::vocabulary;

/// Where the time all instances share comes from, e.g. the database.
#[async_trait]
pub trait DatabaseClock: Send + Sync {
    /// Fails with why the clock could not be read.
    async fn now(&self) -> Result<DateTime<Utc>, String>;
}

/// The clock of the storage every instance shares.
#[derive(Debug)]
pub struct StorageClock(pub Arc<dyn Store>);

#[async_trait]
impl DatabaseClock for StorageClock {
    async fn now(&self) -> Result<DateTime<Utc>, String> {
        let unavailable = |_| vocabulary::UNAVAILABLE.to_owned();
        let sys = self.0.begin_system().await.map_err(unavailable)?;
        let now = sys.clock().await.map_err(unavailable)?;
        sys.rollback().await.map_err(unavailable)?;
        Ok(now)
    }
}

/// The instance's clock against the shared one; tokens other instances verify depend on it.
pub struct ClockSkew {
    shared: Arc<dyn DatabaseClock>,
    max: Duration,
}

impl fmt::Debug for ClockSkew {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClockSkew")
            .field("max", &self.max)
            .finish_non_exhaustive()
    }
}

impl ClockSkew {
    pub fn new(shared: Arc<dyn DatabaseClock>, max: Duration) -> Self {
        Self { shared, max }
    }

    pub async fn check(&self) -> CheckReport {
        let before = Utc::now();
        let shared = self.shared.now().await;
        let after = Utc::now();
        CheckReport::of(
            vocabulary::CLOCK,
            Gate::Readiness,
            shared.and_then(|shared| evaluate(before, after, shared, self.max)),
        )
    }
}

/// Fails when `shared` differs from the midpoint of `before` and `after` by more than `max`.
fn evaluate(
    before: DateTime<Utc>,
    after: DateTime<Utc>,
    shared: DateTime<Utc>,
    max: Duration,
) -> Result<(), String> {
    let local = before.saturating_add(
        after
            .signed_duration_since(before)
            .checked_div(2)
            .unwrap_or_default(),
    );
    let skew = shared.signed_duration_since(local).abs();
    let allowed = TimeDelta::from_std(max).unwrap_or(TimeDelta::MAX);
    if skew > allowed {
        Err(format!(
            "{} {}{}",
            vocabulary::CLOCK_SKEWED,
            skew.num_milliseconds(),
            vocabulary::MILLIS
        ))
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAX: Duration = Duration::from_secs(2);

    struct Fixed(TimeDelta);

    #[async_trait]
    impl DatabaseClock for Fixed {
        async fn now(&self) -> Result<DateTime<Utc>, String> {
            Ok(Utc::now() + self.0)
        }
    }

    #[test]
    fn the_midpoint_of_the_local_readings_is_compared() {
        let before = Utc::now();
        let after = before + TimeDelta::seconds(4);
        assert!(evaluate(before, after, before + TimeDelta::seconds(2), MAX).is_ok());
        assert!(evaluate(before, after, before + TimeDelta::seconds(4), MAX).is_ok());
        assert!(evaluate(before, after, before + TimeDelta::seconds(5), MAX).is_err());
        assert!(evaluate(before, after, before - TimeDelta::seconds(1), MAX).is_err());
    }

    #[tokio::test]
    async fn a_skewed_shared_clock_takes_the_instance_out_of_rotation() {
        let skewed = ClockSkew::new(Arc::new(Fixed(TimeDelta::minutes(1))), MAX)
            .check()
            .await;
        assert_eq!(skewed.status(), super::super::Status::Down);
        assert_eq!(skewed.gate(), Gate::Readiness);
        assert!(skewed.reason().is_some());
        let close = ClockSkew::new(Arc::new(Fixed(TimeDelta::zero())), MAX)
            .check()
            .await;
        assert_eq!(close.status(), super::super::Status::Up);
    }
}
