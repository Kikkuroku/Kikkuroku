use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use kc_model::{RequestRate, TenantId};
use moka::sync::Cache;

use super::RequestClass;
use super::gcra;

/// Buckets kept at most; the least recently used go first.
const MAX_BUCKETS: u64 = 100_000;
/// A bucket unused this long is dropped; a dropped bucket starts full again.
const IDLE: Duration = Duration::from_secs(600);

/// What a bucket of a tenant counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum Counted {
    /// Its requests of a class.
    Requests(RequestClass),
    /// Its realm requests from one address, or IPv6 network.
    Source(Option<IpAddr>),
    /// Its admin requests from one address, or IPv6 network, that were not authenticated.
    Unauthenticated(Option<IpAddr>),
}

/// This instance's buckets.
pub struct RequestLimiter {
    buckets: Cache<(TenantId, Counted), Arc<AtomicU64>>,
    started: Instant,
}

impl Default for RequestLimiter {
    fn default() -> Self {
        Self {
            buckets: Cache::builder()
                .max_capacity(MAX_BUCKETS)
                .time_to_idle(IDLE)
                .build(),
            started: Instant::now(),
        }
    }
}

impl RequestLimiter {
    /// Takes a request of `tenant` from its bucket of `class` at `rate`, or tells how long it
    /// has to wait.
    pub fn admit(
        &self,
        tenant: TenantId,
        class: RequestClass,
        rate: RequestRate,
    ) -> Result<(), Duration> {
        self.take(tenant, Counted::Requests(class), rate)
    }

    /// Takes a request from the bucket `counted` of `tenant` at `rate`, or tells how long it has
    /// to wait.
    pub(super) fn take(
        &self,
        tenant: TenantId,
        counted: Counted,
        rate: RequestRate,
    ) -> Result<(), Duration> {
        let bucket = self.bucket(tenant, counted);
        let now = self.now();
        let mut arrival = bucket.load(Ordering::Acquire);
        loop {
            let Some(next) = gcra::admitted(arrival, now, rate) else {
                return Err(gcra::wait(arrival, now, rate));
            };
            match bucket.compare_exchange_weak(arrival, next, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => return Ok(()),
                Err(current) => arrival = current,
            }
        }
    }

    /// Whether the bucket `counted` of `tenant` would admit a request at `rate` now, without
    /// taking one; else how long it has to wait.
    pub(super) fn room(
        &self,
        tenant: TenantId,
        counted: Counted,
        rate: RequestRate,
    ) -> Result<(), Duration> {
        let arrival = self.bucket(tenant, counted).load(Ordering::Acquire);
        let now = self.now();
        gcra::admitted(arrival, now, rate)
            .map(drop)
            .ok_or_else(|| gcra::wait(arrival, now, rate))
    }

    fn bucket(&self, tenant: TenantId, counted: Counted) -> Arc<AtomicU64> {
        self.buckets
            .get_with((tenant, counted), || Arc::new(AtomicU64::new(0)))
    }

    fn now(&self) -> u64 {
        u64::try_from(self.started.elapsed().as_nanos()).unwrap_or(u64::MAX)
    }
}

impl std::fmt::Debug for RequestLimiter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RequestLimiter")
            .field("buckets", &self.buckets.entry_count())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU32;

    use super::*;

    fn once_a_second() -> RequestRate {
        RequestRate {
            per_second: NonZeroU32::MIN,
            burst: NonZeroU32::MIN,
        }
    }

    #[test]
    fn room_is_looked_at_without_taking_it() {
        let limiter = RequestLimiter::default();
        let (tenant, rate) = (TenantId::generate(), once_a_second());
        let admin = Counted::Requests(RequestClass::Admin);
        assert_eq!(limiter.room(tenant, admin, rate), Ok(()));
        assert_eq!(limiter.room(tenant, admin, rate), Ok(()));
        assert_eq!(limiter.take(tenant, admin, rate), Ok(()));
        assert!(limiter.room(tenant, admin, rate).is_err());
        let anonymous = Counted::Unauthenticated(None);
        assert_eq!(
            limiter.room(tenant, anonymous, rate),
            Ok(()),
            "each bucket counts on its own"
        );
    }
}
