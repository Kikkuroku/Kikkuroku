use std::net::IpAddr;
use std::time::Duration;

use kc_model::{TenantId, TenantLimits};

use super::RequestClass;
use super::limiter::{Counted, RequestLimiter};
use super::source::source;

/// Takes a request to the realms of `tenant` from `address` (unknown when `None`): first from
/// the address's own bucket, then from the tenant's, so that requests refused for their
/// address use up nothing of the rate the tenant's other clients share. Tells how long a
/// refused request has to wait.
pub(super) fn admit(
    limiter: &RequestLimiter,
    tenant: TenantId,
    limits: &TenantLimits,
    address: Option<IpAddr>,
) -> Result<(), Duration> {
    let from_address = limits.realm_rate_per_address().map_or(Ok(()), |rate| {
        limiter.take(tenant, Counted::Source(address.map(source)), rate)
    });
    from_address.and_then(|()| {
        RequestClass::Realm.rate(limits).map_or(Ok(()), |rate| {
            limiter.admit(tenant, RequestClass::Realm, rate)
        })
    })
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU32;

    use kc_model::{Limit, RequestRate};

    use super::*;

    fn rate(per_second: u32, burst: u32) -> Limit<RequestRate> {
        Limit::At(RequestRate {
            per_second: NonZeroU32::new(per_second).unwrap(),
            burst: NonZeroU32::new(burst).unwrap(),
        })
    }

    fn admitted(
        limiter: &RequestLimiter,
        tenant: TenantId,
        limits: &TenantLimits,
        address: &str,
        count: usize,
    ) -> usize {
        let address = Some(address.parse().unwrap());
        (0..count)
            .filter(|_| admit(limiter, tenant, limits, address).is_ok())
            .count()
    }

    #[test]
    fn requests_refused_for_their_address_leave_the_tenant_s_rate_alone() {
        let (limiter, tenant) = (RequestLimiter::default(), TenantId::generate());
        let limits = TenantLimits {
            realm_requests: Some(rate(1, 4)),
            realm_requests_per_address: Some(rate(1, 1)),
            ..TenantLimits::default()
        };
        assert_eq!(admitted(&limiter, tenant, &limits, "192.0.2.1", 10), 1);
        assert_eq!(admitted(&limiter, tenant, &limits, "192.0.2.2", 10), 1);
        assert_eq!(admitted(&limiter, tenant, &limits, "2001:db8::1", 10), 1);
        assert_eq!(
            admitted(&limiter, tenant, &limits, "2001:db8::2", 10),
            0,
            "one network"
        );
        assert_eq!(admitted(&limiter, tenant, &limits, "192.0.2.3", 10), 1);
        assert_eq!(
            admitted(&limiter, tenant, &limits, "192.0.2.4", 10),
            0,
            "the tenant's rate is used up by four addresses"
        );
    }

    #[test]
    fn an_address_limit_stands_without_a_tenant_rate() {
        let (limiter, tenant) = (RequestLimiter::default(), TenantId::generate());
        let limits = TenantLimits {
            realm_requests_per_address: Some(rate(1, 2)),
            ..TenantLimits::default()
        };
        assert_eq!(admitted(&limiter, tenant, &limits, "192.0.2.1", 10), 2);
        assert_eq!(admitted(&limiter, tenant, &limits, "192.0.2.2", 10), 2);
    }
}
