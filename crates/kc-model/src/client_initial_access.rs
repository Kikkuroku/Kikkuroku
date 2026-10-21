use std::num::NonZeroU32;

use serde::{Deserialize, Serialize};

use crate::Timestamp;
use crate::context::{RealmContext, impl_realm_scoped};
use crate::ids::{ClientInitialAccessId, RealmId, TenantId};

/// Allows registering up to `count` clients dynamically (RFC 7591 initial access token). The
/// token itself is a signed JWT referencing this id; nothing secret is stored.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientInitialAccess {
    pub id: ClientInitialAccessId,
    pub tenant_id: TenantId,
    pub realm_id: RealmId,
    pub created_at: Timestamp,
    pub expires_at: Option<Timestamp>,
    pub count: NonZeroU32,
    pub remaining: u32,
}

impl ClientInitialAccess {
    #[must_use]
    pub fn new(
        id: ClientInitialAccessId,
        realm: RealmContext,
        count: NonZeroU32,
        created_at: Timestamp,
        expires_at: Option<Timestamp>,
    ) -> Self {
        Self {
            id,
            tenant_id: realm.tenant_id(),
            realm_id: realm.realm_id(),
            created_at,
            expires_at,
            count,
            remaining: count.get(),
        }
    }

    pub fn is_expired(&self, now: Timestamp) -> bool {
        self.expires_at.is_some_and(|expires_at| now >= expires_at)
    }

    /// The access with one use less; `None` when it is expired or used up.
    #[must_use]
    pub fn consumed(self, now: Timestamp) -> Option<Self> {
        (!self.is_expired(now))
            .then_some(self.remaining)
            .and_then(|remaining| remaining.checked_sub(1))
            .map(|remaining| Self { remaining, ..self })
    }
}

impl_realm_scoped!(ClientInitialAccess => ClientInitialAccess);

#[cfg(test)]
mod tests {
    use chrono::{Duration, TimeZone, Utc};

    use super::*;
    use crate::context::TenantContext;

    #[test]
    fn consumption_respects_count_and_expiry() {
        let now = Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap();
        let realm = TenantContext::new(TenantId::generate()).realm(RealmId::generate());
        let access = ClientInitialAccess::new(
            ClientInitialAccessId::generate(),
            realm,
            NonZeroU32::new(2).unwrap(),
            now,
            Some(now + Duration::hours(1)),
        );
        let once = access.clone().consumed(now).unwrap();
        assert_eq!(once.remaining, 1);
        let twice = once.consumed(now).unwrap();
        assert_eq!(twice.consumed(now), None);
        assert_eq!(access.consumed(now + Duration::hours(1)), None);
    }
}
