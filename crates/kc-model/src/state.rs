use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::context::{RealmContext, impl_realm_scoped};
use crate::ids::{RealmId, TenantId, UserId};
use crate::{StringMap, Timestamp};

/// Short-lived state that must be consumed at most once: authorization codes, pushed
/// authorization requests, device codes, used action tokens.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SingleUseEntry {
    pub tenant_id: TenantId,
    pub realm_id: RealmId,
    pub key: String,
    pub value: StringMap,
    pub expires_at: Timestamp,
}

impl SingleUseEntry {
    #[must_use]
    pub fn new(realm: RealmContext, key: impl Into<String>, expires_at: Timestamp) -> Self {
        Self {
            tenant_id: realm.tenant_id(),
            realm_id: realm.realm_id(),
            key: key.into(),
            value: StringMap::new(),
            expires_at,
        }
    }

    #[must_use]
    pub fn with(self, key: impl Into<String>, value: impl Into<String>) -> Self {
        let value_map = self
            .value
            .into_iter()
            .chain([(key.into(), value.into())])
            .collect();
        Self {
            value: value_map,
            ..self
        }
    }
}

impl_realm_scoped!(SingleUseEntry => SingleUseEntry);

/// Failed login attempts of a user, for brute-force detection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoginFailures {
    pub tenant_id: TenantId,
    pub realm_id: RealmId,
    pub user_id: UserId,
    pub failures: u32,
    pub second_factor_failures: u32,
    pub temporary_lockouts: u32,
    pub last_failure: Option<Timestamp>,
    pub last_ip: Option<IpAddr>,
    pub locked_until: Option<Timestamp>,
}

impl LoginFailures {
    #[must_use]
    pub fn none(realm: RealmContext, user_id: UserId) -> Self {
        Self {
            tenant_id: realm.tenant_id(),
            realm_id: realm.realm_id(),
            user_id,
            failures: 0,
            second_factor_failures: 0,
            temporary_lockouts: 0,
            last_failure: None,
            last_ip: None,
            locked_until: None,
        }
    }

    pub fn is_locked(&self, now: Timestamp) -> bool {
        self.locked_until.is_some_and(|until| now < until)
    }
}

impl_realm_scoped!(LoginFailures => LoginFailures);
