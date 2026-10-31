//! The notification payload: one invalidation as JSON, e.g.
//! `{"scope":"realm","tenant":"…","realm":"…"}`, or a heartbeat (`{"scope":"heartbeat"}`) that
//! shows a listener its connection still carries notifications.

use kc_cache::Invalidation;
use kc_model::{RealmId, TenantId};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "scope", rename_all = "snake_case")]
enum Payload {
    All,
    Tenants,
    Tenant { tenant: TenantId },
    Realm { tenant: TenantId, realm: RealmId },
    Users { tenant: TenantId, realm: RealmId },
    Revocations { tenant: TenantId, realm: RealmId },
    Heartbeat,
}

/// What a notification carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Notice {
    Invalidation(Invalidation),
    Heartbeat,
}

impl From<Invalidation> for Payload {
    fn from(invalidation: Invalidation) -> Self {
        match invalidation {
            Invalidation::All => Self::All,
            Invalidation::Tenants => Self::Tenants,
            Invalidation::Tenant(tenant) => Self::Tenant { tenant },
            Invalidation::Realm(tenant, realm) => Self::Realm { tenant, realm },
            Invalidation::Users(tenant, realm) => Self::Users { tenant, realm },
            Invalidation::Revocations(tenant, realm) => Self::Revocations { tenant, realm },
        }
    }
}

impl From<Payload> for Notice {
    fn from(payload: Payload) -> Self {
        match payload {
            Payload::All => Self::Invalidation(Invalidation::All),
            Payload::Tenants => Self::Invalidation(Invalidation::Tenants),
            Payload::Tenant { tenant } => Self::Invalidation(Invalidation::Tenant(tenant)),
            Payload::Realm { tenant, realm } => {
                Self::Invalidation(Invalidation::Realm(tenant, realm))
            }
            Payload::Users { tenant, realm } => {
                Self::Invalidation(Invalidation::Users(tenant, realm))
            }
            Payload::Revocations { tenant, realm } => {
                Self::Invalidation(Invalidation::Revocations(tenant, realm))
            }
            Payload::Heartbeat => Self::Heartbeat,
        }
    }
}

pub(crate) fn encode(invalidation: Invalidation) -> Result<String, serde_json::Error> {
    serde_json::to_string(&Payload::from(invalidation))
}

pub(crate) fn heartbeat() -> Result<String, serde_json::Error> {
    serde_json::to_string(&Payload::Heartbeat)
}

pub(crate) fn decode(payload: &str) -> Result<Notice, serde_json::Error> {
    serde_json::from_str::<Payload>(payload).map(Notice::from)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_scope_survives_the_round_trip() {
        let tenant = TenantId::generate();
        let invalidations = [
            Invalidation::All,
            Invalidation::Tenants,
            Invalidation::Tenant(tenant),
            Invalidation::Realm(tenant, RealmId::generate()),
            Invalidation::Users(tenant, RealmId::generate()),
            Invalidation::Revocations(tenant, RealmId::generate()),
        ];
        for invalidation in invalidations {
            let encoded = encode(invalidation).unwrap();
            assert_eq!(
                decode(&encoded).unwrap(),
                Notice::Invalidation(invalidation),
                "{encoded}"
            );
        }
        assert_eq!(decode(&heartbeat().unwrap()).unwrap(), Notice::Heartbeat);
    }

    #[test]
    fn realms_name_their_tenant_and_realm() {
        let (tenant, realm) = (TenantId::generate(), RealmId::generate());
        let encoded = encode(Invalidation::Realm(tenant, realm)).unwrap();
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&encoded).unwrap(),
            serde_json::json!({ "scope": "realm", "tenant": tenant, "realm": realm })
        );
    }

    #[test]
    fn unknown_payloads_are_rejected() {
        assert!(decode(r#"{"scope":"user"}"#).is_err());
        assert!(decode("realm").is_err());
    }
}
