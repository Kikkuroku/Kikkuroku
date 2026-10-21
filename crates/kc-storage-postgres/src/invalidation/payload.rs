//! The notification payload: one invalidation as JSON, e.g.
//! `{"scope":"realm","tenant":"…","realm":"…"}`.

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
}

impl From<Invalidation> for Payload {
    fn from(invalidation: Invalidation) -> Self {
        match invalidation {
            Invalidation::All => Self::All,
            Invalidation::Tenants => Self::Tenants,
            Invalidation::Tenant(tenant) => Self::Tenant { tenant },
            Invalidation::Realm(tenant, realm) => Self::Realm { tenant, realm },
        }
    }
}

impl From<Payload> for Invalidation {
    fn from(payload: Payload) -> Self {
        match payload {
            Payload::All => Self::All,
            Payload::Tenants => Self::Tenants,
            Payload::Tenant { tenant } => Self::Tenant(tenant),
            Payload::Realm { tenant, realm } => Self::Realm(tenant, realm),
        }
    }
}

pub(crate) fn encode(invalidation: Invalidation) -> Result<String, serde_json::Error> {
    serde_json::to_string(&Payload::from(invalidation))
}

pub(crate) fn decode(payload: &str) -> Result<Invalidation, serde_json::Error> {
    serde_json::from_str::<Payload>(payload).map(Invalidation::from)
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
        ];
        for invalidation in invalidations {
            let encoded = encode(invalidation).unwrap();
            assert_eq!(decode(&encoded).unwrap(), invalidation, "{encoded}");
        }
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
