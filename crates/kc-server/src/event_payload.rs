//! The JSON form events leave the server in, for every sink that sends them on.

use kc_admin_api::representation::{AdminEventRepresentation, LoginEventRepresentation};
use kc_model::{Event, RealmId, TenantId};
use serde::Serialize;

/// The version of [`EventPayload`]; a change receivers have to adapt to increments it.
pub const PAYLOAD_VERSION: u32 = 1;

/// An event with its tenant and realm, the event as the admin API lists it.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EventPayload {
    version: u32,
    tenant_id: TenantId,
    realm_id: RealmId,
    #[serde(flatten)]
    event: Body,
}

#[derive(Debug, Serialize)]
#[serde(tag = "type", content = "event", rename_all = "snake_case")]
enum Body {
    Login(LoginEventRepresentation),
    Admin(AdminEventRepresentation),
}

impl From<&Event> for EventPayload {
    fn from(event: &Event) -> Self {
        let realm = event.realm();
        Self {
            version: PAYLOAD_VERSION,
            tenant_id: realm.tenant_id(),
            realm_id: realm.realm_id(),
            event: match event {
                Event::Login(event) => Body::Login(event.into()),
                Event::Admin(event) => Body::Admin(event.into()),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use kc_model::{EventId, EventKind, LoginEvent, TenantContext, Timestamp};
    use serde_json::Value;

    use super::*;

    const LOGIN: &str = "login";

    #[test]
    fn payloads_carry_their_version_tenant_realm_and_type() {
        let realm = TenantContext::new(TenantId::generate()).realm(RealmId::generate());
        let login = LoginEvent::new(
            EventId::generate(),
            realm,
            EventKind::Login,
            Timestamp::now(),
        );
        let payload =
            serde_json::to_value(EventPayload::from(&Event::Login(login.clone()))).unwrap();
        assert_eq!(payload["version"], PAYLOAD_VERSION);
        assert_eq!(payload["tenantId"], realm.tenant_id().to_string());
        assert_eq!(payload["realmId"], realm.realm_id().to_string());
        assert_eq!(payload["type"], LOGIN);
        assert_eq!(payload["event"]["id"], Value::from(login.id.to_string()));
    }
}
