use serde::{Deserialize, Serialize};

use crate::Timestamp;
use crate::context::{RealmContext, impl_realm_scoped};
use crate::ids::{OrganizationId, OrganizationInvitationId, RealmId, TenantId};
use crate::names::Email;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrganizationInvitation {
    pub id: OrganizationInvitationId,
    pub tenant_id: TenantId,
    pub realm_id: RealmId,
    pub organization_id: OrganizationId,
    pub email: Email,
    pub first_name: Option<String>,
    pub last_name: Option<String>,
    pub created_at: Timestamp,
    pub expires_at: Timestamp,
}

impl OrganizationInvitation {
    #[must_use]
    pub fn new(
        id: OrganizationInvitationId,
        realm: RealmContext,
        organization_id: OrganizationId,
        email: Email,
        created_at: Timestamp,
        expires_at: Timestamp,
    ) -> Self {
        Self {
            id,
            tenant_id: realm.tenant_id(),
            realm_id: realm.realm_id(),
            organization_id,
            email,
            first_name: None,
            last_name: None,
            created_at,
            expires_at,
        }
    }

    #[must_use]
    pub fn renewed(self, created_at: Timestamp, expires_at: Timestamp) -> Self {
        Self {
            created_at,
            expires_at,
            ..self
        }
    }

    pub fn status(&self, now: Timestamp) -> InvitationStatus {
        if now < self.expires_at {
            InvitationStatus::Pending
        } else {
            InvitationStatus::Expired
        }
    }
}

impl_realm_scoped!(OrganizationInvitation => OrganizationInvitation);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InvitationStatus {
    Pending,
    Expired,
}

#[cfg(test)]
mod tests {
    use chrono::{Duration, TimeZone, Utc};

    use super::*;
    use crate::context::TenantContext;

    #[test]
    fn status_depends_on_expiry_only() {
        let created = Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap();
        let realm = TenantContext::new(TenantId::generate()).realm(RealmId::generate());
        let invitation = OrganizationInvitation::new(
            OrganizationInvitationId::generate(),
            realm,
            OrganizationId::generate(),
            Email::parse("bob@example.com").unwrap(),
            created,
            created + Duration::hours(12),
        );
        assert_eq!(
            invitation.status(created + Duration::hours(11)),
            InvitationStatus::Pending
        );
        assert_eq!(
            invitation.status(created + Duration::hours(12)),
            InvitationStatus::Expired
        );
        let renewed = invitation.renewed(created + Duration::days(1), created + Duration::days(2));
        assert_eq!(
            renewed.status(created + Duration::days(1)),
            InvitationStatus::Pending
        );
    }
}
