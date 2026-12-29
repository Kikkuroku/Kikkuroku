use serde::{Deserialize, Serialize};
use url::Url;

use crate::Timestamp;
use crate::context::{RealmContext, impl_realm_scoped};
use crate::ids::{ClientId, OrganizationId, OrganizationInvitationId, RealmId, TenantId};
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
    pub target: InvitationTarget,
    pub created_at: Timestamp,
    pub expires_at: Timestamp,
}

/// Where an invitation leads: the client the invitee signs in to, and the redirect URI of that
/// client the invitee lands on after joining.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InvitationTarget {
    pub client_id: ClientId,
    pub redirect_uri: Url,
}

impl OrganizationInvitation {
    #[must_use]
    pub fn new(
        id: OrganizationInvitationId,
        realm: RealmContext,
        organization_id: OrganizationId,
        email: Email,
        target: InvitationTarget,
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
            target,
            created_at,
            expires_at,
        }
    }

    #[must_use]
    pub fn with_names(self, first_name: Option<String>, last_name: Option<String>) -> Self {
        Self {
            first_name,
            last_name,
            ..self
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
    use crate::{TimeDelta, Timestamp};

    use super::*;
    use crate::context::TenantContext;

    #[test]
    fn status_depends_on_expiry_only() {
        let created = "2026-01-01T00:00:00Z".parse::<Timestamp>().unwrap();
        let realm = TenantContext::new(TenantId::generate()).realm(RealmId::generate());
        let invitation = OrganizationInvitation::new(
            OrganizationInvitationId::generate(),
            realm,
            OrganizationId::generate(),
            Email::parse("bob@example.com").unwrap(),
            InvitationTarget {
                client_id: ClientId::generate(),
                redirect_uri: Url::parse("https://app.example.com/welcome").unwrap(),
            },
            created,
            created + TimeDelta::hours(12),
        );
        assert_eq!(
            invitation.status(created + TimeDelta::hours(11)),
            InvitationStatus::Pending
        );
        assert_eq!(
            invitation.status(created + TimeDelta::hours(12)),
            InvitationStatus::Expired
        );
        let renewed =
            invitation.renewed(created + TimeDelta::days(1), created + TimeDelta::days(2));
        assert_eq!(
            renewed.status(created + TimeDelta::days(1)),
            InvitationStatus::Pending
        );
    }
}
