use async_trait::async_trait;
use kc_model::{
    Email, EntityKind, OrganizationId, OrganizationInvitation, OrganizationInvitationId,
    RealmContext, RealmId, Timestamp,
};
use kc_storage::vocabulary::field;
use kc_storage::{OrganizationInvitationRepository, Page, StorageError, StorageResult};

use crate::state::{
    TenantState, count, ensure, existing, in_realm, inserted, keep, require, sorted_by,
};
use crate::transaction::MemoryTenantTransaction;

impl TenantState {
    fn check_invitation(&self, invitation: &OrganizationInvitation) -> StorageResult<()> {
        let (kind, realm) = (EntityKind::OrganizationInvitation, invitation.realm_id);
        self.require_realm(kind, realm)?;
        require(
            &self.organizations,
            kind,
            realm,
            &invitation.organization_id,
        )?;
        ensure(
            !self.organization_invitations.values().any(|i| {
                i.id != invitation.id
                    && i.organization_id == invitation.organization_id
                    && i.email == invitation.email
            }),
            || StorageError::duplicate(kind, field::EMAIL, &invitation.email),
        )
    }

    fn created_invitation(
        &self,
        invitation: OrganizationInvitation,
    ) -> StorageResult<(Self, OrganizationInvitation)> {
        self.check_invitation(&invitation)?;
        let organization_invitations = inserted(
            &self.organization_invitations,
            invitation.id,
            invitation.clone(),
        )?;
        Ok((
            Self {
                organization_invitations,
                ..self.clone()
            },
            invitation,
        ))
    }

    fn updated_invitation(
        &self,
        invitation: OrganizationInvitation,
    ) -> StorageResult<(Self, OrganizationInvitation)> {
        let stored = existing(
            &self.organization_invitations,
            invitation.realm_id,
            &invitation.id,
        )?;
        ensure(stored.organization_id == invitation.organization_id, || {
            StorageError::constraint(
                EntityKind::OrganizationInvitation,
                "the organization of an invitation cannot change",
            )
        })?;
        self.check_invitation(&invitation)?;
        let organization_invitations = self
            .organization_invitations
            .update(invitation.id, invitation.clone());
        Ok((
            Self {
                organization_invitations,
                ..self.clone()
            },
            invitation,
        ))
    }

    fn without_invitation(&self, realm: RealmId, id: OrganizationInvitationId) -> Option<Self> {
        in_realm(&self.organization_invitations, realm, &id).map(|_| Self {
            organization_invitations: self.organization_invitations.without(&id),
            ..self.clone()
        })
    }

    fn purged_invitations(&self, now: Timestamp) -> (Option<Self>, u64) {
        let live = keep(&self.organization_invitations, |_, invitation| {
            now < invitation.expires_at
        });
        let purged = count(
            self.organization_invitations
                .keys()
                .filter(|id| !live.contains_key(*id)),
        );
        (
            (purged > 0).then(|| Self {
                organization_invitations: live,
                ..self.clone()
            }),
            purged,
        )
    }
}

#[async_trait]
impl OrganizationInvitationRepository for MemoryTenantTransaction {
    async fn create(
        &self,
        invitation: OrganizationInvitation,
    ) -> StorageResult<OrganizationInvitation> {
        let invitation = self.owned(invitation)?;
        self.write(|state| state.created_invitation(invitation.clone()))
    }

    async fn get(
        &self,
        realm: RealmContext,
        id: OrganizationInvitationId,
    ) -> StorageResult<Option<OrganizationInvitation>> {
        let realm = self.scope(realm)?;
        Ok(self.read(|state| in_realm(&state.organization_invitations, realm, &id).cloned()))
    }

    async fn get_by_email(
        &self,
        realm: RealmContext,
        organization: OrganizationId,
        email: &Email,
    ) -> StorageResult<Option<OrganizationInvitation>> {
        let realm = self.scope(realm)?;
        Ok(self.read(|state| {
            state
                .organization_invitations
                .values()
                .find(|i| {
                    i.realm_id == realm && i.organization_id == organization && &i.email == email
                })
                .cloned()
        }))
    }

    async fn list_for_organization(
        &self,
        realm: RealmContext,
        organization: OrganizationId,
        page: Page,
    ) -> StorageResult<Vec<OrganizationInvitation>> {
        let realm = self.scope(realm)?;
        Ok(self.read(|state| {
            let found = state
                .organization_invitations
                .values()
                .filter(|i| i.realm_id == realm && i.organization_id == organization);
            page.apply(sorted_by(found, |i| &i.email))
                .cloned()
                .collect()
        }))
    }

    async fn update(
        &self,
        invitation: OrganizationInvitation,
    ) -> StorageResult<OrganizationInvitation> {
        let invitation = self.owned(invitation)?;
        self.write(|state| state.updated_invitation(invitation.clone()))
    }

    async fn delete(
        &self,
        realm: RealmContext,
        id: OrganizationInvitationId,
    ) -> StorageResult<bool> {
        let realm = self.scope(realm)?;
        self.remove(|state| state.without_invitation(realm, id))
    }

    async fn purge(&self, now: Timestamp) -> StorageResult<u64> {
        self.apply(|state| Ok(state.purged_invitations(now)))
    }
}
