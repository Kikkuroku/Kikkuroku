use async_trait::async_trait;
use kc_model::{
    Email, EntityKind, OrganizationId, OrganizationInvitation, OrganizationInvitationId,
    RealmContext,
};
use kc_storage::{OrganizationInvitationRepository, Page, StorageError, StorageResult};
use sqlx::Row;
use sqlx::postgres::PgRow;
use uuid::Uuid;

use crate::error::OpResult;
use crate::rows::{ensure, id, limit, offset, parsed, uuid};
use crate::tx::PgTenantTransaction;

const KIND: EntityKind = EntityKind::OrganizationInvitation;

macro_rules! select {
    ($tail:literal) => {
        concat!(
            "SELECT tenant_id, realm_id, id, organization_id, email, first_name, last_name, created_at, \
                    expires_at \
             FROM organization_invitations WHERE tenant_id = $1 AND realm_id = $2 ",
            $tail
        )
    };
}

fn invitation(row: &PgRow) -> OpResult<OrganizationInvitation> {
    Ok(OrganizationInvitation {
        id: id(row, "id")?,
        tenant_id: id(row, "tenant_id")?,
        realm_id: id(row, "realm_id")?,
        organization_id: id(row, "organization_id")?,
        email: parsed(row, "email")?,
        first_name: row.try_get("first_name")?,
        last_name: row.try_get("last_name")?,
        created_at: row.try_get("created_at")?,
        expires_at: row.try_get("expires_at")?,
    })
}

#[async_trait]
impl OrganizationInvitationRepository for PgTenantTransaction {
    async fn create(
        &self,
        invitation: OrganizationInvitation,
    ) -> StorageResult<OrganizationInvitation> {
        let scope = self.scope_of(&invitation)?;
        self.write(KIND, async move |conn| {
            sqlx::query(
                "INSERT INTO organization_invitations (tenant_id, realm_id, id, organization_id, email, \
                 first_name, last_name, created_at, expires_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
            )
            .bind(scope.tenant)
            .bind(scope.realm)
            .bind(uuid(invitation.id))
            .bind(uuid(invitation.organization_id))
            .bind(invitation.email.as_str())
            .bind(invitation.first_name.as_deref())
            .bind(invitation.last_name.as_deref())
            .bind(invitation.created_at)
            .bind(invitation.expires_at)
            .execute(conn)
            .await?;
            Ok(invitation)
        })
        .await
    }

    async fn get(
        &self,
        realm: RealmContext,
        id: OrganizationInvitationId,
    ) -> StorageResult<Option<OrganizationInvitation>> {
        let scope = self.scope(realm, KIND)?;
        self.read(KIND, async |conn| {
            sqlx::query(select!("AND id = $3"))
                .bind(scope.tenant)
                .bind(scope.realm)
                .bind(uuid(id))
                .fetch_optional(conn)
                .await?
                .as_ref()
                .map(invitation)
                .transpose()
        })
        .await
    }

    async fn get_by_email(
        &self,
        realm: RealmContext,
        organization: OrganizationId,
        email: &Email,
    ) -> StorageResult<Option<OrganizationInvitation>> {
        let scope = self.scope(realm, KIND)?;
        self.read(KIND, async |conn| {
            sqlx::query(select!("AND organization_id = $3 AND email = $4"))
                .bind(scope.tenant)
                .bind(scope.realm)
                .bind(uuid(organization))
                .bind(email.as_str())
                .fetch_optional(conn)
                .await?
                .as_ref()
                .map(invitation)
                .transpose()
        })
        .await
    }

    async fn list_for_organization(
        &self,
        realm: RealmContext,
        organization: OrganizationId,
        page: Page,
    ) -> StorageResult<Vec<OrganizationInvitation>> {
        let scope = self.scope(realm, KIND)?;
        self.read(KIND, async |conn| {
            sqlx::query(select!(
                r#"AND organization_id = $3 ORDER BY email COLLATE "C" LIMIT $4 OFFSET $5"#
            ))
            .bind(scope.tenant)
            .bind(scope.realm)
            .bind(uuid(organization))
            .bind(limit(page))
            .bind(offset(page))
            .fetch_all(conn)
            .await?
            .iter()
            .map(invitation)
            .collect()
        })
        .await
    }

    async fn update(
        &self,
        invitation: OrganizationInvitation,
    ) -> StorageResult<OrganizationInvitation> {
        let scope = self.scope_of(&invitation)?;
        self.write(KIND, async move |conn| {
            let stored: Uuid = sqlx::query_scalar(
                "SELECT organization_id FROM organization_invitations \
                 WHERE tenant_id = $1 AND realm_id = $2 AND id = $3",
            )
            .bind(scope.tenant)
            .bind(scope.realm)
            .bind(uuid(invitation.id))
            .fetch_optional(&mut *conn)
            .await?
            .ok_or_else(|| StorageError::not_found(KIND, invitation.id))?;
            ensure(stored == uuid(invitation.organization_id), || {
                StorageError::constraint(KIND, "the organization of an invitation cannot change")
            })?;
            sqlx::query(
                "UPDATE organization_invitations SET email = $4, first_name = $5, last_name = $6, \
                 created_at = $7, expires_at = $8 WHERE tenant_id = $1 AND realm_id = $2 AND id = $3",
            )
            .bind(scope.tenant)
            .bind(scope.realm)
            .bind(uuid(invitation.id))
            .bind(invitation.email.as_str())
            .bind(invitation.first_name.as_deref())
            .bind(invitation.last_name.as_deref())
            .bind(invitation.created_at)
            .bind(invitation.expires_at)
            .execute(&mut *conn)
            .await?;
            Ok(invitation)
        })
        .await
    }

    async fn delete(
        &self,
        realm: RealmContext,
        id: OrganizationInvitationId,
    ) -> StorageResult<bool> {
        let scope = self.scope(realm, KIND)?;
        self.remove(KIND, async |conn| {
            let result = sqlx::query(
                "DELETE FROM organization_invitations WHERE tenant_id = $1 AND realm_id = $2 AND id = $3",
            )
            .bind(scope.tenant)
            .bind(scope.realm)
            .bind(uuid(id))
            .execute(conn)
            .await?;
            Ok(result.rows_affected() > 0)
        })
        .await
    }
}
