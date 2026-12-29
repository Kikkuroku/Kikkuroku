use async_trait::async_trait;
use kc_model::{
    Email, EntityKind, InvitationTarget, OrganizationId, OrganizationInvitation,
    OrganizationInvitationId, RealmContext, Timestamp,
};
use kc_storage::{OrganizationInvitationRepository, Page, StorageError, StorageResult};
use sea_query::{Condition, Expr, ExprTrait, Order, SelectStatement};
use sqlx::postgres::PgRow;
use uuid::Uuid;

use crate::error::OpResult;
use crate::rows::{ensure, id, instant, parsed, url, uuid, value};
use crate::schema::OrganizationInvitations as Table;
use crate::sql::{
    Fields, Paged, Run, at, by_id, byte_order, col, delete_batch, insert, matching, scope_fields,
    select, tenant_wide, update,
};
use crate::tx::{PgTenantTransaction, Scope};
use crate::vocabulary::message;

const KIND: EntityKind = EntityKind::OrganizationInvitation;

const COLUMNS: [Table; 11] = [
    Table::TenantId,
    Table::RealmId,
    Table::Id,
    Table::OrganizationId,
    Table::Email,
    Table::FirstName,
    Table::LastName,
    Table::ClientId,
    Table::RedirectUri,
    Table::CreatedAt,
    Table::ExpiresAt,
];

fn invitation(row: &PgRow) -> OpResult<OrganizationInvitation> {
    Ok(OrganizationInvitation {
        id: id(row, Table::Id)?,
        tenant_id: id(row, Table::TenantId)?,
        realm_id: id(row, Table::RealmId)?,
        organization_id: id(row, Table::OrganizationId)?,
        email: parsed(row, Table::Email)?,
        first_name: value(row, Table::FirstName)?,
        last_name: value(row, Table::LastName)?,
        target: InvitationTarget {
            client_id: id(row, Table::ClientId)?,
            redirect_uri: url(row, Table::RedirectUri)?,
        },
        created_at: instant(row, Table::CreatedAt)?,
        expires_at: instant(row, Table::ExpiresAt)?,
    })
}

fn fields(invitation: &OrganizationInvitation) -> Fields<Table> {
    vec![
        (Table::Email, Expr::val(invitation.email.as_str())),
        (Table::FirstName, Expr::val(invitation.first_name.clone())),
        (Table::LastName, Expr::val(invitation.last_name.clone())),
        (
            Table::ClientId,
            Expr::val(uuid(invitation.target.client_id)),
        ),
        (
            Table::RedirectUri,
            Expr::val(invitation.target.redirect_uri.as_str()),
        ),
        (Table::CreatedAt, at(invitation.created_at)),
        (Table::ExpiresAt, at(invitation.expires_at)),
    ]
}

fn query(condition: Condition) -> SelectStatement {
    select(&COLUMNS).cond_where(condition).to_owned()
}

fn of_organization(scope: Scope, organization: OrganizationId) -> Condition {
    matching(scope, [(Table::OrganizationId, uuid(organization))])
}

#[async_trait]
impl OrganizationInvitationRepository for PgTenantTransaction {
    async fn create(
        &self,
        invitation: OrganizationInvitation,
    ) -> StorageResult<OrganizationInvitation> {
        let scope = self.scope_of(&invitation)?;
        self.write(KIND, async move |conn| {
            insert(
                [
                    scope_fields::<Table>(scope),
                    vec![
                        (Table::Id, Expr::val(uuid(invitation.id))),
                        (
                            Table::OrganizationId,
                            Expr::val(uuid(invitation.organization_id)),
                        ),
                    ],
                    fields(&invitation),
                ]
                .concat(),
            )?
            .run(conn)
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
        self.find_one(KIND, query(by_id::<Table>(scope, uuid(id))), invitation)
            .await
    }

    async fn get_by_email(
        &self,
        realm: RealmContext,
        organization: OrganizationId,
        email: &Email,
    ) -> StorageResult<Option<OrganizationInvitation>> {
        let scope = self.scope(realm, KIND)?;
        let condition =
            of_organization(scope, organization).add(col(Table::Email).eq(email.as_str()));
        self.find_one(KIND, query(condition), invitation).await
    }

    async fn list_for_organization(
        &self,
        realm: RealmContext,
        organization: OrganizationId,
        page: Page,
    ) -> StorageResult<Vec<OrganizationInvitation>> {
        let scope = self.scope(realm, KIND)?;
        self.find_all(
            KIND,
            query(of_organization(scope, organization))
                .order_by_expr(byte_order(col(Table::Email)), Order::Asc)
                .paged(page)
                .to_owned(),
            invitation,
        )
        .await
    }

    async fn update(
        &self,
        invitation: OrganizationInvitation,
    ) -> StorageResult<OrganizationInvitation> {
        let scope = self.scope_of(&invitation)?;
        self.write(KIND, async move |conn| {
            let target = by_id::<Table>(scope, uuid(invitation.id));
            let stored = select(&[Table::OrganizationId])
                .cond_where(target.clone())
                .to_owned()
                .fetch_optional(&mut *conn)
                .await?
                .ok_or_else(|| StorageError::not_found(KIND, invitation.id))?;
            ensure(
                id::<Uuid>(&stored, Table::OrganizationId)? == uuid(invitation.organization_id),
                || StorageError::constraint(KIND, message::INVITATION_ORGANIZATION_IMMUTABLE),
            )?;
            update(fields(&invitation), target).run(conn).await?;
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
        self.delete_rows::<Table>(KIND, by_id::<Table>(scope, uuid(id)))
            .await
    }

    async fn purge(&self, now: Timestamp, limit: u64) -> StorageResult<u64> {
        self.remove(KIND, async |conn| {
            Ok(delete_batch::<Table>(
                tenant_wide::<Table>(self.tenant_uuid()).add(col(Table::ExpiresAt).lte(at(now))),
                limit,
            )
            .run(conn)
            .await?
            .rows_affected())
        })
        .await
    }
}
