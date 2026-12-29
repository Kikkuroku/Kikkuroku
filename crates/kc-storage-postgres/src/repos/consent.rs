use std::collections::{BTreeMap, BTreeSet};

use async_trait::async_trait;
use kc_model::{ClientId, EntityKind, RealmContext, UserConsent, UserId};
use kc_storage::vocabulary::separator::COMPOSITE_ID;
use kc_storage::{StorageError, StorageResult, UserConsentRepository, grouped_by};
use sea_query::{Condition, Expr, Iden, Order, SelectStatement};
use sqlx::PgConnection;
use sqlx::postgres::PgRow;

use crate::error::OpResult;
use crate::rows::{id, json, touched, uuid, value};
use crate::schema::{UserConsentScopes, UserConsents};
use crate::sql::{
    Fields, Run, among, correlated, id_rows, insert, matching, replace_relation, scope_fields,
    select, set_where, update,
};
use crate::tx::{PgTenantTransaction, Scope};

const KIND: EntityKind = EntityKind::UserConsent;

const COLUMNS: [UserConsents; 6] = [
    UserConsents::TenantId,
    UserConsents::RealmId,
    UserConsents::UserId,
    UserConsents::ClientId,
    UserConsents::GrantedAt,
    UserConsents::UpdatedAt,
];

#[derive(Debug, Clone, Copy, Iden)]
enum Computed {
    Scopes,
}

fn consent(row: &PgRow) -> OpResult<UserConsent> {
    Ok(UserConsent {
        tenant_id: id(row, UserConsents::TenantId)?,
        realm_id: id(row, UserConsents::RealmId)?,
        user_id: id(row, UserConsents::UserId)?,
        client_id: id(row, UserConsents::ClientId)?,
        scopes: json(row, Computed::Scopes)?,
        granted_at: value(row, UserConsents::GrantedAt)?,
        updated_at: value(row, UserConsents::UpdatedAt)?,
    })
}

fn fields(consent: &UserConsent) -> Fields<UserConsents> {
    vec![
        (UserConsents::GrantedAt, Expr::val(consent.granted_at)),
        (UserConsents::UpdatedAt, Expr::val(consent.updated_at)),
    ]
}

fn query(condition: Condition) -> SelectStatement {
    select(&COLUMNS)
        .expr_as(
            set_where(
                UserConsentScopes::ScopeId,
                correlated::<UserConsentScopes, UserConsents>([
                    (UserConsentScopes::UserId, UserConsents::UserId),
                    (UserConsentScopes::ClientId, UserConsents::ClientId),
                ]),
            ),
            Computed::Scopes,
        )
        .cond_where(condition)
        .to_owned()
}

fn of_user(scope: Scope, user: UserId) -> Condition {
    matching(scope, [(UserConsents::UserId, uuid(user))])
}

fn by_client(condition: Condition) -> SelectStatement {
    query(condition)
        .order_by((UserConsents::Table, UserConsents::ClientId), Order::Asc)
        .to_owned()
}

fn key(scope: Scope, user: UserId, client: ClientId) -> Condition {
    matching(
        scope,
        [
            (UserConsents::UserId, uuid(user)),
            (UserConsents::ClientId, uuid(client)),
        ],
    )
}

async fn replace_scopes(
    conn: &mut PgConnection,
    scope: Scope,
    consent: &UserConsent,
) -> OpResult<()> {
    replace_relation(
        conn,
        scope,
        &[
            (UserConsentScopes::UserId, uuid(consent.user_id)),
            (UserConsentScopes::ClientId, uuid(consent.client_id)),
        ],
        &[UserConsentScopes::ScopeId],
        id_rows(&consent.scopes),
    )
    .await
}

#[async_trait]
impl UserConsentRepository for PgTenantTransaction {
    async fn create(&self, consent: UserConsent) -> StorageResult<UserConsent> {
        let scope = self.scope_of(&consent)?;
        self.write(KIND, async move |conn| {
            insert(
                [
                    scope_fields::<UserConsents>(scope),
                    vec![
                        (UserConsents::UserId, Expr::val(uuid(consent.user_id))),
                        (UserConsents::ClientId, Expr::val(uuid(consent.client_id))),
                    ],
                    fields(&consent),
                ]
                .concat(),
            )?
            .run(&mut *conn)
            .await?;
            replace_scopes(conn, scope, &consent).await?;
            Ok(consent)
        })
        .await
    }

    async fn get(
        &self,
        realm: RealmContext,
        user: UserId,
        client: ClientId,
    ) -> StorageResult<Option<UserConsent>> {
        let scope = self.scope(realm, KIND)?;
        self.find_one(KIND, query(key(scope, user, client)), consent)
            .await
    }

    async fn list_for_user(
        &self,
        realm: RealmContext,
        user: UserId,
    ) -> StorageResult<Vec<UserConsent>> {
        let scope = self.scope(realm, KIND)?;
        self.find_all(KIND, by_client(of_user(scope, user)), consent)
            .await
    }

    async fn list_for_users(
        &self,
        realm: RealmContext,
        users: &BTreeSet<UserId>,
    ) -> StorageResult<BTreeMap<UserId, Vec<UserConsent>>> {
        let scope = self.scope(realm, KIND)?;
        let found = by_client(among(scope, UserConsents::UserId, users));
        let consents = self.find_all(KIND, found, consent).await?;
        Ok(grouped_by(consents, |consent| consent.user_id))
    }

    async fn update(&self, consent: UserConsent) -> StorageResult<UserConsent> {
        let scope = self.scope_of(&consent)?;
        self.write(KIND, async move |conn| {
            let result = update(
                fields(&consent),
                key(scope, consent.user_id, consent.client_id),
            )
            .run(&mut *conn)
            .await?;
            touched(&result, || {
                StorageError::not_found(
                    KIND,
                    format!("{}{COMPOSITE_ID}{}", consent.user_id, consent.client_id),
                )
            })?;
            replace_scopes(conn, scope, &consent).await?;
            Ok(consent)
        })
        .await
    }

    async fn delete(
        &self,
        realm: RealmContext,
        user: UserId,
        client: ClientId,
    ) -> StorageResult<bool> {
        let scope = self.scope(realm, KIND)?;
        self.delete_rows::<UserConsents>(KIND, key(scope, user, client))
            .await
    }
}
