use std::collections::{BTreeMap, BTreeSet};

use async_trait::async_trait;
use kc_model::{Alias, EntityKind, FederatedIdentity, RealmContext, UserId};
use kc_storage::vocabulary::separator::COMPOSITE_ID;
use kc_storage::{FederatedIdentityRepository, StorageError, StorageResult, grouped_by};
use sea_query::{Condition, Expr, ExprTrait, Order, SelectStatement};
use sqlx::postgres::PgRow;
use uuid::Uuid;

use crate::error::OpResult;
use crate::rows::{id, parsed, touched, uuid, value};
use crate::schema::FederatedIdentities;
use crate::sealing::{Purpose, RowKey, SecretColumn, TextColumn, opened_text, sealed_text};
use crate::sql::{
    Fields, Run, among, byte_order, col, insert, matching, scope_fields, select, update,
};
use crate::tx::{PgTenantTransaction, Scope};

const KIND: EntityKind = EntityKind::FederatedIdentity;

pub(super) fn secret_columns() -> Vec<Box<dyn SecretColumn>> {
    vec![Box::new(TextColumn(FederatedIdentities::Token))]
}

const COLUMNS: [FederatedIdentities; 7] = [
    FederatedIdentities::TenantId,
    FederatedIdentities::RealmId,
    FederatedIdentities::UserId,
    FederatedIdentities::IdentityProvider,
    FederatedIdentities::Subject,
    FederatedIdentities::Username,
    FederatedIdentities::Token,
];

fn federated_identity(row: &PgRow) -> OpResult<FederatedIdentity> {
    Ok(FederatedIdentity {
        tenant_id: id(row, FederatedIdentities::TenantId)?,
        realm_id: id(row, FederatedIdentities::RealmId)?,
        user_id: id(row, FederatedIdentities::UserId)?,
        identity_provider: parsed(row, FederatedIdentities::IdentityProvider)?,
        subject: value(row, FederatedIdentities::Subject)?,
        username: value(row, FederatedIdentities::Username)?,
        token: value::<Option<String>>(row, FederatedIdentities::Token)?
            .map(|stored| {
                let place = RowKey::read::<FederatedIdentities>(row)?;
                opened_text(Purpose::of(FederatedIdentities::Token, &place), stored)
            })
            .transpose()?,
    })
}

/// The columns of `identity` besides its key; the token sealed.
fn fields(identity: &FederatedIdentity) -> OpResult<Fields<FederatedIdentities>> {
    Ok(vec![
        (
            FederatedIdentities::Subject,
            Expr::val(identity.subject.as_str()),
        ),
        (
            FederatedIdentities::Username,
            Expr::val(identity.username.clone()),
        ),
        (
            FederatedIdentities::Token,
            Expr::val(
                identity
                    .token
                    .as_ref()
                    .map(|token| {
                        let place = RowKey::of(&[
                            &uuid(identity.user_id),
                            &identity.identity_provider.as_str(),
                        ]);
                        sealed_text(Purpose::of(FederatedIdentities::Token, &place), token)
                    })
                    .transpose()?,
            ),
        ),
    ])
}

fn of_user(scope: Scope, user: Uuid) -> Condition {
    matching(scope, [(FederatedIdentities::UserId, user)])
}

fn by_provider(condition: Condition) -> SelectStatement {
    select(&COLUMNS)
        .cond_where(condition)
        .order_by_expr(
            byte_order(col(FederatedIdentities::IdentityProvider)),
            Order::Asc,
        )
        .to_owned()
}

fn key(scope: Scope, user: Uuid, provider: &Alias) -> Condition {
    of_user(scope, user).add(col(FederatedIdentities::IdentityProvider).eq(provider.as_str()))
}

#[async_trait]
impl FederatedIdentityRepository for PgTenantTransaction {
    async fn create(&self, identity: FederatedIdentity) -> StorageResult<FederatedIdentity> {
        let scope = self.scope_of(&identity)?;
        self.write(KIND, async move |conn| {
            insert(
                [
                    scope_fields::<FederatedIdentities>(scope),
                    vec![
                        (
                            FederatedIdentities::UserId,
                            Expr::val(uuid(identity.user_id)),
                        ),
                        (
                            FederatedIdentities::IdentityProvider,
                            Expr::val(identity.identity_provider.as_str()),
                        ),
                    ],
                    fields(&identity)?,
                ]
                .concat(),
            )?
            .run(conn)
            .await?;
            Ok(identity)
        })
        .await
    }

    async fn get(
        &self,
        realm: RealmContext,
        user: UserId,
        provider: &Alias,
    ) -> StorageResult<Option<FederatedIdentity>> {
        let scope = self.scope(realm, KIND)?;
        self.find_one(
            KIND,
            select(&COLUMNS)
                .cond_where(key(scope, uuid(user), provider))
                .to_owned(),
            federated_identity,
        )
        .await
    }

    async fn get_by_subject(
        &self,
        realm: RealmContext,
        provider: &Alias,
        subject: &str,
    ) -> StorageResult<Option<FederatedIdentity>> {
        let scope = self.scope(realm, KIND)?;
        let condition = matching::<FederatedIdentities>(scope, [])
            .add(col(FederatedIdentities::IdentityProvider).eq(provider.as_str()))
            .add(col(FederatedIdentities::Subject).eq(subject));
        self.find_one(
            KIND,
            select(&COLUMNS).cond_where(condition).to_owned(),
            federated_identity,
        )
        .await
    }

    async fn list_for_user(
        &self,
        realm: RealmContext,
        user: UserId,
    ) -> StorageResult<Vec<FederatedIdentity>> {
        let scope = self.scope(realm, KIND)?;
        self.find_all(
            KIND,
            by_provider(of_user(scope, uuid(user))),
            federated_identity,
        )
        .await
    }

    async fn list_for_users(
        &self,
        realm: RealmContext,
        users: &BTreeSet<UserId>,
    ) -> StorageResult<BTreeMap<UserId, Vec<FederatedIdentity>>> {
        let scope = self.scope(realm, KIND)?;
        let found = by_provider(among(scope, FederatedIdentities::UserId, users));
        let links = self.find_all(KIND, found, federated_identity).await?;
        Ok(grouped_by(links, |link| link.user_id))
    }

    async fn update(&self, identity: FederatedIdentity) -> StorageResult<FederatedIdentity> {
        let scope = self.scope_of(&identity)?;
        self.write(KIND, async move |conn| {
            let result = update(
                fields(&identity)?,
                key(scope, uuid(identity.user_id), &identity.identity_provider),
            )
            .run(conn)
            .await?;
            touched(&result, || {
                StorageError::not_found(
                    KIND,
                    format!(
                        "{}{COMPOSITE_ID}{}",
                        identity.user_id, identity.identity_provider
                    ),
                )
            })?;
            Ok(identity)
        })
        .await
    }

    async fn delete(
        &self,
        realm: RealmContext,
        user: UserId,
        provider: &Alias,
    ) -> StorageResult<bool> {
        let scope = self.scope(realm, KIND)?;
        self.delete_rows::<FederatedIdentities>(KIND, key(scope, uuid(user), provider))
            .await
    }
}
