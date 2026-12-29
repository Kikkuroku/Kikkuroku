use std::collections::{BTreeMap, BTreeSet};

use async_trait::async_trait;
use kc_model::{Credential, CredentialData, CredentialId, EntityKind, RealmContext, UserId};
use kc_storage::{CredentialRepository, StorageError, StorageResult, grouped_by};
use sea_query::{Condition, Expr, ExprTrait};
use sqlx::postgres::PgRow;
use uuid::Uuid;

use crate::error::OpResult;
use crate::rows::{
    ensure, id, instant, next_version, secret_json, signed, touched, unsigned, uuid, value,
};
use crate::schema::Credentials;
use crate::sealing::{JsonColumn, RowKey, SecretColumn};
use crate::sql::{
    Fields, Run, among, at, by_id, col, insert, json as to_json, matching, scope_fields, scoped,
    secret_json as secret_to_json, select, update,
};
use crate::tx::PgTenantTransaction;
use crate::vocabulary::message;

const KIND: EntityKind = EntityKind::Credential;

pub(super) fn secret_columns() -> Vec<Box<dyn SecretColumn>> {
    vec![Box::new(JsonColumn::<_, CredentialData>::new(
        Credentials::Data,
    ))]
}

const COLUMNS: [Credentials; 8] = [
    Credentials::TenantId,
    Credentials::RealmId,
    Credentials::Id,
    Credentials::UserId,
    Credentials::Label,
    Credentials::Data,
    Credentials::CreatedAt,
    Credentials::Version,
];

fn credential(row: &PgRow) -> OpResult<Credential> {
    Ok(Credential {
        id: id(row, Credentials::Id)?,
        tenant_id: id(row, Credentials::TenantId)?,
        realm_id: id(row, Credentials::RealmId)?,
        user_id: id(row, Credentials::UserId)?,
        label: value(row, Credentials::Label)?,
        data: secret_json(row, Credentials::Data)?,
        created_at: instant(row, Credentials::CreatedAt)?,
        version: unsigned(row, Credentials::Version)?,
    })
}

fn fields(credential: &Credential) -> OpResult<Fields<Credentials>> {
    Ok(vec![
        (Credentials::Kind, Expr::val(to_json(&credential.kind())?)),
        (
            Credentials::WebauthnId,
            Expr::val(credential.webauthn_id().map(str::to_owned)),
        ),
        (Credentials::Label, Expr::val(credential.label.clone())),
        (
            Credentials::Data,
            Expr::val(secret_to_json(
                Credentials::Data,
                &RowKey::of(&[&uuid(credential.id)]),
                &credential.data,
            )?),
        ),
    ])
}

impl PgTenantTransaction {
    /// The credentials `condition` finds, by kind, then creation time.
    async fn sorted(&self, condition: Condition) -> StorageResult<Vec<Credential>> {
        let credentials = self
            .find_all(
                KIND,
                select(&COLUMNS).cond_where(condition).to_owned(),
                credential,
            )
            .await?;
        Ok(credentials
            .into_iter()
            .map(|credential| {
                (
                    (credential.kind(), credential.created_at, credential.id),
                    credential,
                )
            })
            .collect::<BTreeMap<_, _>>()
            .into_values()
            .collect())
    }
}

#[async_trait]
impl CredentialRepository for PgTenantTransaction {
    async fn create(&self, credential: Credential) -> StorageResult<Credential> {
        let scope = self.scope_of(&credential)?;
        self.write(KIND, async move |conn| {
            insert(
                [
                    scope_fields::<Credentials>(scope),
                    vec![
                        (Credentials::Id, Expr::val(uuid(credential.id))),
                        (Credentials::UserId, Expr::val(uuid(credential.user_id))),
                        (Credentials::CreatedAt, at(credential.created_at)),
                        (Credentials::Version, Expr::val(signed(credential.version)?)),
                    ],
                    fields(&credential)?,
                ]
                .concat(),
            )?
            .run(conn)
            .await?;
            Ok(credential)
        })
        .await
    }

    async fn get(
        &self,
        realm: RealmContext,
        id: CredentialId,
    ) -> StorageResult<Option<Credential>> {
        let scope = self.scope(realm, KIND)?;
        self.find_one(
            KIND,
            select(&COLUMNS)
                .cond_where(by_id::<Credentials>(scope, uuid(id)))
                .to_owned(),
            credential,
        )
        .await
    }

    async fn find_webauthn(
        &self,
        realm: RealmContext,
        credential_id: &str,
    ) -> StorageResult<Option<Credential>> {
        let scope = self.scope(realm, KIND)?;
        self.find_one(
            KIND,
            select(&COLUMNS)
                .cond_where(
                    scoped::<Credentials>(scope)
                        .add(col(Credentials::WebauthnId).eq(credential_id)),
                )
                .to_owned(),
            credential,
        )
        .await
    }

    async fn list_for_user(
        &self,
        realm: RealmContext,
        user: UserId,
    ) -> StorageResult<Vec<Credential>> {
        let scope = self.scope(realm, KIND)?;
        self.sorted(matching(scope, [(Credentials::UserId, uuid(user))]))
            .await
    }

    async fn list_for_users(
        &self,
        realm: RealmContext,
        users: &BTreeSet<UserId>,
    ) -> StorageResult<BTreeMap<UserId, Vec<Credential>>> {
        let scope = self.scope(realm, KIND)?;
        let credentials = self
            .sorted(among(scope, Credentials::UserId, users))
            .await?;
        Ok(grouped_by(credentials, |credential| credential.user_id))
    }

    async fn update(&self, credential: Credential) -> StorageResult<Credential> {
        let scope = self.scope_of(&credential)?;
        self.write(KIND, async move |conn| {
            let target = by_id::<Credentials>(scope, uuid(credential.id));
            let stored = select(&[Credentials::UserId, Credentials::Version])
                .cond_where(target.clone())
                .to_owned()
                .fetch_optional(&mut *conn)
                .await?
                .ok_or_else(|| StorageError::not_found(KIND, credential.id))?;
            ensure(
                id::<Uuid>(&stored, Credentials::UserId)? == uuid(credential.user_id),
                || StorageError::constraint(KIND, message::CREDENTIAL_USER_IMMUTABLE),
            )?;
            let expected = signed(credential.version)?;
            let stale = || StorageError::stale_version(KIND, credential.id);
            ensure(
                value::<i64>(&stored, Credentials::Version)? == expected,
                stale,
            )?;
            let result = update(
                [
                    fields(&credential)?,
                    vec![(
                        Credentials::Version,
                        Expr::val(signed(next_version(credential.version))?),
                    )],
                ]
                .concat(),
                target.add(col(Credentials::Version).eq(expected)),
            )
            .run(conn)
            .await?;
            touched(&result, stale)?;
            Ok(Credential {
                version: next_version(credential.version),
                ..credential
            })
        })
        .await
    }

    async fn delete(&self, realm: RealmContext, id: CredentialId) -> StorageResult<bool> {
        let scope = self.scope(realm, KIND)?;
        self.delete_rows::<Credentials>(KIND, by_id::<Credentials>(scope, uuid(id)))
            .await
    }
}
