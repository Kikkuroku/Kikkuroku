use std::collections::{BTreeMap, BTreeSet};

use async_trait::async_trait;
use kc_model::realm::EmailUsage;
use kc_model::{
    ClientId, Email, EntityKind, GroupId, RealmContext, RoleId, User, UserEmail, UserId,
    UserOrigin, Username,
};
use kc_storage::vocabulary::field;
use kc_storage::{Page, StorageError, StorageResult, UserQuery, UserRepository};
use sqlx::postgres::{PgArguments, PgRow};
use sqlx::query::Query;
use sqlx::types::Json;
use sqlx::{PgConnection, Postgres, Row};
use uuid::Uuid;

use crate::error::OpResult;
use crate::rows::{count, ensure, id, json, limit, offset, optional_id, parsed, uuid};
use crate::tx::{PgTenantTransaction, Scope};

const KIND: EntityKind = EntityKind::User;

macro_rules! select {
    ($($tail:tt)*) => {
        concat!(
            "SELECT u.tenant_id, u.realm_id, u.id, u.username, u.email, u.email_verified, u.first_name, \
                    u.last_name, u.enabled, u.federation_component_id, u.service_account_client_id, \
                    u.attributes, u.required_actions, u.revoked_before, u.created_at \
             FROM users u WHERE u.tenant_id = $1 AND u.realm_id = $2 ",
            $($tail)*
        )
    };
}

/// Filters of [`UserQuery`], binding `$3`..`$12` (see [`bind_query`]).
macro_rules! query_filter {
    () => {
        "AND ($3 OR u.service_account_client_id IS NULL) \
         AND ($4::text IS NULL \
              OR strpos(lower(u.username), lower($4)) > 0 \
              OR (u.email IS NOT NULL AND strpos(lower(u.email), lower($4)) > 0) \
              OR (u.first_name IS NOT NULL AND strpos(lower(u.first_name), lower($4)) > 0) \
              OR (u.last_name IS NOT NULL AND strpos(lower(u.last_name), lower($4)) > 0)) \
         AND ($5::text IS NULL OR CASE WHEN $9 THEN lower(u.username) = lower($5) \
                                       ELSE strpos(lower(u.username), lower($5)) > 0 END) \
         AND ($6::text IS NULL OR (u.email IS NOT NULL AND CASE WHEN $9 THEN lower(u.email) = lower($6) \
                                       ELSE strpos(lower(u.email), lower($6)) > 0 END)) \
         AND ($7::text IS NULL OR (u.first_name IS NOT NULL AND CASE WHEN $9 THEN lower(u.first_name) = lower($7) \
                                       ELSE strpos(lower(u.first_name), lower($7)) > 0 END)) \
         AND ($8::text IS NULL OR (u.last_name IS NOT NULL AND CASE WHEN $9 THEN lower(u.last_name) = lower($8) \
                                       ELSE strpos(lower(u.last_name), lower($8)) > 0 END)) \
         AND ($10::boolean IS NULL OR u.enabled = $10) \
         AND ($11::boolean IS NULL OR (u.email IS NOT NULL AND u.email_verified = $11)) \
         AND u.attributes @> $12 "
    };
}

fn user(row: &PgRow) -> OpResult<User> {
    let email: Option<Email> = row
        .try_get::<Option<String>, _>("email")?
        .map(|email| email.parse())
        .transpose()
        .map_err(|error| sqlx::Error::ColumnDecode {
            index: "email".into(),
            source: Box::new(error),
        })?;
    let verified: bool = row.try_get("email_verified")?;
    let federated = optional_id(row, "federation_component_id")?.map(UserOrigin::Federated);
    let service_account =
        optional_id(row, "service_account_client_id")?.map(UserOrigin::ServiceAccount);
    Ok(User {
        id: id(row, "id")?,
        tenant_id: id(row, "tenant_id")?,
        realm_id: id(row, "realm_id")?,
        username: parsed(row, "username")?,
        email: email.map(|address| UserEmail { address, verified }),
        first_name: row.try_get("first_name")?,
        last_name: row.try_get("last_name")?,
        enabled: row.try_get("enabled")?,
        origin: federated.or(service_account).unwrap_or(UserOrigin::Local),
        attributes: json(row, "attributes")?,
        required_actions: json(row, "required_actions")?,
        revoked_before: row.try_get("revoked_before")?,
        created_at: row.try_get("created_at")?,
    })
}

fn bind_query<'q>(
    query: Query<'q, Postgres, PgArguments>,
    filter: &'q UserQuery,
    attributes: BTreeMap<&'q str, Vec<&'q str>>,
) -> Query<'q, Postgres, PgArguments> {
    query
        .bind(filter.include_service_accounts)
        .bind(filter.search.as_deref())
        .bind(filter.username.as_deref())
        .bind(filter.email.as_deref())
        .bind(filter.first_name.as_deref())
        .bind(filter.last_name.as_deref())
        .bind(filter.exact)
        .bind(filter.enabled)
        .bind(filter.email_verified)
        .bind(Json(attributes))
}

/// The required attribute values grouped by name, for JSON containment.
fn required_attributes(filter: &UserQuery) -> BTreeMap<&str, Vec<&str>> {
    let names: BTreeSet<&str> = filter
        .attributes
        .iter()
        .map(|(name, _)| name.as_str())
        .collect();
    names
        .into_iter()
        .map(|name| {
            let values = filter
                .attributes
                .iter()
                .filter(|(n, _)| n == name)
                .map(|(_, value)| value.as_str());
            (name, values.collect())
        })
        .collect()
}

fn origin_columns(origin: UserOrigin) -> (Option<Uuid>, Option<Uuid>) {
    match origin {
        UserOrigin::Local => (None, None),
        UserOrigin::Federated(component) => (Some(uuid(component)), None),
        UserOrigin::ServiceAccount(client) => (None, Some(uuid(client))),
    }
}

async fn email_key(conn: &mut PgConnection, scope: Scope, user: &User) -> OpResult<Option<String>> {
    let usage: Json<EmailUsage> = sqlx::query_scalar(
        "SELECT settings->'login'->'email' FROM realms WHERE tenant_id = $1 AND id = $2",
    )
    .bind(scope.tenant)
    .bind(scope.realm)
    .fetch_optional(&mut *conn)
    .await?
    .ok_or_else(|| StorageError::invalid_reference(KIND, EntityKind::Realm, user.realm_id))?;
    Ok(user
        .email_address()
        .filter(|_| usage.0.requires_unique_email())
        .map(|email| email.as_str().to_owned()))
}

async fn store(
    conn: &mut PgConnection,
    scope: Scope,
    user: &User,
    statement: &'static str,
) -> OpResult<u64> {
    let email_key = email_key(conn, scope, user).await?;
    let (federation, service_account) = origin_columns(user.origin);
    let result = sqlx::query(statement)
        .bind(scope.tenant)
        .bind(scope.realm)
        .bind(uuid(user.id))
        .bind(user.username.as_str())
        .bind(user.email_address().map(Email::as_str))
        .bind(user.email.as_ref().is_some_and(|email| email.verified))
        .bind(email_key)
        .bind(user.first_name.as_deref())
        .bind(user.last_name.as_deref())
        .bind(user.enabled)
        .bind(federation)
        .bind(service_account)
        .bind(Json(&user.attributes))
        .bind(Json(&user.required_actions))
        .bind(user.revoked_before)
        .bind(user.created_at)
        .execute(&mut *conn)
        .await?;
    Ok(result.rows_affected())
}

async fn require_user(conn: &mut PgConnection, scope: Scope, user: UserId) -> OpResult<()> {
    let exists: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM users WHERE tenant_id = $1 AND realm_id = $2 AND id = $3)",
    )
    .bind(scope.tenant)
    .bind(scope.realm)
    .bind(uuid(user))
    .fetch_one(&mut *conn)
    .await?;
    ensure(exists, || StorageError::not_found(KIND, user))
}

#[async_trait]
impl UserRepository for PgTenantTransaction {
    async fn create(&self, user: User) -> StorageResult<User> {
        let scope = self.scope_of(&user)?;
        self.write(KIND, async move |conn| {
            store(
                conn,
                scope,
                &user,
                "INSERT INTO users (tenant_id, realm_id, id, username, email, email_verified, email_key, first_name, \
                 last_name, enabled, federation_component_id, service_account_client_id, attributes, \
                 required_actions, revoked_before, created_at) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16)",
            )
            .await?;
            Ok(user)
        })
        .await
    }

    async fn get(&self, realm: RealmContext, id: UserId) -> StorageResult<Option<User>> {
        let scope = self.scope(realm, KIND)?;
        self.read(KIND, async |conn| {
            sqlx::query(select!("AND u.id = $3"))
                .bind(scope.tenant)
                .bind(scope.realm)
                .bind(uuid(id))
                .fetch_optional(conn)
                .await?
                .as_ref()
                .map(user)
                .transpose()
        })
        .await
    }

    async fn get_by_username(
        &self,
        realm: RealmContext,
        username: &Username,
    ) -> StorageResult<Option<User>> {
        let scope = self.scope(realm, KIND)?;
        self.read(KIND, async |conn| {
            sqlx::query(select!("AND u.username = $3"))
                .bind(scope.tenant)
                .bind(scope.realm)
                .bind(username.as_str())
                .fetch_optional(conn)
                .await?
                .as_ref()
                .map(user)
                .transpose()
        })
        .await
    }

    async fn get_by_email(
        &self,
        realm: RealmContext,
        email: &Email,
    ) -> StorageResult<Option<User>> {
        let scope = self.scope(realm, KIND)?;
        self.read(KIND, async |conn| {
            let rows = sqlx::query(select!("AND u.email = $3 LIMIT 2"))
                .bind(scope.tenant)
                .bind(scope.realm)
                .bind(email.as_str())
                .fetch_all(conn)
                .await?;
            ensure(rows.len() < 2, || {
                StorageError::duplicate(KIND, field::EMAIL, email)
            })?;
            rows.first().map(user).transpose()
        })
        .await
    }

    async fn get_service_account(
        &self,
        realm: RealmContext,
        client: ClientId,
    ) -> StorageResult<Option<User>> {
        let scope = self.scope(realm, KIND)?;
        self.read(KIND, async |conn| {
            sqlx::query(select!("AND u.service_account_client_id = $3"))
                .bind(scope.tenant)
                .bind(scope.realm)
                .bind(uuid(client))
                .fetch_optional(conn)
                .await?
                .as_ref()
                .map(user)
                .transpose()
        })
        .await
    }

    async fn search(
        &self,
        realm: RealmContext,
        query: &UserQuery,
        page: Page,
    ) -> StorageResult<Vec<User>> {
        let scope = self.scope(realm, KIND)?;
        self.read(KIND, async |conn| {
            bind_query(
                sqlx::query(select!(
                    query_filter!(),
                    r#"ORDER BY u.username COLLATE "C" LIMIT $13 OFFSET $14"#
                ))
                .bind(scope.tenant)
                .bind(scope.realm),
                query,
                required_attributes(query),
            )
            .bind(limit(page))
            .bind(offset(page))
            .fetch_all(conn)
            .await?
            .iter()
            .map(user)
            .collect()
        })
        .await
    }

    async fn count(&self, realm: RealmContext, query: &UserQuery) -> StorageResult<u64> {
        let scope = self.scope(realm, KIND)?;
        self.read(KIND, async |conn| {
            let row = bind_query(
                sqlx::query(concat!(
                    "SELECT count(*) FROM users u WHERE u.tenant_id = $1 AND u.realm_id = $2 ",
                    query_filter!()
                ))
                .bind(scope.tenant)
                .bind(scope.realm),
                query,
                required_attributes(query),
            )
            .fetch_one(conn)
            .await?;
            count(&row)
        })
        .await
    }

    async fn update(&self, user: User) -> StorageResult<User> {
        let scope = self.scope_of(&user)?;
        self.write(KIND, async move |conn| {
            let updated = store(
                conn,
                scope,
                &user,
                "UPDATE users SET username = $4, email = $5, email_verified = $6, email_key = $7, first_name = $8, \
                 last_name = $9, enabled = $10, federation_component_id = $11, service_account_client_id = $12, \
                 attributes = $13, required_actions = $14, revoked_before = $15, created_at = $16 \
                 WHERE tenant_id = $1 AND realm_id = $2 AND id = $3",
            )
            .await?;
            ensure(updated > 0, || StorageError::not_found(KIND, user.id))?;
            Ok(user)
        })
        .await
    }

    async fn delete(&self, realm: RealmContext, id: UserId) -> StorageResult<bool> {
        let scope = self.scope(realm, KIND)?;
        self.remove(KIND, async |conn| {
            let result =
                sqlx::query("DELETE FROM users WHERE tenant_id = $1 AND realm_id = $2 AND id = $3")
                    .bind(scope.tenant)
                    .bind(scope.realm)
                    .bind(uuid(id))
                    .execute(conn)
                    .await?;
            Ok(result.rows_affected() > 0)
        })
        .await
    }

    async fn grant_role(
        &self,
        realm: RealmContext,
        user: UserId,
        role: RoleId,
    ) -> StorageResult<()> {
        let scope = self.scope(realm, KIND)?;
        self.write(KIND, async |conn| {
            require_user(conn, scope, user).await?;
            sqlx::query(
                "INSERT INTO user_role_mappings (tenant_id, realm_id, user_id, role_id) VALUES ($1, $2, $3, $4) \
                 ON CONFLICT DO NOTHING",
            )
            .bind(scope.tenant)
            .bind(scope.realm)
            .bind(uuid(user))
            .bind(uuid(role))
            .execute(&mut *conn)
            .await?;
            Ok(())
        })
        .await
    }

    async fn revoke_role(
        &self,
        realm: RealmContext,
        user: UserId,
        role: RoleId,
    ) -> StorageResult<bool> {
        let scope = self.scope(realm, KIND)?;
        self.write(KIND, async |conn| {
            let result = sqlx::query(
                "DELETE FROM user_role_mappings WHERE tenant_id = $1 AND realm_id = $2 AND user_id = $3 AND role_id = $4",
            )
            .bind(scope.tenant)
            .bind(scope.realm)
            .bind(uuid(user))
            .bind(uuid(role))
            .execute(conn)
            .await?;
            Ok(result.rows_affected() > 0)
        })
        .await
    }

    async fn role_mappings(
        &self,
        realm: RealmContext,
        user: UserId,
    ) -> StorageResult<BTreeSet<RoleId>> {
        let scope = self.scope(realm, KIND)?;
        self.read(KIND, async |conn| {
            let roles: Vec<Uuid> = sqlx::query_scalar(
                "SELECT role_id FROM user_role_mappings WHERE tenant_id = $1 AND realm_id = $2 AND user_id = $3",
            )
            .bind(scope.tenant)
            .bind(scope.realm)
            .bind(uuid(user))
            .fetch_all(conn)
            .await?;
            Ok(roles.into_iter().map(RoleId::from).collect())
        })
        .await
    }

    async fn users_with_role(
        &self,
        realm: RealmContext,
        role: RoleId,
        page: Page,
    ) -> StorageResult<Vec<User>> {
        let scope = self.scope(realm, KIND)?;
        self.read(KIND, async |conn| {
            sqlx::query(select!(
                r#"AND EXISTS (SELECT 1 FROM user_role_mappings m
                               WHERE m.tenant_id = u.tenant_id AND m.realm_id = u.realm_id
                                 AND m.user_id = u.id AND m.role_id = $3)
                   ORDER BY u.username COLLATE "C" LIMIT $4 OFFSET $5"#
            ))
            .bind(scope.tenant)
            .bind(scope.realm)
            .bind(uuid(role))
            .bind(limit(page))
            .bind(offset(page))
            .fetch_all(conn)
            .await?
            .iter()
            .map(user)
            .collect()
        })
        .await
    }

    async fn join_group(
        &self,
        realm: RealmContext,
        user: UserId,
        group: GroupId,
    ) -> StorageResult<()> {
        let scope = self.scope(realm, KIND)?;
        self.write(KIND, async |conn| {
            require_user(conn, scope, user).await?;
            sqlx::query(
                "INSERT INTO user_group_memberships (tenant_id, realm_id, user_id, group_id) \
                 VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING",
            )
            .bind(scope.tenant)
            .bind(scope.realm)
            .bind(uuid(user))
            .bind(uuid(group))
            .execute(&mut *conn)
            .await?;
            Ok(())
        })
        .await
    }

    async fn leave_group(
        &self,
        realm: RealmContext,
        user: UserId,
        group: GroupId,
    ) -> StorageResult<bool> {
        let scope = self.scope(realm, KIND)?;
        self.write(KIND, async |conn| {
            let result = sqlx::query(
                "DELETE FROM user_group_memberships \
                 WHERE tenant_id = $1 AND realm_id = $2 AND user_id = $3 AND group_id = $4",
            )
            .bind(scope.tenant)
            .bind(scope.realm)
            .bind(uuid(user))
            .bind(uuid(group))
            .execute(conn)
            .await?;
            Ok(result.rows_affected() > 0)
        })
        .await
    }

    async fn group_memberships(
        &self,
        realm: RealmContext,
        user: UserId,
    ) -> StorageResult<BTreeSet<GroupId>> {
        let scope = self.scope(realm, KIND)?;
        self.read(KIND, async |conn| {
            let groups: Vec<Uuid> = sqlx::query_scalar(
                "SELECT group_id FROM user_group_memberships WHERE tenant_id = $1 AND realm_id = $2 AND user_id = $3",
            )
            .bind(scope.tenant)
            .bind(scope.realm)
            .bind(uuid(user))
            .fetch_all(conn)
            .await?;
            Ok(groups.into_iter().map(GroupId::from).collect())
        })
        .await
    }

    async fn group_members(
        &self,
        realm: RealmContext,
        group: GroupId,
        page: Page,
    ) -> StorageResult<Vec<User>> {
        let scope = self.scope(realm, KIND)?;
        self.read(KIND, async |conn| {
            sqlx::query(select!(
                r#"AND EXISTS (SELECT 1 FROM user_group_memberships m
                               WHERE m.tenant_id = u.tenant_id AND m.realm_id = u.realm_id
                                 AND m.user_id = u.id AND m.group_id = $3)
                   ORDER BY u.username COLLATE "C" LIMIT $4 OFFSET $5"#
            ))
            .bind(scope.tenant)
            .bind(scope.realm)
            .bind(uuid(group))
            .bind(limit(page))
            .bind(offset(page))
            .fetch_all(conn)
            .await?
            .iter()
            .map(user)
            .collect()
        })
        .await
    }
}
