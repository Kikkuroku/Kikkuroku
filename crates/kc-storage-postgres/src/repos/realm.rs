use async_trait::async_trait;
use kc_model::realm::{
    BruteForceProtection, CredentialPolicies, EventSettings, FlowBindings, Localization,
    LoginSettings, OAuthPolicies, RealmDefaults, SecurityHeaders, SessionSettings, SmtpSettings,
    TlsRequirement, TokenSettings, UserProfileConfig,
};
use kc_model::{EntityKind, Realm, RealmContext, RealmName};
use kc_storage::{RealmRepository, StorageError, StorageResult};
use serde::{Deserialize, Serialize};
use sqlx::postgres::{PgArguments, PgRow};
use sqlx::query::Query;
use sqlx::types::Json;
use sqlx::{PgConnection, Postgres, Row};

use crate::error::OpResult;
use crate::rows::{id, json, optional_id, parsed, touched, uuid};
use crate::tx::PgTenantTransaction;

const KIND: EntityKind = EntityKind::Realm;

macro_rules! select {
    ($tail:literal) => {
        concat!(
            "SELECT r.tenant_id, r.id, r.name, r.display_name, r.enabled, r.organizations_enabled, r.settings, \
                    r.default_role_id, r.browser_flow, r.registration_flow, r.reset_credentials_flow, \
                    r.client_authentication_flow, r.first_broker_login_flow, \
                    COALESCE((SELECT jsonb_agg(d.group_id) FROM realm_default_groups d \
                              WHERE d.tenant_id = r.tenant_id AND d.realm_id = r.id), '[]') AS default_groups, \
                    COALESCE((SELECT jsonb_object_agg(d.scope_id, d.binding) FROM realm_default_client_scopes d \
                              WHERE d.tenant_id = r.tenant_id AND d.realm_id = r.id), '{}') AS default_scopes \
             FROM realms r WHERE r.tenant_id = $1 ",
            $tail
        )
    };
}

#[derive(Serialize, Deserialize)]
struct Settings {
    tls: TlsRequirement,
    login: LoginSettings,
    sessions: SessionSettings,
    tokens: TokenSettings,
    credentials: CredentialPolicies,
    brute_force: BruteForceProtection,
    oauth: OAuthPolicies,
    email: Option<SmtpSettings>,
    localization: Option<Localization>,
    events: EventSettings,
    headers: SecurityHeaders,
    user_profile: UserProfileConfig,
}

impl From<&Realm> for Settings {
    fn from(realm: &Realm) -> Self {
        Self {
            tls: realm.tls,
            login: realm.login.clone(),
            sessions: realm.sessions.clone(),
            tokens: realm.tokens.clone(),
            credentials: realm.credentials.clone(),
            brute_force: realm.brute_force.clone(),
            oauth: realm.oauth.clone(),
            email: realm.email.clone(),
            localization: realm.localization.clone(),
            events: realm.events.clone(),
            headers: realm.headers.clone(),
            user_profile: realm.user_profile.clone(),
        }
    }
}

fn realm(row: &PgRow) -> OpResult<Realm> {
    let settings: Settings = json(row, "settings")?;
    Ok(Realm {
        id: id(row, "id")?,
        tenant_id: id(row, "tenant_id")?,
        name: parsed(row, "name")?,
        display_name: row.try_get("display_name")?,
        enabled: row.try_get("enabled")?,
        tls: settings.tls,
        login: settings.login,
        sessions: settings.sessions,
        tokens: settings.tokens,
        credentials: settings.credentials,
        brute_force: settings.brute_force,
        oauth: settings.oauth,
        email: settings.email,
        localization: settings.localization,
        events: settings.events,
        headers: settings.headers,
        user_profile: settings.user_profile,
        flows: FlowBindings {
            browser: optional_id(row, "browser_flow")?,
            registration: optional_id(row, "registration_flow")?,
            reset_credentials: optional_id(row, "reset_credentials_flow")?,
            client_authentication: optional_id(row, "client_authentication_flow")?,
            first_broker_login: optional_id(row, "first_broker_login_flow")?,
        },
        defaults: RealmDefaults {
            role_id: optional_id(row, "default_role_id")?,
            group_ids: json(row, "default_groups")?,
            client_scopes: json(row, "default_scopes")?,
        },
        organizations_enabled: row.try_get("organizations_enabled")?,
    })
}

/// Binds `$1`..`$13` in the column order of `realms`.
fn bind_realm<'q>(
    query: Query<'q, Postgres, PgArguments>,
    realm: &'q Realm,
) -> Query<'q, Postgres, PgArguments> {
    query
        .bind(uuid(realm.tenant_id))
        .bind(uuid(realm.id))
        .bind(realm.name.as_str())
        .bind(realm.display_name.as_deref())
        .bind(realm.enabled)
        .bind(realm.organizations_enabled)
        .bind(Json(Settings::from(realm)))
        .bind(realm.defaults.role_id.map(uuid))
        .bind(realm.flows.browser.map(uuid))
        .bind(realm.flows.registration.map(uuid))
        .bind(realm.flows.reset_credentials.map(uuid))
        .bind(realm.flows.client_authentication.map(uuid))
        .bind(realm.flows.first_broker_login.map(uuid))
}

async fn replace_defaults(conn: &mut PgConnection, realm: &Realm) -> OpResult<()> {
    let (tenant, id) = (uuid(realm.tenant_id), uuid(realm.id));
    sqlx::query("DELETE FROM realm_default_groups WHERE tenant_id = $1 AND realm_id = $2")
        .bind(tenant)
        .bind(id)
        .execute(&mut *conn)
        .await?;
    sqlx::query(
        "INSERT INTO realm_default_groups (tenant_id, realm_id, group_id) \
         SELECT $1, $2, value::uuid FROM jsonb_array_elements_text($3)",
    )
    .bind(tenant)
    .bind(id)
    .bind(Json(&realm.defaults.group_ids))
    .execute(&mut *conn)
    .await?;
    sqlx::query("DELETE FROM realm_default_client_scopes WHERE tenant_id = $1 AND realm_id = $2")
        .bind(tenant)
        .bind(id)
        .execute(&mut *conn)
        .await?;
    sqlx::query(
        "INSERT INTO realm_default_client_scopes (tenant_id, realm_id, scope_id, binding) \
         SELECT $1, $2, key::uuid, value FROM jsonb_each($3)",
    )
    .bind(tenant)
    .bind(id)
    .bind(Json(&realm.defaults.client_scopes))
    .execute(&mut *conn)
    .await?;
    Ok(())
}

#[async_trait]
impl RealmRepository for PgTenantTransaction {
    async fn create(&self, realm: Realm) -> StorageResult<Realm> {
        self.owns(realm.tenant_id, KIND)?;
        self.write(KIND, async move |conn| {
            bind_realm(
                sqlx::query(
                    "INSERT INTO realms (tenant_id, id, name, display_name, enabled, organizations_enabled, \
                     settings, default_role_id, browser_flow, registration_flow, reset_credentials_flow, \
                     client_authentication_flow, first_broker_login_flow) \
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)",
                ),
                &realm,
            )
            .execute(&mut *conn)
            .await?;
            replace_defaults(conn, &realm).await?;
            Ok(realm)
        })
        .await
    }

    async fn get(&self, realm: RealmContext) -> StorageResult<Option<Realm>> {
        let scope = self.scope(realm, KIND)?;
        self.read(KIND, async |conn| {
            sqlx::query(select!("AND r.id = $2"))
                .bind(scope.tenant)
                .bind(scope.realm)
                .fetch_optional(conn)
                .await?
                .as_ref()
                .map(self::realm)
                .transpose()
        })
        .await
    }

    async fn get_by_name(&self, name: &RealmName) -> StorageResult<Option<Realm>> {
        self.read(KIND, async |conn| {
            sqlx::query(select!("AND r.name = $2"))
                .bind(self.tenant_uuid())
                .bind(name.as_str())
                .fetch_optional(conn)
                .await?
                .as_ref()
                .map(realm)
                .transpose()
        })
        .await
    }

    async fn list(&self) -> StorageResult<Vec<Realm>> {
        self.read(KIND, async |conn| {
            sqlx::query(select!(r#"ORDER BY r.name COLLATE "C""#))
                .bind(self.tenant_uuid())
                .fetch_all(conn)
                .await?
                .iter()
                .map(realm)
                .collect()
        })
        .await
    }

    async fn update(&self, realm: Realm) -> StorageResult<Realm> {
        self.owns(realm.tenant_id, KIND)?;
        self.write(KIND, async move |conn| {
            let result = bind_realm(
                sqlx::query(
                    "UPDATE realms SET name = $3, display_name = $4, enabled = $5, organizations_enabled = $6, \
                     settings = $7, default_role_id = $8, browser_flow = $9, registration_flow = $10, \
                     reset_credentials_flow = $11, client_authentication_flow = $12, \
                     first_broker_login_flow = $13 \
                     WHERE tenant_id = $1 AND id = $2",
                ),
                &realm,
            )
            .execute(&mut *conn)
            .await?;
            touched(&result, || StorageError::not_found(KIND, realm.id))?;
            replace_defaults(conn, &realm).await?;
            Ok(realm)
        })
        .await
    }

    async fn delete(&self, realm: RealmContext) -> StorageResult<bool> {
        let scope = self.scope(realm, KIND)?;
        self.remove(KIND, async |conn| {
            let result = sqlx::query("DELETE FROM realms WHERE tenant_id = $1 AND id = $2")
                .bind(scope.tenant)
                .bind(scope.realm)
                .execute(conn)
                .await?;
            Ok(result.rows_affected() > 0)
        })
        .await
    }
}
