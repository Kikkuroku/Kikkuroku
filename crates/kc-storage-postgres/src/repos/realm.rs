use async_trait::async_trait;
use kc_model::realm::{
    AccountSettings, AdminSettings, BruteForceProtection, ClientPolicies, CredentialPolicies,
    EmailUsage, EventSettings, FlowBindings, Localization, LoginSettings, OAuthPolicies,
    RealmDefaults, RegistrationPolicies, SecurityHeaders, SessionSettings, SmtpSettings,
    SubgroupAttributes, ThemeSettings, TlsRequirement, TokenSettings, UserProfileConfig,
};
use kc_model::{AcrLevels, EntityKind, Realm, RealmContext, RealmName, Secret};
use kc_storage::{RealmRepository, StorageError, StorageResult};
use sea_query::{Condition, Expr, ExprTrait, Iden, Order, SelectStatement};
use serde::{Deserialize, Serialize};
use sqlx::PgConnection;
use sqlx::postgres::PgRow;

use crate::error::OpResult;
use crate::rows::{id, json, optional_id, parsed, secret_json, touched, uuid, value};
use crate::schema::{RealmDefaultClientScopes, RealmDefaultGroups, Realms};
use crate::sealing::{JsonColumn, RowKey, SecretColumn};
use crate::sql::{
    Fields, Run, byte_order, col, id_rows, insert, json_rows, map_of, replace_realm_relation,
    scope_fields, scoped, secret_json as secret_to_json, select, set_of, tenant_wide, update,
};
use crate::tx::{PgTenantTransaction, Scope};

const KIND: EntityKind = EntityKind::Realm;

pub(super) fn secret_columns() -> Vec<Box<dyn SecretColumn>> {
    vec![Box::new(JsonColumn::<_, Settings>::new(Realms::Settings))]
}

const COLUMNS: [Realms; 13] = [
    Realms::TenantId,
    Realms::Id,
    Realms::Name,
    Realms::DisplayName,
    Realms::Enabled,
    Realms::OrganizationsEnabled,
    Realms::Settings,
    Realms::DefaultRoleId,
    Realms::BrowserFlow,
    Realms::RegistrationFlow,
    Realms::ResetCredentialsFlow,
    Realms::ClientAuthenticationFlow,
    Realms::FirstBrokerLoginFlow,
];

#[derive(Debug, Clone, Copy, Iden)]
enum Computed {
    DefaultGroups,
    DefaultScopes,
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
    acr_levels: AcrLevels,
    #[serde(default)]
    subgroup_attributes: SubgroupAttributes,
    #[serde(default)]
    account: AccountSettings,
    #[serde(default)]
    admin: AdminSettings,
    #[serde(default)]
    client_registration: RegistrationPolicies,
    #[serde(default)]
    client_policies: ClientPolicies,
    #[serde(default)]
    theme: ThemeSettings,
    #[serde(default)]
    identifier_secret: Option<Secret>,
}

/// The part of [`Settings`] other repositories read.
#[derive(Deserialize)]
struct Login {
    login: LoginSettings,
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
            acr_levels: realm.acr_levels.clone(),
            subgroup_attributes: realm.subgroup_attributes,
            account: realm.account.clone(),
            admin: realm.admin.clone(),
            client_registration: realm.client_registration.clone(),
            client_policies: realm.client_policies.clone(),
            theme: realm.theme.clone(),
            identifier_secret: realm.identifier_secret.clone(),
        }
    }
}

fn realm(row: &PgRow) -> OpResult<Realm> {
    let settings: Settings = secret_json(row, Realms::Settings)?;
    Ok(Realm {
        id: id(row, Realms::Id)?,
        tenant_id: id(row, Realms::TenantId)?,
        name: parsed(row, Realms::Name)?,
        display_name: value(row, Realms::DisplayName)?,
        enabled: value(row, Realms::Enabled)?,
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
        acr_levels: settings.acr_levels,
        subgroup_attributes: settings.subgroup_attributes,
        account: settings.account,
        admin: settings.admin,
        client_registration: settings.client_registration,
        client_policies: settings.client_policies,
        theme: settings.theme,
        identifier_secret: settings.identifier_secret,
        flows: FlowBindings {
            browser: optional_id(row, Realms::BrowserFlow)?,
            registration: optional_id(row, Realms::RegistrationFlow)?,
            reset_credentials: optional_id(row, Realms::ResetCredentialsFlow)?,
            client_authentication: optional_id(row, Realms::ClientAuthenticationFlow)?,
            first_broker_login: optional_id(row, Realms::FirstBrokerLoginFlow)?,
        },
        defaults: RealmDefaults {
            role_id: optional_id(row, Realms::DefaultRoleId)?,
            group_ids: json(row, Computed::DefaultGroups)?,
            client_scopes: json(row, Computed::DefaultScopes)?,
        },
        organizations_enabled: value(row, Realms::OrganizationsEnabled)?,
    })
}

fn fields(realm: &Realm) -> OpResult<Fields<Realms>> {
    Ok(vec![
        (Realms::Name, Expr::val(realm.name.as_str())),
        (Realms::DisplayName, Expr::val(realm.display_name.clone())),
        (Realms::Enabled, Expr::val(realm.enabled)),
        (
            Realms::OrganizationsEnabled,
            Expr::val(realm.organizations_enabled),
        ),
        (
            Realms::Settings,
            Expr::val(secret_to_json(
                Realms::Settings,
                &RowKey::of(&[&uuid(realm.id)]),
                &Settings::from(realm),
            )?),
        ),
        (
            Realms::DefaultRoleId,
            Expr::val(realm.defaults.role_id.map(uuid)),
        ),
        (
            Realms::BrowserFlow,
            Expr::val(realm.flows.browser.map(uuid)),
        ),
        (
            Realms::RegistrationFlow,
            Expr::val(realm.flows.registration.map(uuid)),
        ),
        (
            Realms::ResetCredentialsFlow,
            Expr::val(realm.flows.reset_credentials.map(uuid)),
        ),
        (
            Realms::ClientAuthenticationFlow,
            Expr::val(realm.flows.client_authentication.map(uuid)),
        ),
        (
            Realms::FirstBrokerLoginFlow,
            Expr::val(realm.flows.first_broker_login.map(uuid)),
        ),
    ])
}

fn query(condition: Condition) -> SelectStatement {
    select(&COLUMNS)
        .expr_as(
            set_of::<RealmDefaultGroups, Realms>(
                RealmDefaultGroups::GroupId,
                RealmDefaultGroups::RealmId,
            ),
            Computed::DefaultGroups,
        )
        .expr_as(
            map_of::<RealmDefaultClientScopes, Realms>(
                RealmDefaultClientScopes::ScopeId,
                col(RealmDefaultClientScopes::Binding),
                RealmDefaultClientScopes::RealmId,
            ),
            Computed::DefaultScopes,
        )
        .cond_where(condition)
        .to_owned()
}

async fn replace_defaults(conn: &mut PgConnection, scope: Scope, realm: &Realm) -> OpResult<()> {
    replace_realm_relation::<RealmDefaultGroups>(
        &mut *conn,
        scope,
        &[RealmDefaultGroups::GroupId],
        id_rows(&realm.defaults.group_ids),
    )
    .await?;
    replace_realm_relation::<RealmDefaultClientScopes>(
        conn,
        scope,
        &[
            RealmDefaultClientScopes::ScopeId,
            RealmDefaultClientScopes::Binding,
        ],
        json_rows(&realm.defaults.client_scopes)?,
    )
    .await
}

/// The e-mail rules of the scope's realm, `None` if the realm does not exist.
pub(crate) async fn email_usage(
    conn: &mut PgConnection,
    scope: Scope,
) -> OpResult<Option<EmailUsage>> {
    select(&[Realms::Settings])
        .cond_where(scoped::<Realms>(scope))
        .fetch_optional(conn)
        .await?
        .map(|row| json::<Login>(&row, Realms::Settings).map(|settings| settings.login.email))
        .transpose()
}

#[async_trait]
impl RealmRepository for PgTenantTransaction {
    async fn create(&self, realm: Realm) -> StorageResult<Realm> {
        let scope = self.scope_of(&realm)?;
        let realm = Box::new(realm);
        self.write(KIND, async move |conn| {
            insert([scope_fields::<Realms>(scope), fields(&realm)?].concat())?
                .run(&mut *conn)
                .await?;
            replace_defaults(conn, scope, &realm).await?;
            Ok(*realm)
        })
        .await
    }

    async fn get(&self, realm: RealmContext) -> StorageResult<Option<Realm>> {
        let scope = self.scope(realm, KIND)?;
        self.find_one(KIND, query(scoped::<Realms>(scope)), self::realm)
            .await
    }

    async fn get_by_name(&self, name: &RealmName) -> StorageResult<Option<Realm>> {
        let condition =
            tenant_wide::<Realms>(self.tenant_uuid()).add(col(Realms::Name).eq(name.as_str()));
        self.find_one(KIND, query(condition), realm).await
    }

    async fn list(&self) -> StorageResult<Vec<Realm>> {
        self.find_all(
            KIND,
            query(tenant_wide::<Realms>(self.tenant_uuid()))
                .order_by_expr(byte_order(col(Realms::Name)), Order::Asc)
                .to_owned(),
            realm,
        )
        .await
    }

    async fn update(&self, realm: Realm) -> StorageResult<Realm> {
        let scope = self.scope_of(&realm)?;
        let realm = Box::new(realm);
        self.write(KIND, async move |conn| {
            let result = update(fields(&realm)?, scoped::<Realms>(scope))
                .run(&mut *conn)
                .await?;
            touched(&result, || StorageError::not_found(KIND, realm.id))?;
            replace_defaults(conn, scope, &realm).await?;
            Ok(*realm)
        })
        .await
    }

    async fn delete(&self, realm: RealmContext) -> StorageResult<bool> {
        let scope = self.scope(realm, KIND)?;
        self.delete_rows::<Realms>(KIND, scoped::<Realms>(scope))
            .await
    }
}
