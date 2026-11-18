use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU32;

use chrono::{Duration, TimeZone, Utc};
use kc_model::Quota;
use kc_model::authz::{
    AdminPermission, DecisionStrategy, Grant, Policy, PolicyRule, Targets, UserAccess,
};
use kc_model::realm::RealmDefaults;
use kc_model::resource_server::{
    Protects, Resource, ResourcePermission, ResourceScope, ResourceSelection, ServerContext,
};
use kc_model::vocabulary::{flow, scope};
use kc_model::{
    AdminActor, AdminEvent, AdminOperation, AdminPermissionId, AdminResource, AuthenticationFlow,
    AuthenticationFlowId, AuthenticationSession, AuthenticationSessionId, AuthorizationRequest,
    Client, ClientId, ClientInitialAccess, ClientInitialAccessId, ClientScope, ClientScopeId,
    ClientSession, Component, ComponentId, Credential, CredentialData, CredentialId,
    CustomComponent, Event, EventId, EventKind, ExtensionModule, ExtensionSettings,
    FederatedIdentity, FederationLink, FlowKind, Group, GroupId, IdentityProvider,
    IdentityProviderId, IdentityProviderLink, IdentityProviderMapper, IdentityProviderMapperId,
    IdpClaimToAttribute, IdpMapping, ImageOwner, ImageType, KeyAlgorithm, KeyMaterial,
    LocalizedTexts, LoginEvent, LoginFailures, MembershipType, ModuleHash, OidcProviderConfig,
    Organization, OrganizationDomain, OrganizationId, OrganizationInvitation,
    OrganizationInvitationId, OutgoingEmail, OutgoingEmailId, OutgoingEvent, OutgoingEventId,
    PolicyId, ProviderClientAuthentication, Realm, RealmExtension, RealmExtensionId, RealmId,
    RealmKey, RealmKeyId, RequiredAction, RequiredActionId, ResourceId, ResourcePermissionId,
    ResourceScopeId, RevokedToken, Role, RoleId, ScopeBinding, Secret, SecretHash, SessionKind,
    SingleUseEntry, Tenant, TenantDomains, TenantId, ThemeImage, Timestamp, User, UserConsent,
    UserId, UserOrigin, UserSession, UserSessionId,
};
use kc_storage::{GuardKey, Store};
use kc_storage_postgres::vocabulary::setting;
use sea_query::{
    Alias as Name, Asterisk, Expr, ExprTrait, Func, Iden, Order, PostgresQueryBuilder, Query,
};
use sea_query_sqlx::SqlxBinder;
use sqlx::error::DatabaseError;
use sqlx::{AssertSqlSafe, Decode, PgConnection, Postgres, Type};
use url::Url;
use uuid::Uuid;

use crate::support::{TestStore, fresh_sealed_store, fresh_store};

mod jobs;

fn at() -> Timestamp {
    Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0)
        .single()
        .expect("valid timestamp")
}

fn parse<T: std::str::FromStr<Err: std::fmt::Debug>>(raw: &str) -> T {
    raw.parse().expect("valid test value")
}

/// A tenant with at least one row in every tenant table.
#[expect(
    clippy::too_many_lines,
    reason = "touches every table once, on purpose"
)]
pub(crate) async fn seed(store: &TestStore, name: &str) -> TenantId {
    let sys = store.begin_system().await.unwrap();
    let tenant = sys
        .tenants()
        .create(
            Tenant::new(TenantId::generate(), parse(name), at()).with_domains(
                TenantDomains::new(Some(parse(&format!("{name}.example"))), BTreeMap::new())
                    .unwrap(),
            ),
        )
        .await
        .unwrap();
    sys.commit().await.unwrap();

    let tx = store.begin(tenant.context()).await.unwrap();
    let realm = tx
        .realms()
        .create(Realm::new(
            RealmId::generate(),
            tenant.context(),
            parse("main"),
        ))
        .await
        .unwrap();
    let context = realm.context();
    let flow = tx
        .authentication_flows()
        .create(AuthenticationFlow::new(
            AuthenticationFlowId::generate(),
            context,
            parse(flow::BROWSER),
            FlowKind::User,
        ))
        .await
        .unwrap();
    let component = tx
        .components()
        .create(Component::new(
            ComponentId::generate(),
            context,
            "ldap",
            CustomComponent::new(parse("user-storage"), parse("ldap")),
        ))
        .await
        .unwrap();
    let module_hash: ModuleHash = parse(&"m".repeat(43));
    tx.extensions()
        .put_module(ExtensionModule::new(
            context,
            module_hash.clone(),
            b"\0asm".to_vec(),
            at(),
        ))
        .await
        .unwrap();
    tx.extensions()
        .create(RealmExtension {
            settings: ExtensionSettings {
                secrets: [("apiKey".to_owned(), Secret::new("extension-secret"))].into(),
                ..ExtensionSettings::default()
            },
            ..RealmExtension::new(
                RealmExtensionId::generate(),
                context,
                parse("mapper"),
                module_hash,
                at(),
            )
        })
        .await
        .unwrap();
    let role = tx
        .roles()
        .create(Role::realm_role(
            RoleId::generate(),
            context,
            parse("admin"),
        ))
        .await
        .unwrap();
    tx.roles()
        .create(
            Role::realm_role(RoleId::generate(), context, parse("default"))
                .with_composites([role.id])
                .with_supervised([role.id]),
        )
        .await
        .unwrap();
    let scope = tx
        .client_scopes()
        .create(ClientScope {
            scope_mappings: BTreeSet::from([role.id]),
            ..ClientScope::new(ClientScopeId::generate(), context, parse(scope::PROFILE))
        })
        .await
        .unwrap();
    let client = tx
        .clients()
        .create(Client {
            scope_mappings: BTreeSet::from([role.id]),
            browser_flow: Some(flow.id),
            ..Client::new(ClientId::generate(), context, parse("app"))
                .with_scope(scope.id, ScopeBinding::Default)
        })
        .await
        .unwrap();
    let group = tx
        .groups()
        .create(Group::new(GroupId::generate(), context, parse("staff")).with_roles([role.id]))
        .await
        .unwrap();
    tx.realms()
        .update(Realm {
            defaults: RealmDefaults {
                role_id: Some(role.id),
                group_ids: BTreeSet::from([group.id]),
                client_scopes: BTreeMap::from([(scope.id, ScopeBinding::Default)]),
            },
            ..realm
        })
        .await
        .unwrap();
    let provider = tx
        .identity_providers()
        .create(IdentityProvider::new(
            IdentityProviderId::generate(),
            context,
            parse("google"),
            OidcProviderConfig::new(
                "https://accounts.google.com",
                parse("realm-client"),
                ProviderClientAuthentication::ClientSecretPost {
                    secret: Secret::new("secret"),
                },
            )
            .into(),
        ))
        .await
        .unwrap();
    tx.identity_provider_mappers()
        .create(IdentityProviderMapper::new(
            IdentityProviderMapperId::generate(),
            context,
            parse("google"),
            parse("email"),
            IdpMapping::ClaimToAttribute(IdpClaimToAttribute {
                claim: parse("email"),
                attribute: parse("email"),
            }),
        ))
        .await
        .unwrap();
    let organization = tx
        .organizations()
        .create(
            Organization::new(OrganizationId::generate(), context, "Acme", parse("acme"))
                .with_domain(parse("acme.com"), OrganizationDomain::default())
                .with_identity_provider(provider.id, IdentityProviderLink::default()),
        )
        .await
        .unwrap();
    let user = tx
        .users()
        .create(User::new(UserId::generate(), context, parse("alice"), at()))
        .await
        .unwrap();
    tx.users()
        .grant_role(context, user.id, role.id)
        .await
        .unwrap();
    tx.users()
        .join_group(context, user.id, group.id)
        .await
        .unwrap();
    tx.organizations()
        .add_member(context, organization.id, user.id, MembershipType::Managed)
        .await
        .unwrap();
    tx.outgoing_emails()
        .enqueue(OutgoingEmail::new(
            OutgoingEmailId::generate(),
            context,
            parse(MAIL_TO),
            MAIL_SUBJECT,
            MAIL_TEXT,
            MAIL_HTML,
            at(),
        ))
        .await
        .unwrap();
    tx.outgoing_events()
        .enqueue(OutgoingEvent::new(
            OutgoingEventId::generate(),
            parse(SINK),
            Event::Login(LoginEvent::new(
                EventId::generate(),
                context,
                EventKind::Login,
                at(),
            )),
            at(),
        ))
        .await
        .unwrap();
    tx.organization_invitations()
        .create(OrganizationInvitation::new(
            OrganizationInvitationId::generate(),
            context,
            organization.id,
            parse("bob@example.com"),
            kc_model::InvitationTarget {
                client_id: ClientId::generate(),
                redirect_uri: parse("https://app.example.com/welcome"),
            },
            at(),
            at() + Duration::days(1),
        ))
        .await
        .unwrap();
    tx.credentials()
        .create(Credential::new(
            CredentialId::generate(),
            context,
            user.id,
            CredentialData::Password(SecretHash::from_phc("$argon2id$aGFzaA").unwrap()),
            at(),
        ))
        .await
        .unwrap();
    tx.federated_identities()
        .create(FederatedIdentity::new(
            context,
            user.id,
            parse("google"),
            "g-1",
        ))
        .await
        .unwrap();
    tx.user_consents()
        .create(UserConsent::new(context, user.id, client.id, at()).granting([scope.id], at()))
        .await
        .unwrap();
    tx.required_actions()
        .create(RequiredAction::new(
            RequiredActionId::generate(),
            context,
            parse("VERIFY_EMAIL"),
            "Verify Email",
            parse("VERIFY_EMAIL"),
        ))
        .await
        .unwrap();
    tx.users()
        .create(
            User::new(UserId::generate(), context, parse("ldap-user"), at()).with_origin(
                UserOrigin::Federated(FederationLink {
                    provider: component.id,
                    external_id: "ldap-user".to_owned(),
                }),
            ),
        )
        .await
        .unwrap();
    tx.client_initial_access()
        .create(ClientInitialAccess::new(
            ClientInitialAccessId::generate(),
            context,
            SecretHash::from_phc("$sha256$c2VjcmV0").unwrap(),
            NonZeroU32::new(1).unwrap(),
            at(),
            None,
        ))
        .await
        .unwrap();
    tx.revoked_tokens()
        .revoke(RevokedToken::new(
            context,
            "jti-1",
            at() + Duration::days(1),
        ))
        .await
        .unwrap();
    tx.keys()
        .create(RealmKey::new(
            RealmKeyId::generate(),
            context,
            "rs-1",
            KeyAlgorithm::Rs256,
            KeyMaterial::Pkcs8(Secret::new("pkcs8")),
            at(),
        ))
        .await
        .unwrap();
    let session = tx
        .user_sessions()
        .create(UserSession::new(
            UserSessionId::generate(),
            context,
            user.id,
            SessionKind::Online,
            at(),
            at() + Duration::days(1),
        ))
        .await
        .unwrap();
    tx.client_sessions()
        .put(ClientSession::new(
            &session,
            client.id,
            at(),
            at() + Duration::days(1),
        ))
        .await
        .unwrap();
    tx.authentication_sessions()
        .create(AuthenticationSession {
            user_id: Some(user.id),
            ..AuthenticationSession::new(
                AuthenticationSessionId::generate(),
                context,
                SecretHash::from_phc("$argon2id$YnJvd3Nlcg").unwrap(),
                client.id,
                AuthorizationRequest::openid_connect(
                    Url::parse("https://app.example.com/callback").unwrap(),
                ),
                at(),
                at() + Duration::hours(1),
            )
        })
        .await
        .unwrap();
    tx.single_use()
        .put_if_absent(
            SingleUseEntry::new(context, "code-1", at() + Duration::days(1)),
            at(),
        )
        .await
        .unwrap();
    tx.login_failures()
        .put(LoginFailures::none(context, user.id))
        .await
        .unwrap();
    tx.events()
        .store_login(
            LoginEvent::new(EventId::generate(), context, EventKind::Login, at()).for_user(user.id),
        )
        .await
        .unwrap();
    tx.events()
        .store_admin(AdminEvent {
            id: EventId::generate(),
            tenant_id: tenant.id,
            realm_id: context.realm_id(),
            time: at(),
            operation: AdminOperation::Create,
            resource: AdminResource::Client,
            resource_path: "clients/app".to_owned(),
            representation: None,
            actor: AdminActor {
                realm_id: context.realm_id(),
                client_id: None,
                user_id: Some(user.id),
                ip_address: None,
            },
            error: None,
        })
        .await
        .unwrap();
    tx.localizations()
        .put(LocalizedTexts::new(context, parse("en")).with("welcome", "Welcome"))
        .await
        .unwrap();
    tx.theme_images()
        .put(ThemeImage::new(
            context,
            ImageOwner::Realm,
            parse(&"e".repeat(64)),
            ImageType::Png,
            b"\x89PNG\r\n\x1a\n".to_vec(),
        ))
        .await
        .unwrap();
    let auditors = tx
        .policies()
        .create(Policy::new(
            PolicyId::generate(),
            context,
            parse(AUDITORS),
            PolicyRule::Users(BTreeSet::from([user.id])),
        ))
        .await
        .unwrap();
    let combined = tx
        .policies()
        .create(Policy::new(
            PolicyId::generate(),
            context,
            parse(COMBINED),
            PolicyRule::Aggregate {
                policies: BTreeSet::from([auditors.id]),
                strategy: DecisionStrategy::Unanimous,
            },
        ))
        .await
        .unwrap();
    tx.admin_permissions()
        .create(AdminPermission::new(
            AdminPermissionId::generate(),
            context,
            parse(VIEW_USERS),
            Grant::Users {
                targets: Targets::All,
                access: BTreeSet::from([UserAccess::View]),
            },
            [combined.id],
        ))
        .await
        .unwrap();
    let server = ServerContext::new(context, client.id);
    let view = tx
        .resource_scopes()
        .create(ResourceScope::new(
            ResourceScopeId::generate(),
            server,
            parse(VIEW),
        ))
        .await
        .unwrap();
    tx.resources()
        .create(Resource::new(ResourceId::generate(), server, parse(ORDERS)).with_scopes([view.id]))
        .await
        .unwrap();
    let clerks = tx
        .policies()
        .create(
            Policy::new(
                PolicyId::generate(),
                context,
                parse(AUDITORS),
                PolicyRule::Users(BTreeSet::from([user.id])),
            )
            .with_owner(server.owner()),
        )
        .await
        .unwrap();
    let any_clerk = tx
        .policies()
        .create(
            Policy::new(
                PolicyId::generate(),
                context,
                parse(COMBINED),
                PolicyRule::Aggregate {
                    policies: BTreeSet::from([clerks.id]),
                    strategy: DecisionStrategy::Unanimous,
                },
            )
            .with_owner(server.owner()),
        )
        .await
        .unwrap();
    tx.resource_permissions()
        .create(ResourcePermission::new(
            ResourcePermissionId::generate(),
            server,
            parse(VIEW_USERS),
            Protects::Resources(ResourceSelection::All),
            [any_clerk.id],
        ))
        .await
        .unwrap();
    tx.guard(GuardKey::Quota(Quota::Users)).await.unwrap();
    tx.commit().await.unwrap();
    tenant.id
}

const AUDITORS: &str = "auditors";
const COMBINED: &str = "combined";
const VIEW_USERS: &str = "view users";
const VIEW: &str = "view";
const ORDERS: &str = "orders";
const MAIL_TO: &str = "carol@example.com";
const MAIL_SUBJECT: &str = "Welcome";
const MAIL_TEXT: &str = "Welcome, Carol.";
const MAIL_HTML: &str = "<p>Welcome, Carol.</p>";
const SINK: &str = "webhook";

const PUBLIC_SCHEMA: &str = "public";
const MIGRATIONS_TABLE: &str = "_sqlx_migrations";
const TENANTS_TABLE: &str = "tenants";
/// Leases of jobs: system data like the tenants, seen by system transactions only.
pub(crate) const JOB_LEASES_TABLE: &str = "job_leases";
/// Instances' reports of themselves: system data too.
pub(crate) const INSTANCE_REPORTS_TABLE: &str = "instance_reports";
pub(crate) const INSUFFICIENT_PRIVILEGE_CODE: &str = INSUFFICIENT_PRIVILEGE;
const ORDINARY_TABLE: &str = "r";
const NAMESPACE_TYPE: &str = "regnamespace";
const INSUFFICIENT_PRIVILEGE: &str = "42501";

#[derive(Iden)]
enum PgTables {
    Table,
    Schemaname,
    Tablename,
}

#[derive(Iden)]
enum PgClass {
    Table,
    Relname,
    Relnamespace,
    Relkind,
    Relrowsecurity,
    Relforcerowsecurity,
}

#[derive(Iden)]
enum Users {
    Table,
    TenantId,
}

#[derive(Iden)]
enum Realms {
    Table,
    TenantId,
    Id,
    Name,
    Enabled,
    OrganizationsEnabled,
    Settings,
}

#[derive(Iden)]
enum Function {
    SetConfig,
}

pub(crate) async fn scalars<T>(conn: &mut PgConnection, statement: &impl SqlxBinder) -> Vec<T>
where
    T: for<'r> Decode<'r, Postgres> + Type<Postgres> + Send + Unpin,
{
    let (sql, values) = statement.build_sqlx(PostgresQueryBuilder);
    sqlx::query_scalar_with(AssertSqlSafe(sql), values)
        .fetch_all(conn)
        .await
        .unwrap()
}

async fn scalar<T>(conn: &mut PgConnection, statement: &impl SqlxBinder) -> T
where
    T: for<'r> Decode<'r, Postgres> + Type<Postgres> + Send + Unpin,
{
    scalars(conn, statement)
        .await
        .into_iter()
        .next()
        .expect("one row")
}

/// Binds the transaction on `conn` to tenant management.
pub(crate) async fn bind_system(conn: &mut PgConnection) {
    let statement = Query::select()
        .expr(
            Func::cust(Function::SetConfig)
                .arg(setting::SYSTEM)
                .arg(setting::ON)
                .arg(setting::TRANSACTION_LOCAL),
        )
        .to_owned();
    scalar::<String>(conn, &statement).await;
}

pub(crate) async fn bind_tenant(conn: &mut PgConnection, tenant: TenantId) {
    let statement = Query::select()
        .expr(
            Func::cust(Function::SetConfig)
                .arg(setting::TENANT_ID)
                .arg(tenant.to_string())
                .arg(setting::TRANSACTION_LOCAL),
        )
        .to_owned();
    scalar::<String>(conn, &statement).await;
}

pub(crate) async fn count(conn: &mut PgConnection, table: &str) -> i64 {
    let statement = Query::select()
        .expr(Expr::col(Asterisk).count())
        .from(Name::new(table))
        .to_owned();
    scalar(conn, &statement).await
}

pub(crate) async fn tenant_tables(conn: &mut PgConnection) -> Vec<String> {
    let statement = Query::select()
        .column(PgTables::Tablename)
        .from(PgTables::Table)
        .and_where(Expr::col(PgTables::Schemaname).eq(PUBLIC_SCHEMA))
        .and_where(Expr::col(PgTables::Tablename).is_not_in([
            TENANTS_TABLE,
            JOB_LEASES_TABLE,
            INSTANCE_REPORTS_TABLE,
            MIGRATIONS_TABLE,
        ]))
        .order_by(PgTables::Tablename, Order::Asc)
        .to_owned();
    scalars(conn, &statement).await
}

#[tokio::test]
async fn raw_sql_sees_only_the_bound_tenant() {
    let store = fresh_sealed_store().await;
    let a = seed(&store, "tenant-a").await;
    let b = seed(&store, "tenant-b").await;

    let mut tx = store.pool().begin().await.unwrap();
    bind_tenant(&mut tx, a).await;
    assert_eq!(count(&mut tx, "users").await, 2);
    assert_eq!(count(&mut tx, TENANTS_TABLE).await, 1);
    let foreign = Query::select()
        .expr(Expr::col(Asterisk).count())
        .from(Users::Table)
        .and_where(Expr::col(Users::TenantId).eq(Uuid::from(b)))
        .to_owned();
    assert_eq!(scalar::<i64>(&mut tx, &foreign).await, 0);

    let (sql, values) = Query::insert()
        .into_table(Realms::Table)
        .columns([
            Realms::TenantId,
            Realms::Id,
            Realms::Name,
            Realms::Enabled,
            Realms::OrganizationsEnabled,
            Realms::Settings,
        ])
        .values_panic([
            Uuid::from(b).into(),
            Uuid::now_v7().into(),
            "evil".into(),
            true.into(),
            false.into(),
            serde_json::json!({}).into(),
        ])
        .build_sqlx(PostgresQueryBuilder);
    let error = sqlx::query_with(AssertSqlSafe(sql), values)
        .execute(&mut *tx)
        .await
        .unwrap_err();
    assert_eq!(
        error
            .as_database_error()
            .and_then(DatabaseError::code)
            .as_deref(),
        Some(INSUFFICIENT_PRIVILEGE)
    );
}

#[tokio::test]
async fn nothing_is_visible_without_a_tenant() {
    let store = fresh_sealed_store().await;
    seed(&store, "tenant-a").await;

    let mut conn = store.pool().acquire().await.unwrap();
    for table in tenant_tables(&mut conn)
        .await
        .iter()
        .map(String::as_str)
        .chain([TENANTS_TABLE, JOB_LEASES_TABLE, INSTANCE_REPORTS_TABLE])
    {
        assert_eq!(count(&mut conn, table).await, 0, "{table} leaks rows");
    }
}

#[tokio::test]
async fn deleting_a_tenant_cascades_through_row_level_security() {
    let store = fresh_sealed_store().await;
    let a = seed(&store, "tenant-a").await;
    let b = seed(&store, "tenant-b").await;

    let sys = store.begin_system().await.unwrap();
    assert!(sys.tenants().delete(b).await.unwrap());
    sys.commit().await.unwrap();

    let mut tx = store.pool().begin().await.unwrap();
    let tables = tenant_tables(&mut tx).await;
    bind_tenant(&mut tx, b).await;
    for table in &tables {
        assert_eq!(
            count(&mut tx, table).await,
            0,
            "{table} kept rows of the deleted tenant"
        );
    }
    bind_tenant(&mut tx, a).await;
    for table in &tables {
        assert!(
            count(&mut tx, table).await > 0,
            "{table} has no rows: extend `seed` so row-level security is tested on it"
        );
    }
}

#[tokio::test]
async fn every_table_forces_row_level_security() {
    let store = fresh_store().await;
    let mut conn = store.pool().acquire().await.unwrap();
    let statement = Query::select()
        .column(PgClass::Relname)
        .from(PgClass::Table)
        .and_where(
            Expr::col(PgClass::Relnamespace)
                .eq(Expr::val(PUBLIC_SCHEMA).cast_as(Name::new(NAMESPACE_TYPE))),
        )
        .and_where(Expr::col(PgClass::Relkind).eq(ORDINARY_TABLE))
        .and_where(Expr::col(PgClass::Relname).ne(MIGRATIONS_TABLE))
        .and_where(
            Expr::col(PgClass::Relrowsecurity)
                .and(Expr::col(PgClass::Relforcerowsecurity))
                .not(),
        )
        .order_by(PgClass::Relname, Order::Asc)
        .to_owned();
    assert_eq!(
        scalars::<String>(&mut conn, &statement).await,
        Vec::<String>::new()
    );
}
