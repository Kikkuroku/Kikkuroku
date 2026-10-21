use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU32;

use chrono::{Duration, TimeZone, Utc};
use kc_model::realm::RealmDefaults;
use kc_model::vocabulary::{flow, scope};
use kc_model::{
    AdminActor, AdminEvent, AdminOperation, AdminResource, AuthenticationFlow,
    AuthenticationFlowId, Client, ClientId, ClientInitialAccess, ClientInitialAccessId,
    ClientScope, ClientScopeId, ClientSession, Component, ComponentId, Credential, CredentialData,
    CredentialId, EventId, EventKind, FederatedIdentity, FlowKind, Group, GroupId,
    IdentityProvider, IdentityProviderId, IdentityProviderLink, IdentityProviderMapper,
    IdentityProviderMapperId, KeyAlgorithm, KeyMaterial, LocalizedTexts, LoginEvent, LoginFailures,
    MembershipType, Organization, OrganizationDomain, OrganizationId, OrganizationInvitation,
    OrganizationInvitationId, Realm, RealmId, RealmKey, RealmKeyId, RequiredAction,
    RequiredActionId, RevokedToken, Role, RoleId, ScopeBinding, Secret, SecretHash, SessionKind,
    SingleUseEntry, Tenant, TenantId, Timestamp, User, UserConsent, UserId, UserOrigin,
    UserSession, UserSessionId,
};
use kc_storage::Store;
use kc_storage_postgres::vocabulary::setting;
use sqlx::error::DatabaseError;
use sqlx::{AssertSqlSafe, PgConnection};
use uuid::Uuid;

use crate::support::{TestStore, fresh_store};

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
async fn seed(store: &TestStore, name: &str) -> TenantId {
    let sys = store.begin_system().await.unwrap();
    let tenant = sys
        .tenants()
        .create(Tenant::new(TenantId::generate(), parse(name), at()))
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
            parse("user-storage"),
            parse("ldap"),
        ))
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
                .with_composites([role.id]),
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
            parse("oidc"),
        ))
        .await
        .unwrap();
    tx.identity_provider_mappers()
        .create(IdentityProviderMapper::new(
            IdentityProviderMapperId::generate(),
            context,
            parse("google"),
            "email",
            parse("oidc-user-attribute-idp-mapper"),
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
    tx.organization_invitations()
        .create(OrganizationInvitation::new(
            OrganizationInvitationId::generate(),
            context,
            organization.id,
            parse("bob@example.com"),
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
            User::new(UserId::generate(), context, parse("ldap-user"), at())
                .with_origin(UserOrigin::Federated(component.id)),
        )
        .await
        .unwrap();
    tx.client_initial_access()
        .create(ClientInitialAccess::new(
            ClientInitialAccessId::generate(),
            context,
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
    tx.commit().await.unwrap();
    tenant.id
}

async fn bind_tenant(conn: &mut PgConnection, tenant: TenantId) {
    sqlx::query("SELECT set_config($1, $2, true)")
        .bind(setting::TENANT_ID)
        .bind(tenant.to_string())
        .execute(conn)
        .await
        .unwrap();
}

async fn count(conn: &mut PgConnection, table: &str) -> i64 {
    sqlx::query_scalar(AssertSqlSafe(format!("SELECT count(*) FROM {table}")))
        .fetch_one(conn)
        .await
        .unwrap()
}

async fn tenant_tables(conn: &mut PgConnection) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT tablename::text FROM pg_tables WHERE schemaname = 'public' \
         AND tablename NOT IN ('tenants', '_sqlx_migrations') ORDER BY tablename",
    )
    .fetch_all(conn)
    .await
    .unwrap()
}

#[tokio::test]
async fn raw_sql_sees_only_the_bound_tenant() {
    let store = fresh_store().await;
    let a = seed(&store, "tenant-a").await;
    let b = seed(&store, "tenant-b").await;

    let mut tx = store.pool().begin().await.unwrap();
    bind_tenant(&mut tx, a).await;
    assert_eq!(count(&mut tx, "users").await, 2);
    assert_eq!(count(&mut tx, "tenants").await, 1);
    let foreign: i64 = sqlx::query_scalar("SELECT count(*) FROM users WHERE tenant_id = $1")
        .bind(Uuid::from(b))
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    assert_eq!(foreign, 0);

    let error = sqlx::query(
        "INSERT INTO realms (tenant_id, id, name, enabled, organizations_enabled, settings) \
         VALUES ($1, $2, 'evil', true, false, '{}')",
    )
    .bind(Uuid::from(b))
    .bind(Uuid::now_v7())
    .execute(&mut *tx)
    .await
    .unwrap_err();
    assert_eq!(
        error
            .as_database_error()
            .and_then(DatabaseError::code)
            .as_deref(),
        Some("42501")
    );
}

#[tokio::test]
async fn nothing_is_visible_without_a_tenant() {
    let store = fresh_store().await;
    seed(&store, "tenant-a").await;

    let mut conn = store.pool().acquire().await.unwrap();
    for table in tenant_tables(&mut conn)
        .await
        .iter()
        .map(String::as_str)
        .chain(["tenants"])
    {
        assert_eq!(count(&mut conn, table).await, 0, "{table} leaks rows");
    }
}

#[tokio::test]
async fn deleting_a_tenant_cascades_through_row_level_security() {
    let store = fresh_store().await;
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
    let unprotected: Vec<String> = sqlx::query_scalar(
        "SELECT relname::text FROM pg_class \
         WHERE relnamespace = 'public'::regnamespace AND relkind = 'r' \
           AND relname <> '_sqlx_migrations' AND NOT (relrowsecurity AND relforcerowsecurity) \
         ORDER BY relname",
    )
    .fetch_all(store.pool())
    .await
    .unwrap();
    assert_eq!(unprotected, Vec::<String>::new());
}
