use chrono::{TimeZone, Utc};
use kc_model::{
    Client, ClientId, Group, GroupId, Realm, RealmId, Role, RoleId, Tenant, TenantId, Timestamp,
    User, UserId,
};
use kc_storage::Store;
use sqlx::error::DatabaseError;
use sqlx::{AssertSqlSafe, PgConnection};
use uuid::Uuid;

use crate::support::{TestStore, fresh_store};

fn at() -> Timestamp {
    Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0)
        .single()
        .expect("valid timestamp")
}

/// A tenant with a realm, a client, a role, a group and a user holding both.
async fn seed(store: &TestStore, name: &str) -> TenantId {
    let sys = store.begin_system().await.unwrap();
    let tenant = sys
        .tenants()
        .create(Tenant::new(
            TenantId::generate(),
            name.parse().unwrap(),
            at(),
        ))
        .await
        .unwrap();
    sys.commit().await.unwrap();

    let tx = store.begin(tenant.context()).await.unwrap();
    let realm = tx
        .realms()
        .create(Realm::new(
            RealmId::generate(),
            tenant.context(),
            "main".parse().unwrap(),
        ))
        .await
        .unwrap()
        .context();
    tx.clients()
        .create(Client::new(
            ClientId::generate(),
            realm,
            "app".parse().unwrap(),
        ))
        .await
        .unwrap();
    let role = tx
        .roles()
        .create(Role::realm_role(
            RoleId::generate(),
            realm,
            "admin".parse().unwrap(),
        ))
        .await
        .unwrap();
    let group = tx
        .groups()
        .create(
            Group::new(GroupId::generate(), realm, "staff".parse().unwrap()).with_roles([role.id]),
        )
        .await
        .unwrap();
    let user = tx
        .users()
        .create(User::new(
            UserId::generate(),
            realm,
            "alice".parse().unwrap(),
            at(),
        ))
        .await
        .unwrap();
    tx.users()
        .grant_role(realm, user.id, role.id)
        .await
        .unwrap();
    tx.users()
        .join_group(realm, user.id, group.id)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    tenant.id
}

async fn bind_tenant(conn: &mut PgConnection, tenant: TenantId) {
    sqlx::query("SELECT set_config('kc.tenant_id', $1, true)")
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
    assert_eq!(count(&mut tx, "users").await, 1);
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
    assert_eq!(count(&mut tx, "users").await, 1);
    assert_eq!(count(&mut tx, "user_role_mappings").await, 1);
}
