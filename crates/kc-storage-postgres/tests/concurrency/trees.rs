//! Walks over a parent cycle the database already holds.

use std::time::Duration;

use kc_model::{Group, GroupId, Realm, RealmContext, RealmId, Tenant, TenantId};
use kc_storage::Store;
use sea_query::{Expr, ExprTrait, Iden, Query};
use uuid::Uuid;

use super::at;
use crate::row_level_security::{bind_tenant, scalars};
use crate::support::{TestStore, fresh_store};

/// Longer than a walk takes; one that follows the cycle runs into it.
const WITHOUT_LOOPING: Duration = Duration::from_secs(10);

#[derive(Iden)]
enum Groups {
    Table,
    Id,
    ParentId,
}

async fn realm(store: &dyn Store) -> (Tenant, RealmContext) {
    let sys = store.begin_system().await.unwrap();
    let tenant = sys
        .tenants()
        .create(Tenant::new(
            TenantId::generate(),
            "acme".parse().unwrap(),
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
    tx.commit().await.unwrap();
    (tenant, realm)
}

/// Makes `parent` the parent of `group` past the store, which would refuse it.
async fn reparent(store: &TestStore, tenant: TenantId, group: GroupId, parent: GroupId) {
    let mut tx = store.pool().begin().await.unwrap();
    bind_tenant(&mut tx, tenant).await;
    let statement = Query::update()
        .table(Groups::Table)
        .value(Groups::ParentId, Uuid::from(parent))
        .and_where(Expr::col(Groups::Id).eq(Uuid::from(group)))
        .returning_col(Groups::Id)
        .to_owned();
    assert_eq!(scalars::<Uuid>(&mut tx, &statement).await.len(), 1);
    tx.commit().await.unwrap();
}

#[tokio::test]
async fn walks_over_a_stored_parent_cycle_end_and_the_cycle_can_be_repaired() {
    let store = fresh_store().await;
    let (tenant, realm) = realm(&store).await;
    let tx = store.begin(tenant.context()).await.unwrap();
    let outer = tx
        .groups()
        .create(Group::new(
            GroupId::generate(),
            realm,
            "outer".parse().unwrap(),
        ))
        .await
        .unwrap();
    let inner = tx
        .groups()
        .create(Group::child_of(
            &outer,
            GroupId::generate(),
            "inner".parse().unwrap(),
        ))
        .await
        .unwrap();
    let other = tx
        .groups()
        .create(Group::new(
            GroupId::generate(),
            realm,
            "other".parse().unwrap(),
        ))
        .await
        .unwrap();
    tx.commit().await.unwrap();
    reparent(&store, tenant.id, outer.id, inner.id).await;

    let tx = store.begin(tenant.context()).await.unwrap();
    let walked = tokio::time::timeout(WITHOUT_LOOPING, async {
        let ancestors = tx.groups().ancestors(realm, outer.id).await.unwrap();
        let path = tx.groups().path(realm, outer.id).await.unwrap();
        let moved_into = tx
            .groups()
            .update(Group {
                parent_id: Some(inner.id),
                ..other.clone()
            })
            .await;
        (ancestors, path, moved_into)
    })
    .await
    .expect("the walks end");
    assert_eq!(walked.0, [inner.id]);
    assert_eq!(walked.1.as_deref(), Some("/inner/outer"));
    walked.2.expect("a move under the cycle closes none");

    tx.groups()
        .update(Group {
            parent_id: None,
            ..outer.clone()
        })
        .await
        .expect("the cycle is repaired by a move to the top");
    assert_eq!(
        tx.groups().ancestors(realm, inner.id).await.unwrap(),
        [outer.id]
    );
    assert_eq!(
        tx.groups().path(realm, inner.id).await.unwrap().as_deref(),
        Some("/outer/inner")
    );
}
