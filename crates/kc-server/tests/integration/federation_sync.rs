use std::sync::Arc;
use std::time::Duration;

use chrono::{TimeDelta, Utc};
use kc_core::{default_keys, provision_tenant};
use kc_federation::testkit::{FakeFederation, settings};
use kc_federation::{FederatedUser, Federations};
use kc_model::vocabulary::component;
use kc_model::{Component, ComponentId, FederationSync, LdapFederation, RealmId, Tenant, TenantId};
use kc_server::jobs::{FederationSyncJob, FederationSyncRound};
use kc_storage::{Page, Store, UserQuery};
use kc_storage_memory::MemoryStore;

const HOUR: Duration = Duration::from_secs(3600);
const MINUTES: Duration = Duration::from_secs(600);

#[tokio::test]
async fn providers_are_synced_once_per_period() {
    let store = Arc::new(MemoryStore::new());
    let now = Utc::now();
    let tenant = Tenant::new(TenantId::generate(), "acme".parse().unwrap(), now);
    let realm_id = RealmId::generate();
    let keys = default_keys(tenant.context().realm(realm_id), now)
        .await
        .unwrap();
    let (tenant, realm) = provision_tenant(
        store.as_ref(),
        tenant,
        realm_id,
        "main".parse().unwrap(),
        keys,
    )
    .await
    .unwrap();
    let tx = store.begin(tenant.context()).await.unwrap();
    for (name, enabled) in [("directory", true), ("retired", false)] {
        tx.components()
            .create(Component::new(
                ComponentId::generate(),
                realm.context(),
                name,
                LdapFederation {
                    enabled,
                    sync: FederationSync {
                        full_every: Some(HOUR),
                        changed_every: Some(MINUTES),
                    },
                    ..settings()
                },
            ))
            .await
            .unwrap();
    }
    tx.commit().await.unwrap();
    let directory = FakeFederation::default()
        .with_user(FederatedUser::new("1", "jane".parse().unwrap()), "secret")
        .with_user(FederatedUser::new("2", "john".parse().unwrap()), "secret");
    let job = FederationSyncJob::new(
        store.clone(),
        Federations::default().with(component::LDAP, Arc::new(directory)),
    );

    assert_eq!(
        job.round(now).await.unwrap(),
        FederationSyncRound {
            synced: 2,
            failed: 0
        },
        "a full and a changed sync of the enabled provider"
    );
    let tx = store.begin(tenant.context()).await.unwrap();
    assert_eq!(
        tx.users()
            .count(realm.context(), &UserQuery::default())
            .await
            .unwrap(),
        2
    );
    tx.rollback().await.unwrap();
    assert_eq!(job.round(now).await.unwrap().synced, 0, "claimed until due");
    let later = now + TimeDelta::minutes(11);
    assert_eq!(
        job.round(later).await.unwrap().synced,
        1,
        "the changed sync again"
    );
    let much_later = now + TimeDelta::hours(2);
    assert_eq!(job.round(much_later).await.unwrap().synced, 2);
    let tx = store.begin(tenant.context()).await.unwrap();
    assert_eq!(
        tx.users()
            .search(realm.context(), &UserQuery::default(), Page::ALL)
            .await
            .unwrap()
            .len(),
        2
    );
}

#[tokio::test(start_paused = true)]
async fn a_stalling_directory_holds_up_no_other_sync() {
    let store = Arc::new(MemoryStore::new());
    let now = Utc::now();
    let tenant = Tenant::new(TenantId::generate(), "acme".parse().unwrap(), now);
    let realm_id = RealmId::generate();
    let keys = default_keys(tenant.context().realm(realm_id), now)
        .await
        .unwrap();
    let (tenant, realm) = provision_tenant(
        store.as_ref(),
        tenant,
        realm_id,
        "main".parse().unwrap(),
        keys,
    )
    .await
    .unwrap();
    let tx = store.begin(tenant.context()).await.unwrap();
    for name in ["stalling", "directory"] {
        tx.components()
            .create(Component::new(
                ComponentId::generate(),
                realm.context(),
                name,
                LdapFederation {
                    sync: FederationSync {
                        full_every: Some(HOUR),
                        changed_every: None,
                    },
                    ..settings()
                },
            ))
            .await
            .unwrap();
    }
    tx.commit().await.unwrap();
    let directory = FakeFederation::default()
        .with_user(FederatedUser::new("1", "jane".parse().unwrap()), "secret")
        .stalling("stalling");
    let job = FederationSyncJob::new(
        store.clone(),
        Federations::default().with(component::LDAP, Arc::new(directory)),
    );

    assert_eq!(
        job.round(now).await.unwrap(),
        FederationSyncRound {
            synced: 1,
            failed: 1
        },
        "the stalling sync ends with its period, the other one ran meanwhile"
    );
    let tx = store.begin(tenant.context()).await.unwrap();
    assert_eq!(
        tx.users()
            .count(realm.context(), &UserQuery::default())
            .await
            .unwrap(),
        1
    );
}
