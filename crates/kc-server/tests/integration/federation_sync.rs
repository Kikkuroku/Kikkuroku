use std::sync::Arc;
use std::time::Duration;

use kc_core::{default_keys, provision_tenant};
use kc_federation::testkit::{FakeFederation, settings};
use kc_federation::{FederatedUser, Federations};
use kc_model::vocabulary::component;
use kc_model::{
    Component, ComponentId, FederationSync, LdapFederation, Realm, RealmId, Tenant, TenantId,
    TimeDelta, Timestamp,
};
use kc_server::jobs::{FederationSyncJob, FederationSyncRound};
use kc_storage::{Page, Store, UserQuery};
use kc_storage_memory::MemoryStore;

const HOUR: Duration = Duration::from_secs(3600);
const MINUTES: Duration = Duration::from_secs(600);
const DAY: Duration = Duration::from_secs(24 * 3600);
/// More than the syncs an instance runs at once.
const STALLING: usize = 5;

/// A tenant called `name` whose realm `main` has a provider for each of `providers`, fully
/// synced every `DAY`.
async fn tenant_with(
    store: &Arc<MemoryStore>,
    name: &str,
    providers: &[String],
) -> (Tenant, Realm) {
    let now = Timestamp::now();
    let tenant = Tenant::new(TenantId::generate(), name.parse().unwrap(), now);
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
    for provider in providers {
        tx.components()
            .create(Component::new(
                ComponentId::generate(),
                realm.context(),
                provider.as_str(),
                LdapFederation {
                    sync: FederationSync {
                        full_every: Some(DAY),
                        changed_every: None,
                    },
                    ..settings()
                },
            ))
            .await
            .unwrap();
    }
    tx.commit().await.unwrap();
    (tenant, realm)
}

async fn users_of(store: &Arc<MemoryStore>, tenant: &Tenant, realm: &Realm) -> u64 {
    let tx = store.begin(tenant.context()).await.unwrap();
    let users = tx
        .users()
        .count(realm.context(), &UserQuery::default())
        .await
        .unwrap();
    tx.rollback().await.unwrap();
    users
}

#[tokio::test]
async fn providers_are_synced_once_per_period() {
    let store = Arc::new(MemoryStore::new());
    let now = Timestamp::now();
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
async fn a_stalling_directory_ends_and_the_tenants_next_sync_runs() {
    let store = Arc::new(MemoryStore::new());
    let now = Timestamp::now();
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
        "the stalling sync ends with its longest run, the tenant's other one runs after it"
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

#[tokio::test(start_paused = true)]
async fn the_stalling_directories_of_one_tenant_hold_up_no_other_tenants_sync() {
    let store = Arc::new(MemoryStore::new());
    let stalling: Vec<String> = (0..STALLING).map(|n| format!("stalling-{n}")).collect();
    tenant_with(&store, "aaa", &stalling).await;
    let (tenant, realm) = tenant_with(&store, "bbb", &["directory".to_owned()]).await;
    let directory = stalling.iter().fold(
        FakeFederation::default()
            .with_user(FederatedUser::new("1", "jane".parse().unwrap()), "secret"),
        |directory, provider| directory.stalling(provider.as_str()),
    );
    let job = FederationSyncJob::new(
        store.clone(),
        Federations::default().with(component::LDAP, Arc::new(directory)),
    );

    let started = tokio::time::Instant::now();
    let running = tokio::spawn({
        let job = job.clone();
        async move { job.round(Timestamp::now()).await }
    });
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(
        users_of(&store, &tenant, &realm).await,
        1,
        "the other tenant's directory is synced while the first tenant's stall"
    );
    assert_eq!(
        job.round(Timestamp::now()).await.unwrap(),
        FederationSyncRound::default(),
        "a round starts nothing for a tenant whose syncs still run"
    );

    let round = running.await.unwrap().unwrap();
    assert_eq!(
        round,
        FederationSyncRound {
            synced: 1,
            failed: STALLING as u64
        }
    );
    assert!(
        started.elapsed() < DAY,
        "a sync ends long before a period of a day: {:?}",
        started.elapsed()
    );
}
