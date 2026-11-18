use std::collections::BTreeSet;

use chrono::{TimeZone, Utc};
use kc_core::{
    AdminUi, AdminUiChange, Administration, RealmBlueprint, TenantProvisioning, configure_admin_ui,
    default_keys, is_admin_ui, provision,
};
use kc_model::vocabulary::admin_ui;
use kc_model::{Client, ClientId, Realm, RealmId, Tenant, TenantId, Timestamp};
use kc_storage::Store;
use kc_storage_memory::MemoryStore;
use url::Url;

fn at() -> Timestamp {
    Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0)
        .single()
        .expect("valid timestamp")
}

fn ui(path: &str) -> AdminUi {
    AdminUi {
        redirect_uris: BTreeSet::from([Url::parse("https://admin.example.com")
            .unwrap()
            .join(path)
            .unwrap()]),
        ..AdminUi::default()
    }
}

async fn admin_realm(
    store: &MemoryStore,
    blueprint: impl FnOnce(Realm) -> RealmBlueprint,
) -> Realm {
    let tenant = Tenant::new(TenantId::generate(), "acme".parse().unwrap(), at());
    let realm = Realm::new(
        RealmId::generate(),
        tenant.context(),
        "master".parse().unwrap(),
    );
    let provisioning = TenantProvisioning {
        keys: default_keys(realm.context(), at()).await.unwrap(),
        realm: blueprint(realm),
        admin: None,
        tenant,
    };
    provision(store, provisioning).await.unwrap().1
}

async fn admin_ui_client(store: &MemoryStore, realm: &Realm) -> Option<Client> {
    let tx = store.begin(realm.context().tenant()).await.unwrap();
    let found = tx
        .clients()
        .get_by_client_id(realm.context(), &admin_ui::CLIENT_ID.parse().unwrap())
        .await
        .unwrap();
    tx.rollback().await.unwrap();
    found
}

async fn configure(store: &MemoryStore, realm: &Realm, ui: &AdminUi) -> AdminUiChange {
    let tx = store.begin(realm.context().tenant()).await.unwrap();
    let change = configure_admin_ui(tx.as_ref(), realm.context(), ui)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    change
}

#[tokio::test]
async fn admin_realms_get_the_admin_ui_client_with_the_configured_uris() {
    let store = MemoryStore::new();
    let realm = admin_realm(&store, |realm| {
        RealmBlueprint::administering(realm, Administration::Tenant).with_admin_ui(&ui("/a"))
    })
    .await;
    let client = admin_ui_client(&store, &realm).await.unwrap();
    assert!(is_admin_ui(&client));
    assert_eq!(client.oidc().unwrap().redirect_uris, ui("/a").redirect_uris);
    assert_eq!(
        configure(&store, &realm, &ui("/a")).await,
        AdminUiChange::Unchanged
    );
    assert_eq!(
        configure(&store, &realm, &ui("/b")).await,
        AdminUiChange::Updated
    );
    let client = admin_ui_client(&store, &realm).await.unwrap();
    assert_eq!(client.oidc().unwrap().redirect_uris, ui("/b").redirect_uris);
}

#[tokio::test]
async fn admin_realms_from_before_the_admin_ui_client_get_it() {
    let store = MemoryStore::new();
    let realm = admin_realm(&store, |realm| {
        let blueprint = RealmBlueprint::administering(realm, Administration::Tenant);
        RealmBlueprint {
            clients: blueprint
                .clients
                .iter()
                .filter(|client| !is_admin_ui(client))
                .cloned()
                .collect(),
            ..blueprint
        }
    })
    .await;
    assert!(admin_ui_client(&store, &realm).await.is_none());
    assert_eq!(
        configure(&store, &realm, &ui("/a")).await,
        AdminUiChange::Created
    );
    let client = admin_ui_client(&store, &realm).await.unwrap();
    assert_eq!(client.oidc().unwrap().redirect_uris, ui("/a").redirect_uris);
}

#[tokio::test]
async fn a_client_with_the_admin_uis_client_id_is_left_alone() {
    let store = MemoryStore::new();
    let realm = admin_realm(&store, |realm| {
        let blueprint = RealmBlueprint::administering(realm, Administration::Tenant);
        let context = blueprint.realm.context();
        RealmBlueprint {
            clients: blueprint
                .clients
                .iter()
                .filter(|client| !is_admin_ui(client))
                .cloned()
                .chain([Client::new(
                    ClientId::generate(),
                    context,
                    admin_ui::CLIENT_ID.parse().unwrap(),
                )])
                .collect(),
            ..blueprint
        }
    })
    .await;
    let before = admin_ui_client(&store, &realm).await;
    assert_eq!(
        configure(&store, &realm, &ui("/a")).await,
        AdminUiChange::Taken
    );
    assert_eq!(admin_ui_client(&store, &realm).await, before);
}
