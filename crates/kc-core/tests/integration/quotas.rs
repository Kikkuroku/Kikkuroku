use kc_core::{
    QuotaReached, RealmBlueprint, create_realm, default_keys, provision_tenant, service_account,
    within_quota,
};
use kc_model::{
    Client, ClientId, Quota, Quotas, Realm, RealmId, Tenant, TenantId, Timestamp, User, UserId,
};
use kc_storage::{Store, TenantTransaction};
use kc_storage_memory::MemoryStore;

async fn counted(
    tx: &dyn TenantTransaction,
    quotas: Quotas,
    quota: Quota,
) -> Result<(), QuotaReached> {
    within_quota(tx, quotas, quota, 1).await.unwrap()
}

#[tokio::test]
async fn quotas_count_across_the_tenant_s_realms() {
    let store = MemoryStore::new();
    let now = Timestamp::now();
    let tenant = Tenant::new(TenantId::generate(), "acme".parse().unwrap(), now);
    let realm_id = RealmId::generate();
    let keys = default_keys(tenant.context().realm(realm_id), now)
        .await
        .unwrap();
    let (tenant, main) = provision_tenant(&store, tenant, realm_id, "main".parse().unwrap(), keys)
        .await
        .unwrap();
    let tx = store.begin(tenant.context()).await.unwrap();
    let shop = Realm::new(
        RealmId::generate(),
        tenant.context(),
        "shop".parse().unwrap(),
    );
    let shop = create_realm(tx.as_ref(), RealmBlueprint::new(shop), Vec::new())
        .await
        .unwrap();
    let built_in = tx.clients().count(main.context()).await.unwrap()
        + tx.clients().count(shop.context()).await.unwrap();
    let backend = tx
        .clients()
        .create(Client::new(
            ClientId::generate(),
            shop.context(),
            "backend".parse().unwrap(),
        ))
        .await
        .unwrap();
    tx.users()
        .create(service_account(shop.context(), &backend, UserId::generate(), now).unwrap())
        .await
        .unwrap();
    for (realm, username) in [(&main, "jane"), (&shop, "joe")] {
        let user = User::new(
            UserId::generate(),
            realm.context(),
            username.parse().unwrap(),
            now,
        );
        tx.users().create(user).await.unwrap();
    }

    let quotas = Quotas {
        realms: Some(2),
        clients: Some(built_in + 2),
        users: Some(3),
        ..Quotas::default()
    };
    assert_eq!(
        counted(tx.as_ref(), quotas, Quota::Realms).await,
        Err(QuotaReached {
            quota: Quota::Realms,
            limit: 2
        })
    );
    assert_eq!(counted(tx.as_ref(), quotas, Quota::Clients).await, Ok(()));
    assert_eq!(
        counted(tx.as_ref(), quotas, Quota::Users).await,
        Ok(()),
        "service accounts do not count"
    );
    let tighter = Quotas {
        clients: Some(built_in + 1),
        users: Some(2),
        ..quotas
    };
    assert!(counted(tx.as_ref(), tighter, Quota::Clients).await.is_err());
    assert!(counted(tx.as_ref(), tighter, Quota::Users).await.is_err());
    assert_eq!(
        counted(tx.as_ref(), Quotas::default(), Quota::Realms).await,
        Ok(()),
        "unlimited"
    );
    tx.rollback().await.unwrap();
}
