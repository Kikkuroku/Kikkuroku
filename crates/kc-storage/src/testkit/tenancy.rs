use std::collections::BTreeMap;
use std::num::{NonZeroU32, NonZeroU64};

use kc_model::{
    AliasMode, Limit, Realm, RealmId, RequestRate, Tenant, TenantContext, TenantDomains, TenantId,
    TenantLimits, User, UserId,
};

use super::{Fixture, assert_kind, at, create_tenant, parse};
use crate::{ErrorKind, Page, Store};

pub async fn tenant_crud(store: &dyn Store) {
    let acme = create_tenant(store, "acme").await;
    create_tenant(store, "globex").await;

    let sys = store.begin_system().await.unwrap();
    let tenants = sys.tenants();
    assert_kind(
        tenants
            .create(Tenant::new(TenantId::generate(), parse("acme"), at()))
            .await,
        ErrorKind::Duplicate,
    );
    assert_eq!(
        tenants
            .get_by_name(&parse("acme"))
            .await
            .unwrap()
            .map(|t| t.id),
        Some(acme.id)
    );
    let names: Vec<String> = tenants
        .list(Page::ALL)
        .await
        .unwrap()
        .into_iter()
        .map(|t| t.name.into())
        .collect();
    assert_eq!(names, ["acme", "globex"]);
    assert_eq!(tenants.list(Page::new(1, 10)).await.unwrap().len(), 1);
    let limits = TenantLimits {
        realm_requests: Some(Limit::At(RequestRate {
            per_second: NonZeroU32::MIN,
            burst: NonZeroU32::MAX,
        })),
        realm_requests_per_address: Some(Limit::At(RequestRate {
            per_second: NonZeroU32::MIN,
            burst: NonZeroU32::MIN,
        })),
        admin_requests: Some(Limit::Unlimited),
        realms: Some(Limit::At(3)),
        clients: Some(Limit::Unlimited),
        users: Some(Limit::At(u64::MAX)),
        extensions: Some(Limit::At(20)),
        extension_module_bytes: Some(Limit::Unlimited),
        extension_concurrency: Some(Limit::At(NonZeroU64::MIN)),
        extension_cpu_millis: Some(Limit::At(NonZeroU64::MAX)),
        extension_memory_mib: Some(Limit::Unlimited),
    };
    assert_eq!(acme.limits, TenantLimits::default());
    let renamed = tenants
        .update(
            acme.clone()
                .with_display_name("ACME Corp")
                .with_limits(limits),
        )
        .await
        .unwrap();
    assert_eq!(renamed.display_name.as_deref(), Some("ACME Corp"));
    assert_kind(
        tenants
            .update(Tenant::new(TenantId::generate(), parse("ghost"), at()))
            .await,
        ErrorKind::NotFound,
    );
    sys.commit().await.unwrap();

    let sys = store.begin_system().await.unwrap();
    let stored = sys.tenants().get(acme.id).await.unwrap().unwrap();
    assert_eq!(stored.display_name.as_deref(), Some("ACME Corp"));
    assert_eq!(stored.limits, limits, "the limits are kept");
    assert!(sys.tenants().delete(acme.id).await.unwrap());
    assert!(!sys.tenants().delete(acme.id).await.unwrap());
    sys.commit().await.unwrap();

    assert_eq!(
        begun_or_first_failure(store, acme.context()).await,
        Some(ErrorKind::NotFound)
    );
}

async fn begun_or_first_failure(store: &dyn Store, tenant: TenantContext) -> Option<ErrorKind> {
    match store.begin(tenant).await {
        Err(error) => Some(error.kind()),
        Ok(tx) => tx.realms().list().await.err().map(|error| error.kind()),
    }
}

pub async fn tenant_domains(store: &dyn Store) {
    let acme = create_tenant(store, "acme").await;
    let globex = create_tenant(store, "globex").await;
    let domains = TenantDomains::new(
        Some(parse("login.acme.example")),
        BTreeMap::from([
            (parse("acme.example"), AliasMode::Redirect),
            (parse("old.acme.example"), AliasMode::Serve),
        ]),
    )
    .unwrap();

    let sys = store.begin_system().await.unwrap();
    let tenants = sys.tenants();
    let stored = tenants
        .update(acme.clone().with_domains(domains.clone()))
        .await
        .unwrap();
    assert_eq!(stored.domains, domains);
    for host in ["login.acme.example", "acme.example", "old.acme.example"] {
        assert_eq!(
            tenants
                .get_by_domain(&parse(host))
                .await
                .unwrap()
                .map(|t| t.id),
            Some(acme.id),
            "{host}"
        );
    }
    assert_eq!(
        tenants.get_by_name(&parse("acme")).await.unwrap(),
        Some(stored.clone())
    );
    let taken = TenantDomains::new(
        None,
        BTreeMap::from([(parse("acme.example"), AliasMode::Serve)]),
    )
    .unwrap();
    assert_kind(
        tenants
            .update(globex.clone().with_domains(taken.clone()))
            .await,
        ErrorKind::Duplicate,
    );
    assert_kind(
        tenants
            .create(Tenant::new(TenantId::generate(), parse("initech"), at()).with_domains(taken))
            .await,
        ErrorKind::Duplicate,
    );
    let moved = TenantDomains::new(Some(parse("acme.example")), BTreeMap::new()).unwrap();
    tenants.update(stored.with_domains(moved)).await.unwrap();
    assert!(
        tenants
            .get_by_domain(&parse("old.acme.example"))
            .await
            .unwrap()
            .is_none(),
        "replaced domains are released"
    );
    sys.commit().await.unwrap();

    let sys = store.begin_system().await.unwrap();
    assert_eq!(
        sys.tenants()
            .get_by_domain(&parse("acme.example"))
            .await
            .unwrap()
            .map(|t| t.domains.canonical().cloned()),
        Some(Some(parse("acme.example")))
    );
    assert!(sys.tenants().delete(acme.id).await.unwrap());
    assert!(
        sys.tenants()
            .get_by_domain(&parse("acme.example"))
            .await
            .unwrap()
            .is_none()
    );
    sys.commit().await.unwrap();
}

pub async fn tenant_isolation(store: &dyn Store) {
    let a = Fixture::new(store, "tenant-a").await;
    let b = Fixture::new(store, "tenant-b").await;
    for fixture in [&a, &b] {
        let tx = fixture.tx(store).await;
        tx.clients().create(fixture.client("app")).await.unwrap();
        tx.users().create(fixture.user("alice")).await.unwrap();
        tx.commit().await.unwrap();
    }
    let b_realm_seen_from_a = a.tenant.realm(b.realm.realm_id());

    let tx = a.tx(store).await;
    assert_eq!(tx.tenant(), a.tenant);
    assert_kind(tx.realms().get(b.realm).await, ErrorKind::TenantMismatch);
    assert_kind(
        tx.clients().get_by_client_id(b.realm, &parse("app")).await,
        ErrorKind::TenantMismatch,
    );
    assert!(
        tx.realms()
            .get(b_realm_seen_from_a)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        tx.clients()
            .get_by_client_id(b_realm_seen_from_a, &parse("app"))
            .await
            .unwrap()
            .is_none()
    );
    let realm_ids: Vec<RealmId> = tx
        .realms()
        .list()
        .await
        .unwrap()
        .into_iter()
        .map(|r| r.id)
        .collect();
    assert_eq!(realm_ids, [a.realm.realm_id()]);
    let alice_a = tx
        .users()
        .get_by_username(a.realm, &parse("alice"))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(alice_a.tenant_id, a.tenant.tenant_id());

    assert_kind(
        tx.users().create(b.user("mallory")).await,
        ErrorKind::TenantMismatch,
    );
    assert_kind(
        tx.realms()
            .create(Realm::new(RealmId::generate(), b.tenant, parse("evil")))
            .await,
        ErrorKind::TenantMismatch,
    );
    let sneaky = User::new(
        UserId::generate(),
        b_realm_seen_from_a,
        parse("sneaky"),
        at(),
    );
    assert_kind(tx.users().create(sneaky).await, ErrorKind::InvalidReference);

    let tx_b = b.tx(store).await;
    let alice_b = tx_b
        .users()
        .get_by_username(b.realm, &parse("alice"))
        .await
        .unwrap()
        .unwrap();
    tx_b.rollback().await.unwrap();
    assert_kind(
        tx.users().update(alice_b.clone()).await,
        ErrorKind::TenantMismatch,
    );
    assert!(tx.users().get(a.realm, alice_b.id).await.unwrap().is_none());
    tx.rollback().await.unwrap();

    let sys = store.begin_system().await.unwrap();
    assert!(sys.tenants().delete(b.tenant.tenant_id()).await.unwrap());
    sys.commit().await.unwrap();
    let tx = a.tx(store).await;
    assert!(tx.users().get(a.realm, alice_a.id).await.unwrap().is_some());
}
