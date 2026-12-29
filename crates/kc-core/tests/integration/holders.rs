use std::collections::BTreeSet;

use kc_core::{
    Breadth, ExpansionError, GroupMembers, Holders, RoleHolding, default_keys, member_groups,
    provision_tenant, role_holders,
};
use kc_model::{Group, GroupId, Realm, RealmId, Role, RoleId, Tenant, TenantId, Timestamp};
use kc_storage::{Holding, Store, TenantTransaction};
use kc_storage_memory::MemoryStore;

const TENANT: &str = "acme";
const REALM: &str = "main";
const READER: &str = "reader";
const EDITOR: &str = "editor";
const ADMIN: &str = "admin";
const STAFF: &str = "staff";
const LEADS: &str = "leads";
const SALES: &str = "sales";
const WIDE: Breadth = Breadth {
    roles: 100,
    groups: 100,
};

struct Setup {
    store: MemoryStore,
    tenant: Tenant,
    realm: Realm,
}

async fn setup() -> Setup {
    let store = MemoryStore::new();
    let tenant = Tenant::new(
        TenantId::generate(),
        TENANT.parse().unwrap(),
        Timestamp::now(),
    );
    let realm_id = RealmId::generate();
    let keys = default_keys(tenant.context().realm(realm_id), Timestamp::now())
        .await
        .unwrap();
    let (tenant, realm) = provision_tenant(&store, tenant, realm_id, REALM.parse().unwrap(), keys)
        .await
        .unwrap();
    Setup {
        store,
        tenant,
        realm,
    }
}

async fn role(
    tx: &dyn TenantTransaction,
    realm: &Realm,
    name: &str,
    composites: &[RoleId],
) -> RoleId {
    tx.roles()
        .create(
            Role::realm_role(RoleId::generate(), realm.context(), name.parse().unwrap())
                .with_composites(composites.iter().copied()),
        )
        .await
        .unwrap()
        .id
}

async fn group(
    tx: &dyn TenantTransaction,
    realm: &Realm,
    name: &str,
    parent: Option<GroupId>,
    roles: &[RoleId],
) -> GroupId {
    tx.groups()
        .create(Group {
            parent_id: parent,
            role_mappings: roles.iter().copied().collect(),
            ..Group::new(GroupId::generate(), realm.context(), name.parse().unwrap())
        })
        .await
        .unwrap()
        .id
}

#[tokio::test]
async fn effective_holders_reach_up_composites_and_down_groups() {
    let Setup {
        store,
        tenant,
        realm,
    } = setup().await;
    let tx = store.begin(tenant.context()).await.unwrap();
    let reader = role(tx.as_ref(), &realm, READER, &[]).await;
    let editor = role(tx.as_ref(), &realm, EDITOR, &[reader]).await;
    let admin = role(tx.as_ref(), &realm, ADMIN, &[editor]).await;
    let staff = group(tx.as_ref(), &realm, STAFF, None, &[editor]).await;
    let leads = group(tx.as_ref(), &realm, LEADS, Some(staff), &[]).await;
    let sales = group(tx.as_ref(), &realm, SALES, None, &[]).await;

    let direct = role_holders(tx.as_ref(), &realm, reader, RoleHolding::Direct, WIDE)
        .await
        .unwrap();
    assert_eq!(
        direct,
        Holders::Some(Holding {
            roles: BTreeSet::from([reader]),
            groups: BTreeSet::new(),
        })
    );
    let effective = role_holders(tx.as_ref(), &realm, reader, RoleHolding::Effective, WIDE)
        .await
        .unwrap();
    assert_eq!(
        effective,
        Holders::Some(Holding {
            roles: BTreeSet::from([reader, editor, admin]),
            groups: BTreeSet::from([staff, leads]),
        })
    );
    let narrow = Breadth { roles: 2, ..WIDE };
    assert!(matches!(
        role_holders(tx.as_ref(), &realm, reader, RoleHolding::Effective, narrow).await,
        Err(ExpansionError::TooBroad)
    ));
    assert_eq!(
        member_groups(
            tx.as_ref(),
            realm.context(),
            staff,
            GroupMembers::Subtree,
            WIDE
        )
        .await
        .unwrap(),
        BTreeSet::from([staff, leads])
    );
    assert_eq!(
        member_groups(
            tx.as_ref(),
            realm.context(),
            sales,
            GroupMembers::Direct,
            WIDE
        )
        .await
        .unwrap(),
        BTreeSet::from([sales])
    );
}

#[tokio::test]
async fn roles_of_the_default_role_are_held_by_everyone() {
    let Setup {
        store,
        tenant,
        realm,
    } = setup().await;
    let tx = store.begin(tenant.context()).await.unwrap();
    let default_role = tx
        .roles()
        .get(realm.context(), realm.defaults.role_id.unwrap())
        .await
        .unwrap()
        .unwrap();
    let offline = default_role.composites.iter().next().copied().unwrap();
    assert_eq!(
        role_holders(tx.as_ref(), &realm, offline, RoleHolding::Effective, WIDE)
            .await
            .unwrap(),
        Holders::Everyone
    );
}
