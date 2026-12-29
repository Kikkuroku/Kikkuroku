use std::collections::{BTreeMap, BTreeSet};

use kc_core::{AuthorizationFacts, StoredFacts, default_keys, provision_tenant, supervised_roles};
use kc_model::{
    Group, GroupId, Realm, RealmId, Role, RoleId, Tenant, TenantId, Timestamp, User, UserId,
};
use kc_storage::{Store, TenantTransaction};
use kc_storage_memory::MemoryStore;

const TENANT: &str = "acme";
const REALM: &str = "main";
const HEAD: &str = "head";
const LEAD: &str = "lead";
const MEMBER: &str = "member";
const INTERN: &str = "intern";
const STAFF: &str = "staff";
const LEADS: &str = "leads";
const ALICE: &str = "alice";
const BOB: &str = "bob";

async fn setup() -> (MemoryStore, Tenant, Realm) {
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
    (store, tenant, realm)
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

async fn user(tx: &dyn TenantTransaction, realm: &Realm, name: &str) -> UserId {
    tx.users()
        .create(User::new(
            UserId::generate(),
            realm.context(),
            name.parse().unwrap(),
            Timestamp::now(),
        ))
        .await
        .unwrap()
        .id
}

#[tokio::test]
async fn supervision_is_transitive_from_every_effective_role() {
    let (store, tenant, realm) = setup().await;
    let tx = store.begin(tenant.context()).await.unwrap();
    let context = realm.context();
    let intern = role(tx.as_ref(), &realm, INTERN, &[]).await;
    let member = role(tx.as_ref(), &realm, MEMBER, &[]).await;
    let lead = role(tx.as_ref(), &realm, LEAD, &[]).await;
    let stored = |id| tx.roles().get(context, id);
    tx.roles()
        .update(
            stored(lead)
                .await
                .unwrap()
                .unwrap()
                .with_supervised([member]),
        )
        .await
        .unwrap();
    tx.roles()
        .update(
            stored(member)
                .await
                .unwrap()
                .unwrap()
                .with_supervised([intern]),
        )
        .await
        .unwrap();
    let head = role(tx.as_ref(), &realm, HEAD, &[lead]).await;
    let alice = user(tx.as_ref(), &realm, ALICE).await;
    tx.users().grant_role(context, alice, head).await.unwrap();

    let supervised = supervised_roles(tx.as_ref(), context, alice).await.unwrap();
    assert_eq!(supervised, BTreeSet::from([member, intern]));

    tx.roles()
        .update(
            stored(intern)
                .await
                .unwrap()
                .unwrap()
                .with_supervised([lead]),
        )
        .await
        .unwrap();
    let supervised = supervised_roles(tx.as_ref(), context, alice).await.unwrap();
    assert_eq!(
        supervised,
        BTreeSet::from([lead, member, intern]),
        "cycles end where they began"
    );
    let bob = user(tx.as_ref(), &realm, BOB).await;
    assert_eq!(
        supervised_roles(tx.as_ref(), context, bob).await.unwrap(),
        BTreeSet::new()
    );
}

#[tokio::test]
async fn held_roles_are_direct_and_group_mappings_unexpanded() {
    let (store, tenant, realm) = setup().await;
    let tx = store.begin(tenant.context()).await.unwrap();
    let context = realm.context();
    let intern = role(tx.as_ref(), &realm, INTERN, &[]).await;
    let member = role(tx.as_ref(), &realm, MEMBER, &[intern]).await;
    let lead = role(tx.as_ref(), &realm, LEAD, &[]).await;
    let staff = tx
        .groups()
        .create(Group {
            role_mappings: BTreeSet::from([lead]),
            ..Group::new(GroupId::generate(), context, STAFF.parse().unwrap())
        })
        .await
        .unwrap();
    let leads = tx
        .groups()
        .create(Group::child_of(
            &staff,
            GroupId::generate(),
            LEADS.parse().unwrap(),
        ))
        .await
        .unwrap();
    let alice = user(tx.as_ref(), &realm, ALICE).await;
    let bob = user(tx.as_ref(), &realm, BOB).await;
    tx.users().grant_role(context, alice, member).await.unwrap();
    tx.users()
        .join_group(context, alice, leads.id)
        .await
        .unwrap();

    let held = StoredFacts(tx.as_ref())
        .held_roles_of(context, &BTreeSet::from([alice, bob]))
        .await
        .unwrap();
    assert_eq!(
        held,
        BTreeMap::from([
            (alice, BTreeSet::from([member, lead])),
            (bob, BTreeSet::new()),
        ]),
        "composites and the default role are left out"
    );
}
