use std::collections::BTreeSet;

use kc_model::realm::RealmDefaults;
use kc_model::{GroupId, Realm, RealmId, Role, RoleId};

use super::{Fixture, assert_kind, parse};
use crate::{ErrorKind, Store};

pub async fn realm_crud_and_cascade(store: &dyn Store) {
    let f = Fixture::new(store, "acme").await;
    let tx = f.tx(store).await;
    let realms = tx.realms();

    assert_kind(
        realms
            .create(Realm::new(RealmId::generate(), f.tenant, parse("main")))
            .await,
        ErrorKind::Duplicate,
    );
    let other = realms
        .create(Realm::new(RealmId::generate(), f.tenant, parse("other")))
        .await
        .unwrap();
    let names: Vec<String> = realms
        .list()
        .await
        .unwrap()
        .into_iter()
        .map(|r| r.name.into())
        .collect();
    assert_eq!(names, ["main", "other"]);
    let premature = Realm {
        defaults: RealmDefaults {
            group_ids: BTreeSet::from([GroupId::generate()]),
            ..RealmDefaults::default()
        },
        ..Realm::new(RealmId::generate(), f.tenant, parse("premature"))
    };
    assert_kind(realms.create(premature).await, ErrorKind::InvalidReference);

    let client = tx.clients().create(f.client("app")).await.unwrap();
    let role = tx.roles().create(f.realm_role("admin")).await.unwrap();
    let group = tx.groups().create(f.group("staff")).await.unwrap();
    let user = tx.users().create(f.user("alice")).await.unwrap();
    tx.users()
        .grant_role(f.realm, user.id, role.id)
        .await
        .unwrap();
    let realm = realms.get(f.realm).await.unwrap().unwrap();
    let wired = realms
        .update(Realm {
            defaults: RealmDefaults {
                role_id: Some(role.id),
                group_ids: BTreeSet::from([group.id]),
                ..RealmDefaults::default()
            },
            ..realm
        })
        .await
        .unwrap();
    let foreign = tx
        .roles()
        .create(Role::realm_role(
            RoleId::generate(),
            other.context(),
            parse("foreign"),
        ))
        .await
        .unwrap();
    let pointing_outside = Realm {
        defaults: RealmDefaults {
            role_id: Some(foreign.id),
            ..wired.defaults.clone()
        },
        ..wired.clone()
    };
    assert_kind(
        realms.update(pointing_outside).await,
        ErrorKind::InvalidReference,
    );

    assert!(realms.delete(f.realm).await.unwrap());
    assert!(!realms.delete(f.realm).await.unwrap());
    assert!(realms.get(f.realm).await.unwrap().is_none());
    assert!(
        tx.clients()
            .get(f.realm, client.id)
            .await
            .unwrap()
            .is_none()
    );
    assert!(tx.roles().get(f.realm, role.id).await.unwrap().is_none());
    assert!(tx.groups().get(f.realm, group.id).await.unwrap().is_none());
    assert!(tx.users().get(f.realm, user.id).await.unwrap().is_none());
    assert!(
        tx.roles()
            .get(other.context(), foreign.id)
            .await
            .unwrap()
            .is_some()
    );
    tx.commit().await.unwrap();
}
