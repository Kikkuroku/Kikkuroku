use std::collections::BTreeSet;

use kc_model::realm::RealmDefaults;
use kc_model::{Group, GroupId, Realm};

use super::{Fixture, assert_kind};
use crate::{ErrorKind, GroupParent, Page, Store};

pub async fn groups(store: &dyn Store) {
    let f = Fixture::new(store, "acme").await;
    let tx = f.tx(store).await;
    let groups = tx.groups();

    let engineering = groups.create(f.group("engineering")).await.unwrap();
    let backend = groups
        .create(Fixture::subgroup(&engineering, "backend"))
        .await
        .unwrap();
    let rust = groups
        .create(Fixture::subgroup(&backend, "rust"))
        .await
        .unwrap();
    let sales = groups.create(f.group("sales")).await.unwrap();
    assert_kind(
        groups
            .create(Fixture::subgroup(&engineering, "backend"))
            .await,
        ErrorKind::Duplicate,
    );
    groups
        .create(Fixture::subgroup(&sales, "backend"))
        .await
        .unwrap();
    assert_kind(
        groups
            .create(Group {
                parent_id: Some(GroupId::generate()),
                ..f.group("orphan")
            })
            .await,
        ErrorKind::InvalidReference,
    );

    assert_eq!(
        groups.path(f.realm, rust.id).await.unwrap().as_deref(),
        Some("/engineering/backend/rust")
    );
    let top: Vec<String> = groups
        .list_children(f.realm, GroupParent::Realm, None, Page::ALL)
        .await
        .unwrap()
        .into_iter()
        .map(|g| g.name.into())
        .collect();
    assert_eq!(top, ["engineering", "sales"]);
    let children = groups
        .list_children(f.realm, GroupParent::Group(engineering.id), None, Page::ALL)
        .await
        .unwrap();
    assert_eq!(
        children.into_iter().map(|g| g.id).collect::<Vec<_>>(),
        [backend.id]
    );
    assert_eq!(
        groups
            .search(f.realm, "BACK", Page::ALL)
            .await
            .unwrap()
            .len(),
        2
    );
    assert_eq!(groups.count(f.realm, true).await.unwrap(), 2);
    assert_eq!(groups.count(f.realm, false).await.unwrap(), 5);

    assert_kind(
        groups
            .update(Group {
                parent_id: Some(rust.id),
                ..engineering.clone()
            })
            .await,
        ErrorKind::Constraint,
    );
    let moved = groups
        .update(Group {
            parent_id: None,
            ..rust.clone()
        })
        .await
        .unwrap();
    assert_eq!(
        groups.path(f.realm, rust.id).await.unwrap().as_deref(),
        Some("/rust")
    );
    groups
        .update(Group {
            parent_id: Some(backend.id),
            ..moved
        })
        .await
        .unwrap();

    let organization = tx
        .organizations()
        .create(f.organization("Acme", "acme"))
        .await
        .unwrap();
    let org_group = groups
        .create(f.group("engineering").in_organization(organization.id))
        .await
        .unwrap();
    assert_kind(
        groups
            .create(Group {
                organization_id: None,
                ..Fixture::subgroup(&org_group, "mixed")
            })
            .await,
        ErrorKind::Constraint,
    );
    assert_kind(
        groups
            .update(sales.clone().in_organization(organization.id))
            .await,
        ErrorKind::Constraint,
    );
    assert_eq!(groups.count(f.realm, true).await.unwrap(), 2);
    let org_top = groups
        .list_children(
            f.realm,
            GroupParent::Organization(organization.id),
            None,
            Page::ALL,
        )
        .await
        .unwrap();
    assert_eq!(
        org_top.into_iter().map(|g| g.id).collect::<Vec<_>>(),
        [org_group.id]
    );

    let user = tx.users().create(f.user("alice")).await.unwrap();
    tx.users()
        .join_group(f.realm, user.id, rust.id)
        .await
        .unwrap();
    let realm = tx.realms().get(f.realm).await.unwrap().unwrap();
    tx.realms()
        .update(Realm {
            defaults: RealmDefaults {
                group_ids: BTreeSet::from([backend.id]),
                ..RealmDefaults::default()
            },
            ..realm
        })
        .await
        .unwrap();

    assert!(groups.delete(f.realm, engineering.id).await.unwrap());
    assert!(groups.get(f.realm, backend.id).await.unwrap().is_none());
    assert!(groups.get(f.realm, rust.id).await.unwrap().is_none());
    assert!(
        tx.users()
            .group_memberships(f.realm, user.id)
            .await
            .unwrap()
            .is_empty()
    );
    assert!(
        tx.realms()
            .get(f.realm)
            .await
            .unwrap()
            .unwrap()
            .defaults
            .group_ids
            .is_empty()
    );
    assert!(groups.get(f.realm, org_group.id).await.unwrap().is_some());
}

mod ancestry_names {
    pub(super) const TENANT: &str = "acme";
    pub(super) const STAFF: &str = "staff";
    pub(super) const LEADS: &str = "leads";
    pub(super) const INTERNS: &str = "interns";
}

pub async fn group_ancestors(store: &dyn Store) {
    use ancestry_names::{INTERNS, LEADS, STAFF, TENANT};

    let f = Fixture::new(store, TENANT).await;
    let tx = f.tx(store).await;
    let groups = tx.groups();
    let staff = groups.create(f.group(STAFF)).await.unwrap();
    let leads = groups
        .create(Fixture::subgroup(&staff, LEADS))
        .await
        .unwrap();
    let interns = groups
        .create(Fixture::subgroup(&leads, INTERNS))
        .await
        .unwrap();
    assert_eq!(
        groups.ancestors(f.realm, interns.id).await.unwrap(),
        [leads.id, staff.id],
        "nearest first"
    );
    assert_eq!(
        groups.ancestors(f.realm, staff.id).await.unwrap(),
        Vec::<GroupId>::new()
    );
    assert_eq!(
        groups
            .ancestors(f.realm, GroupId::generate())
            .await
            .unwrap(),
        Vec::<GroupId>::new()
    );
    groups
        .update(Group {
            parent_id: None,
            ..leads.clone()
        })
        .await
        .unwrap();
    assert_eq!(
        groups.ancestors(f.realm, interns.id).await.unwrap(),
        [leads.id],
        "moves change the ancestry"
    );
}
