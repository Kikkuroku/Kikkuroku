use std::collections::BTreeSet;

use kc_model::realm::RealmDefaults;
use kc_model::vocabulary::role::DEFAULT_ROLES_PREFIX;
use kc_model::{ClientScope, Group, Realm, Role, RoleContainer, RoleId, RoleName};

use super::{Fixture, assert_kind, parse};
use crate::{ErrorKind, Page, Store};

pub async fn roles(store: &dyn Store) {
    let f = Fixture::new(store, "acme").await;
    let tx = f.tx(store).await;
    let roles = tx.roles();

    let client = tx.clients().create(f.client("app")).await.unwrap();
    let admin = roles.create(f.realm_role("admin")).await.unwrap();
    let client_admin = roles
        .create(Role::client_role(
            RoleId::generate(),
            f.realm,
            client.id,
            parse("admin"),
        ))
        .await
        .unwrap();
    assert_kind(
        roles.create(f.realm_role("admin")).await,
        ErrorKind::Duplicate,
    );
    let admin_name: RoleName = parse("admin");
    let by_name = |container| roles.get_by_name(f.realm, container, &admin_name);
    assert_eq!(
        by_name(RoleContainer::Realm).await.unwrap().map(|r| r.id),
        Some(admin.id)
    );
    assert_eq!(
        by_name(RoleContainer::Client(client.id))
            .await
            .unwrap()
            .map(|r| r.id),
        Some(client_admin.id)
    );

    let composite = roles
        .create(
            f.realm_role(&format!("{DEFAULT_ROLES_PREFIX}main"))
                .with_composites([admin.id, client_admin.id]),
        )
        .await
        .unwrap();
    assert_kind(
        roles
            .update(composite.clone().with_composites([composite.id]))
            .await,
        ErrorKind::Constraint,
    );
    assert_kind(
        roles
            .update(Role {
                container: RoleContainer::Client(client.id),
                ..admin.clone()
            })
            .await,
        ErrorKind::Constraint,
    );
    let listed = roles
        .list(f.realm, RoleContainer::Realm, Some("DEFAULT"), Page::ALL)
        .await
        .unwrap();
    assert_eq!(
        listed.into_iter().map(|r| r.id).collect::<Vec<_>>(),
        [composite.id]
    );
    assert_eq!(
        roles
            .get_many(f.realm, &BTreeSet::from([admin.id, RoleId::generate()]))
            .await
            .unwrap()
            .len(),
        1
    );

    let group = tx
        .groups()
        .create(f.group("admins").with_roles([admin.id]))
        .await
        .unwrap();
    let scope = tx
        .client_scopes()
        .create(ClientScope {
            scope_mappings: BTreeSet::from([admin.id]),
            ..f.scope("roles")
        })
        .await
        .unwrap();
    let organization = tx
        .organizations()
        .create(f.organization("Acme", "acme"))
        .await
        .unwrap();
    let support = tx
        .groups()
        .create(
            f.group("support")
                .in_organization(organization.id)
                .with_roles([admin.id]),
        )
        .await
        .unwrap();
    tx.groups().create(f.group("others")).await.unwrap();
    let holders = |page| tx.groups().groups_with_role(f.realm, admin.id, page);
    assert_eq!(
        holders(Page::ALL)
            .await
            .unwrap()
            .into_iter()
            .map(|g| g.id)
            .collect::<Vec<_>>(),
        [group.id, support.id]
    );
    assert_eq!(
        holders(Page::new(1, 1)).await.unwrap(),
        std::slice::from_ref(&support)
    );
    let user = tx.users().create(f.user("alice")).await.unwrap();
    tx.users()
        .grant_role(f.realm, user.id, admin.id)
        .await
        .unwrap();
    let realm = tx.realms().get(f.realm).await.unwrap().unwrap();
    tx.realms()
        .update(Realm {
            defaults: RealmDefaults {
                role_id: Some(admin.id),
                ..RealmDefaults::default()
            },
            ..realm
        })
        .await
        .unwrap();
    assert_eq!(
        tx.users()
            .users_with_role(f.realm, admin.id, Page::ALL)
            .await
            .unwrap()
            .len(),
        1
    );

    assert!(roles.delete(f.realm, admin.id).await.unwrap());
    assert_eq!(holders(Page::ALL).await.unwrap(), Vec::<Group>::new());
    let composite = roles.get(f.realm, composite.id).await.unwrap().unwrap();
    assert_eq!(composite.composites, BTreeSet::from([client_admin.id]));
    assert!(
        tx.groups()
            .get(f.realm, group.id)
            .await
            .unwrap()
            .unwrap()
            .role_mappings
            .is_empty()
    );
    assert!(
        tx.client_scopes()
            .get(f.realm, scope.id)
            .await
            .unwrap()
            .unwrap()
            .scope_mappings
            .is_empty()
    );
    assert!(
        tx.users()
            .role_mappings(f.realm, user.id)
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
            .role_id
            .is_none()
    );
}

mod supervision_names {
    pub(super) const TENANT: &str = "acme";
    pub(super) const LEAD: &str = "lead";
    pub(super) const MEMBER: &str = "member";
    pub(super) const GUEST: &str = "guest";
    pub(super) const APP: &str = "app";
}

pub async fn role_supervision(store: &dyn Store) {
    use supervision_names::{APP, GUEST, LEAD, MEMBER, TENANT};

    let f = Fixture::new(store, TENANT).await;
    let tx = f.tx(store).await;
    let roles = tx.roles();
    let client = tx.clients().create(f.client(APP)).await.unwrap();
    let member = roles.create(f.realm_role(MEMBER)).await.unwrap();
    let guest = roles
        .create(Role::client_role(
            RoleId::generate(),
            f.realm,
            client.id,
            parse(GUEST),
        ))
        .await
        .unwrap();
    let lead = roles
        .create(f.realm_role(LEAD).with_supervised([member.id, guest.id]))
        .await
        .unwrap();
    assert_eq!(
        roles
            .get(f.realm, lead.id)
            .await
            .unwrap()
            .unwrap()
            .supervises,
        BTreeSet::from([member.id, guest.id])
    );
    assert_kind(
        roles
            .update(lead.clone().with_supervised([RoleId::generate()]))
            .await,
        ErrorKind::InvalidReference,
    );
    let lead = roles
        .update(Role {
            supervises: BTreeSet::from([member.id]),
            ..lead
        })
        .await
        .unwrap();
    let selfish = roles
        .update(member.clone().with_supervised([member.id]))
        .await
        .unwrap();
    assert_eq!(selfish.supervises, BTreeSet::from([member.id]));
    assert_eq!(
        roles
            .get_many(f.realm, &BTreeSet::from([lead.id]))
            .await
            .unwrap()
            .into_iter()
            .map(|role| role.supervises)
            .collect::<Vec<_>>(),
        [BTreeSet::from([member.id])]
    );

    assert!(roles.delete(f.realm, member.id).await.unwrap());
    assert!(
        roles
            .get(f.realm, lead.id)
            .await
            .unwrap()
            .unwrap()
            .supervises
            .is_empty(),
        "deleting a supervised role unlinks it"
    );
}
