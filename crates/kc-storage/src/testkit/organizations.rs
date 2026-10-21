use std::collections::BTreeSet;

use kc_model::{MembershipType, Organization, OrganizationDomain, OrganizationId, UserId};

use super::{Fixture, assert_kind, parse};
use crate::{ErrorKind, Page, Store};

pub async fn organizations(store: &dyn Store) {
    let f = Fixture::new(store, "acme").await;
    let tx = f.tx(store).await;
    let organizations = tx.organizations();

    let acme = organizations
        .create(
            f.organization("Acme", "acme")
                .with_domain(parse("Acme.com"), OrganizationDomain::default()),
        )
        .await
        .unwrap();
    let globex = organizations
        .create(f.organization("Globex", "globex"))
        .await
        .unwrap();
    assert_kind(
        organizations.create(f.organization("Other", "acme")).await,
        ErrorKind::Duplicate,
    );
    assert_kind(
        organizations.create(f.organization("Acme", "acme-2")).await,
        ErrorKind::Duplicate,
    );
    assert_kind(
        organizations
            .update(
                globex
                    .clone()
                    .with_domain(parse("acme.com"), OrganizationDomain::default()),
            )
            .await,
        ErrorKind::Duplicate,
    );

    let by_domain = organizations
        .get_by_domain(f.realm, &parse("ACME.COM"))
        .await
        .unwrap();
    assert_eq!(by_domain.map(|o| o.id), Some(acme.id));
    assert_eq!(
        organizations
            .get_by_alias(f.realm, &parse("globex"))
            .await
            .unwrap()
            .map(|o| o.id),
        Some(globex.id)
    );
    let found = organizations
        .search(f.realm, Some("glob"), Page::ALL)
        .await
        .unwrap();
    assert_eq!(
        found.into_iter().map(|o| o.id).collect::<Vec<_>>(),
        [globex.id]
    );
    assert_eq!(organizations.count(f.realm).await.unwrap(), 2);
    let renamed = organizations
        .update(Organization {
            description: Some("ACME".into()),
            ..acme.clone()
        })
        .await
        .unwrap();
    assert_eq!(renamed.description.as_deref(), Some("ACME"));

    let alice = tx.users().create(f.user("alice")).await.unwrap();
    assert!(
        organizations
            .add_member(f.realm, acme.id, alice.id, MembershipType::Unmanaged)
            .await
            .unwrap()
    );
    assert!(
        !organizations
            .add_member(f.realm, acme.id, alice.id, MembershipType::Managed)
            .await
            .unwrap()
    );
    assert!(
        organizations
            .add_member(f.realm, globex.id, alice.id, MembershipType::Managed)
            .await
            .unwrap()
    );
    assert_eq!(
        organizations
            .membership(f.realm, acme.id, alice.id)
            .await
            .unwrap(),
        Some(MembershipType::Unmanaged)
    );
    assert_eq!(
        organizations
            .organizations_of(f.realm, alice.id)
            .await
            .unwrap(),
        BTreeSet::from([acme.id, globex.id])
    );
    assert_eq!(
        organizations
            .members(f.realm, acme.id, Page::ALL)
            .await
            .unwrap()
            .len(),
        1
    );
    assert!(
        organizations
            .remove_member(f.realm, globex.id, alice.id)
            .await
            .unwrap()
    );
    assert_kind(
        organizations
            .add_member(
                f.realm,
                OrganizationId::generate(),
                alice.id,
                MembershipType::Managed,
            )
            .await,
        ErrorKind::NotFound,
    );
    assert_kind(
        organizations
            .add_member(
                f.realm,
                acme.id,
                UserId::generate(),
                MembershipType::Managed,
            )
            .await,
        ErrorKind::InvalidReference,
    );

    let team = tx
        .groups()
        .create(f.group("team").in_organization(acme.id))
        .await
        .unwrap();
    let sub_team = tx
        .groups()
        .create(Fixture::subgroup(&team, "sub"))
        .await
        .unwrap();

    assert!(organizations.delete(f.realm, acme.id).await.unwrap());
    assert!(
        organizations
            .organizations_of(f.realm, alice.id)
            .await
            .unwrap()
            .is_empty()
    );
    assert!(tx.groups().get(f.realm, team.id).await.unwrap().is_none());
    assert!(
        tx.groups()
            .get(f.realm, sub_team.id)
            .await
            .unwrap()
            .is_none()
    );
    assert!(tx.users().get(f.realm, alice.id).await.unwrap().is_some());
}
