use chrono::Duration;
use kc_model::{
    ClientId, IdentityProviderId, IdentityProviderLink, InvitationStatus, InvitationTarget,
    MembershipType, Organization, OrganizationAdmin, OrganizationDomain, OrganizationId,
    OrganizationInvitation, OrganizationInvitationId, OrganizationMember, UserId,
};

use super::{Fixture, assert_kind, at, parse};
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
    let corp = tx
        .identity_providers()
        .create(f.provider("corp"))
        .await
        .unwrap();
    let initech = organizations
        .create(
            f.organization("Initech", "initech")
                .with_identity_provider(corp.id, IdentityProviderLink::default()),
        )
        .await
        .unwrap();
    assert_eq!(
        organizations
            .linked_to(f.realm, corp.id)
            .await
            .unwrap()
            .into_iter()
            .map(|o| o.id)
            .collect::<Vec<_>>(),
        [initech.id]
    );
    assert_eq!(
        organizations
            .linked_to(f.realm, IdentityProviderId::generate())
            .await
            .unwrap(),
        Vec::<Organization>::new()
    );
    assert!(organizations.delete(f.realm, initech.id).await.unwrap());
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
    let joined = OrganizationMember::new(acme.id, alice.id, MembershipType::Unmanaged);
    assert_eq!(
        organizations
            .membership(f.realm, acme.id, alice.id)
            .await
            .unwrap(),
        Some(joined.clone())
    );
    let appointed = joined
        .with_membership_type(MembershipType::Managed)
        .with_admin(Some(OrganizationAdmin::Manage));
    assert!(
        organizations
            .update_member(f.realm, appointed.clone())
            .await
            .unwrap()
    );
    assert!(
        !organizations
            .update_member(
                f.realm,
                OrganizationMember::new(acme.id, UserId::generate(), MembershipType::Managed),
            )
            .await
            .unwrap()
    );
    assert_eq!(
        organizations
            .members(f.realm, acme.id, Page::ALL)
            .await
            .unwrap(),
        std::slice::from_ref(&appointed)
    );
    let ordered = |a: OrganizationId, b: OrganizationId| if a < b { [a, b] } else { [b, a] };
    assert_eq!(
        organizations
            .memberships_of(f.realm, alice.id)
            .await
            .unwrap()
            .into_iter()
            .map(|member| member.organization_id)
            .collect::<Vec<_>>(),
        ordered(acme.id, globex.id)
    );
    assert!(
        organizations
            .update_member(f.realm, appointed.with_admin(None))
            .await
            .unwrap()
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
    assert_eq!(
        organizations
            .memberships_of(f.realm, alice.id)
            .await
            .unwrap(),
        Vec::<OrganizationMember>::new()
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

pub async fn organization_invitations(store: &dyn Store) {
    let f = Fixture::new(store, "acme").await;
    let tx = f.tx(store).await;
    let invitations = tx.organization_invitations();
    let acme = tx
        .organizations()
        .create(f.organization("Acme", "acme"))
        .await
        .unwrap();
    let globex = tx
        .organizations()
        .create(f.organization("Globex", "globex"))
        .await
        .unwrap();
    let target = InvitationTarget {
        client_id: ClientId::generate(),
        redirect_uri: parse("https://app.example.com/welcome"),
    };
    let invite = |organization, email: &str| {
        OrganizationInvitation::new(
            OrganizationInvitationId::generate(),
            f.realm,
            organization,
            parse(email),
            target.clone(),
            at(),
            at() + Duration::hours(12),
        )
    };

    let bob = invitations
        .create(invite(acme.id, "bob@example.com"))
        .await
        .unwrap();
    invitations
        .create(invite(acme.id, "carol@example.com"))
        .await
        .unwrap();
    let bob_at_globex = invitations
        .create(invite(globex.id, "bob@example.com"))
        .await
        .unwrap();
    assert_kind(
        invitations.create(invite(acme.id, "BOB@example.com")).await,
        ErrorKind::Duplicate,
    );
    assert_kind(
        invitations
            .create(invite(OrganizationId::generate(), "dave@example.com"))
            .await,
        ErrorKind::InvalidReference,
    );

    let found = invitations
        .get_by_email(f.realm, acme.id, &parse("bob@example.com"))
        .await
        .unwrap();
    assert_eq!(found.as_ref(), Some(&bob));
    let named = invitations
        .update(
            bob.clone()
                .with_names(Some("Bob".to_owned()), Some("Builder".to_owned())),
        )
        .await
        .unwrap();
    assert_eq!(invitations.get(f.realm, bob.id).await.unwrap(), Some(named));
    let emails: Vec<String> = invitations
        .list_for_organization(f.realm, acme.id, Page::ALL)
        .await
        .unwrap()
        .into_iter()
        .map(|i| i.email.into())
        .collect();
    assert_eq!(emails, ["bob@example.com", "carol@example.com"]);

    let renewed = invitations
        .update(
            bob.clone()
                .renewed(at() + Duration::days(1), at() + Duration::days(2)),
        )
        .await
        .unwrap();
    assert_eq!(
        renewed.status(at() + Duration::days(1)),
        InvitationStatus::Pending
    );
    assert_kind(
        invitations
            .update(OrganizationInvitation {
                organization_id: globex.id,
                ..renewed
            })
            .await,
        ErrorKind::Constraint,
    );

    assert!(tx.organizations().delete(f.realm, acme.id).await.unwrap());
    assert!(invitations.get(f.realm, bob.id).await.unwrap().is_none());
    assert!(
        invitations
            .get(f.realm, bob_at_globex.id)
            .await
            .unwrap()
            .is_some()
    );
    assert!(invitations.delete(f.realm, bob_at_globex.id).await.unwrap());
    assert!(!invitations.delete(f.realm, bob_at_globex.id).await.unwrap());

    let expiring = invitations
        .create(invite(globex.id, "erin@example.com"))
        .await
        .unwrap();
    let lasting = invitations
        .create(invite(globex.id, "frank@example.com").renewed(at(), at() + Duration::days(2)))
        .await
        .unwrap();
    assert_eq!(
        invitations
            .purge(at() + Duration::hours(11), u64::MAX)
            .await
            .unwrap(),
        0
    );
    assert_eq!(
        invitations
            .purge(at() + Duration::hours(12), u64::MAX)
            .await
            .unwrap(),
        1
    );
    assert!(
        invitations
            .get(f.realm, expiring.id)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        invitations
            .get(f.realm, lasting.id)
            .await
            .unwrap()
            .is_some()
    );
}
