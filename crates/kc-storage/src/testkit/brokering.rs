use kc_model::{
    AdminRoleMapping, Alias, FederatedIdentity, IdentityProvider, IdentityProviderLink,
    IdentityProviderMapper, IdentityProviderMapperId, IdpClaimToAttribute, IdpMapping,
    MembershipType, OrganizationDomain, Secret, UserId,
};

use super::{Fixture, assert_kind, parse};
use crate::{ErrorKind, Page, Store};

pub async fn identity_providers_and_federated_identities(store: &dyn Store) {
    let f = Fixture::new(store, "acme").await;
    let tx = f.tx(store).await;
    let providers = tx.identity_providers();
    let identities = tx.federated_identities();

    let google = providers
        .create(IdentityProvider {
            admin_roles: AdminRoleMapping::Allowed,
            ..f.provider("google")
        })
        .await
        .unwrap();
    assert_eq!(
        providers
            .get_by_alias(f.realm, &parse("google"))
            .await
            .unwrap(),
        Some(google.clone())
    );
    providers.create(f.provider("github")).await.unwrap();
    assert_kind(
        providers.create(f.provider("google")).await,
        ErrorKind::Duplicate,
    );
    let aliases: Vec<String> = providers
        .list(f.realm, None, Page::ALL)
        .await
        .unwrap()
        .into_iter()
        .map(|p| p.alias.into())
        .collect();
    assert_eq!(aliases, ["github", "google"]);
    assert_eq!(
        providers
            .list(f.realm, Some("GOO"), Page::ALL)
            .await
            .unwrap()
            .len(),
        1
    );
    assert_eq!(providers.count(f.realm).await.unwrap(), 2);

    let mapper = |provider: &str| {
        IdentityProviderMapper::new(
            IdentityProviderMapperId::generate(),
            f.realm,
            parse(provider),
            parse("email"),
            IdpMapping::ClaimToAttribute(IdpClaimToAttribute {
                claim: parse("email"),
                attribute: parse("email"),
            }),
        )
    };
    let email_mapper = tx
        .identity_provider_mappers()
        .create(mapper("google"))
        .await
        .unwrap();
    assert_eq!(
        tx.identity_provider_mappers()
            .get(f.realm, email_mapper.id)
            .await
            .unwrap(),
        Some(email_mapper.clone())
    );
    assert_kind(
        tx.identity_provider_mappers().create(mapper("nope")).await,
        ErrorKind::InvalidReference,
    );
    assert_kind(
        tx.identity_provider_mappers()
            .create(mapper("google"))
            .await,
        ErrorKind::Duplicate,
    );
    let github_mapper = tx
        .identity_provider_mappers()
        .create(mapper("github"))
        .await
        .unwrap();
    assert_kind(
        tx.identity_provider_mappers()
            .update(IdentityProviderMapper {
                identity_provider: parse("google"),
                ..github_mapper.clone()
            })
            .await,
        ErrorKind::Duplicate,
    );
    assert!(
        tx.identity_provider_mappers()
            .delete(f.realm, github_mapper.id)
            .await
            .unwrap()
    );
    assert_eq!(
        tx.identity_provider_mappers()
            .list_for_provider(f.realm, &parse("google"))
            .await
            .unwrap()
            .len(),
        1
    );

    let alice = tx.users().create(f.user("alice")).await.unwrap();
    let bob = tx.users().create(f.user("bob")).await.unwrap();
    let link = |user: UserId, provider: &str, subject: &str| {
        FederatedIdentity::new(f.realm, user, parse(provider), subject)
    };
    identities
        .create(link(alice.id, "google", "g-1"))
        .await
        .unwrap();
    identities
        .create(link(alice.id, "github", "gh-1"))
        .await
        .unwrap();
    assert_kind(
        identities.create(link(alice.id, "google", "g-2")).await,
        ErrorKind::Duplicate,
    );
    assert_kind(
        identities.create(link(bob.id, "google", "g-1")).await,
        ErrorKind::Duplicate,
    );
    assert_kind(
        identities.create(link(bob.id, "facebook", "f-1")).await,
        ErrorKind::InvalidReference,
    );
    let google_alias: Alias = parse("google");
    let found = identities
        .get_by_subject(f.realm, &google_alias, "g-1")
        .await
        .unwrap();
    assert_eq!(found.map(|fi| fi.user_id), Some(alice.id));
    let linked: Vec<String> = identities
        .list_for_user(f.realm, alice.id)
        .await
        .unwrap()
        .into_iter()
        .map(|fi| fi.identity_provider.into())
        .collect();
    assert_eq!(linked, ["github", "google"]);
    identities
        .update(link(alice.id, "google", "g-1").with_token(Secret::new("token")))
        .await
        .unwrap();

    assert_kind(
        providers
            .update(IdentityProvider {
                alias: parse("google-workspace"),
                ..google.clone()
            })
            .await,
        ErrorKind::Constraint,
    );

    let organization = tx
        .organizations()
        .create(
            f.organization("Acme", "acme")
                .with_identity_provider(
                    google.id,
                    IdentityProviderLink {
                        auto_membership: true,
                        membership_type: MembershipType::Managed,
                    },
                )
                .with_domain(
                    parse("acme.com"),
                    OrganizationDomain {
                        identity_provider: Some(google.id),
                        ..OrganizationDomain::default()
                    },
                ),
        )
        .await
        .unwrap();

    assert!(providers.delete(f.realm, google.id).await.unwrap());
    assert!(
        tx.identity_provider_mappers()
            .get(f.realm, email_mapper.id)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        identities
            .get(f.realm, alice.id, &google_alias)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        identities
            .get(f.realm, alice.id, &parse("github"))
            .await
            .unwrap()
            .is_some()
    );
    let organization = tx
        .organizations()
        .get(f.realm, organization.id)
        .await
        .unwrap()
        .unwrap();
    assert!(organization.identity_providers.is_empty());
    assert!(
        organization
            .domains
            .values()
            .all(|domain| domain.identity_provider.is_none())
    );
}
