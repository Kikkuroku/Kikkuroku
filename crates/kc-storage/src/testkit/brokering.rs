use std::collections::BTreeSet;
use std::time::Duration;

use kc_model::{
    AdminRoleMapping, Alias, FederatedIdentity, GrantOwner, IdentityProvider,
    IdentityProviderConfig, IdentityProviderLink, IdentityProviderMapper, IdentityProviderMapperId,
    IdpClaimToAttribute, IdpMapping, MembershipType, NameIdFormat, OrganizationDomain,
    ProviderSignatures, SamlBinding, SamlPrincipal, SamlProviderConfig, SamlService, Secret,
    SignedRequests, UserId, X509Certificate,
};
use url::Url;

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
    let saml = providers
        .create(IdentityProvider {
            config: IdentityProviderConfig::Saml(Box::new(SamlProviderConfig {
                entity_id: "https://idp.example/saml".to_owned(),
                single_sign_on: SamlService {
                    url: Url::parse("https://idp.example/sso").unwrap(),
                    binding: SamlBinding::HttpPost,
                },
                single_logout: Some(SamlService {
                    url: Url::parse("https://idp.example/slo").unwrap(),
                    binding: SamlBinding::HttpRedirect,
                }),
                certificates: vec![X509Certificate::new("MIIB")],
                signatures: ProviderSignatures::ResponseAndAssertion,
                requests: SignedRequests::Signed { algorithm: None },
                encrypted_assertions: true,
                name_id: Some(NameIdFormat::Persistent),
                principal: SamlPrincipal::Attribute {
                    name: "uid".to_owned(),
                },
                force_authn: true,
                clock_skew: Duration::from_secs(30),
            })),
            ..f.provider("saml")
        })
        .await
        .unwrap();
    assert_eq!(
        providers.get(f.realm, saml.id).await.unwrap(),
        Some(saml.clone())
    );
    assert!(providers.delete(f.realm, saml.id).await.unwrap());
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

const OWNER: &str = "corp";
const OTHER_PROVIDER: &str = "partner";
const RENAMED: &str = "corp-renamed";
const UNKNOWN_PROVIDER: &str = "nobody";
const OWNED_USER: &str = "jane";
const MAPPED_ROLE: &str = "mapped";
const ADMIN_GRANTED_ROLE: &str = "granted";
const MAPPED_GROUP: &str = "engineers";

/// Role grants and group memberships an identity provider owns: only it takes them away
/// through its own calls, explicit grants take them over, renaming the provider is refused
/// while it owns any, and deleting it leaves them without an owner.
pub async fn grants_owned_by_identity_providers(store: &dyn Store) {
    let f = Fixture::new(store, "acme").await;
    let tx = f.tx(store).await;
    let realm = f.realm;
    let owner = GrantOwner::IdentityProvider {
        alias: parse(OWNER),
    };
    let other = GrantOwner::IdentityProvider {
        alias: parse(OTHER_PROVIDER),
    };
    let unknown = GrantOwner::IdentityProvider {
        alias: parse(UNKNOWN_PROVIDER),
    };
    let corp = tx
        .identity_providers()
        .create(f.provider(OWNER))
        .await
        .unwrap();
    tx.identity_providers()
        .create(f.provider(OTHER_PROVIDER))
        .await
        .unwrap();
    let user = tx.users().create(f.user(OWNED_USER)).await.unwrap();
    let mapped = tx.roles().create(f.realm_role(MAPPED_ROLE)).await.unwrap();
    let granted = tx
        .roles()
        .create(f.realm_role(ADMIN_GRANTED_ROLE))
        .await
        .unwrap();
    let group = tx.groups().create(f.group(MAPPED_GROUP)).await.unwrap();
    let users = tx.users();

    users
        .grant_role_through(realm, user.id, mapped.id, &owner)
        .await
        .unwrap();
    users
        .join_group_through(realm, user.id, group.id, &owner)
        .await
        .unwrap();
    assert!(
        !users
            .revoke_role_through(realm, user.id, mapped.id, &other)
            .await
            .unwrap(),
        "another provider does not own the grant"
    );
    assert!(
        !users
            .leave_group_through(realm, user.id, group.id, &other)
            .await
            .unwrap()
    );
    assert!(
        users
            .revoke_role_through(realm, user.id, mapped.id, &owner)
            .await
            .unwrap()
    );
    assert!(
        users
            .leave_group_through(realm, user.id, group.id, &owner)
            .await
            .unwrap()
    );
    assert_eq!(
        users.role_mappings(realm, user.id).await.unwrap(),
        BTreeSet::new()
    );
    assert_eq!(
        users.group_memberships(realm, user.id).await.unwrap(),
        BTreeSet::new()
    );

    users.grant_role(realm, user.id, granted.id).await.unwrap();
    users
        .grant_role_through(realm, user.id, granted.id, &owner)
        .await
        .unwrap();
    assert!(
        !users
            .revoke_role_through(realm, user.id, granted.id, &owner)
            .await
            .unwrap(),
        "a grant held before keeps its owner"
    );
    users
        .grant_role_through(realm, user.id, mapped.id, &owner)
        .await
        .unwrap();
    users.grant_role(realm, user.id, mapped.id).await.unwrap();
    assert!(
        !users
            .revoke_role_through(realm, user.id, mapped.id, &owner)
            .await
            .unwrap(),
        "an explicit grant takes the grant over"
    );
    users
        .join_group_through(realm, user.id, group.id, &owner)
        .await
        .unwrap();
    users.join_group(realm, user.id, group.id).await.unwrap();
    assert!(
        !users
            .leave_group_through(realm, user.id, group.id, &owner)
            .await
            .unwrap()
    );
    assert!(users.revoke_role(realm, user.id, mapped.id).await.unwrap());
    assert!(users.leave_group(realm, user.id, group.id).await.unwrap());

    assert_kind(
        users
            .grant_role_through(realm, user.id, mapped.id, &unknown)
            .await,
        ErrorKind::InvalidReference,
    );
    assert_kind(
        users
            .join_group_through(realm, user.id, group.id, &unknown)
            .await,
        ErrorKind::InvalidReference,
    );

    users
        .grant_role_through(realm, user.id, mapped.id, &owner)
        .await
        .unwrap();
    assert_kind(
        tx.identity_providers()
            .update(IdentityProvider {
                alias: parse(RENAMED),
                ..corp.clone()
            })
            .await,
        ErrorKind::Constraint,
    );
    assert!(
        tx.identity_providers()
            .delete(realm, corp.id)
            .await
            .unwrap()
    );
    tx.identity_providers()
        .create(f.provider(OWNER))
        .await
        .unwrap();
    assert!(
        !users
            .revoke_role_through(realm, user.id, mapped.id, &owner)
            .await
            .unwrap(),
        "a deleted provider's grants have no owner"
    );
    assert!(
        users
            .role_mappings(realm, user.id)
            .await
            .unwrap()
            .contains(&mapped.id)
    );
    tx.commit().await.unwrap();
}
