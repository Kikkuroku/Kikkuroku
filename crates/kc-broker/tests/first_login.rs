mod common;

use common::{ALIAS, CLIENT_ID, Fixture, IDP, signed_in};
use kc_broker::testkit::FakeClientCheck;
use kc_broker::{Arrival, BrokerErrorKind, Refusal};
use kc_model::realm::SignatureAlgorithm;
use kc_model::{
    IdentityProvider, IdpClaimToAttribute, IdpClaimToRole, IdpHardcodedRole, IdpMapping,
    OidcProviderConfig, ProviderClientAuthentication, Role, RoleId, SyncMode, User, UserId,
};
use kc_oidc::Params;
use kc_oidc::vocabulary::param;
use serde_json::{Value, json};

fn jane() -> Value {
    json!({
        "sub": "u-1",
        "preferred_username": "jane",
        "email": "jane@corp.example",
        "email_verified": true,
        "given_name": "Jane",
        "family_name": "Doe",
        "groups": ["admins"],
        "department": "it",
    })
}

fn trusted(provider: IdentityProvider) -> IdentityProvider {
    IdentityProvider {
        trust_email: true,
        ..provider
    }
}

#[tokio::test]
async fn a_new_identity_creates_a_linked_user_with_mapped_roles_and_attributes() {
    let f = Fixture::new([jane()], trusted).await;
    let tx = f.tx().await;
    let admin = tx
        .roles()
        .create(Role::realm_role(
            RoleId::generate(),
            f.realm.context(),
            "admin".parse().unwrap(),
        ))
        .await
        .unwrap();
    tx.commit().await.unwrap();
    f.mapper(IdpMapping::ClaimToRole(IdpClaimToRole {
        claim: "groups".parse().unwrap(),
        value: "admins".to_owned(),
        role: admin.id,
    }))
    .await;
    f.mapper(IdpMapping::ClaimToAttribute(IdpClaimToAttribute {
        claim: "department".parse().unwrap(),
        attribute: "department".parse().unwrap(),
    }))
    .await;

    let user = signed_in(f.log_in("u-1").await);
    assert_eq!(user.username.as_str(), "jane");
    assert!(user.email.as_ref().unwrap().verified);
    assert_eq!(user.first_name.as_deref(), Some("Jane"));
    assert_eq!(user.attribute("department"), Some("it"));
    let tx = f.tx().await;
    let realm = f.realm.context();
    assert!(
        tx.users()
            .role_mappings(realm, user.id)
            .await
            .unwrap()
            .contains(&admin.id)
    );
    let link = tx
        .federated_identities()
        .get(realm, user.id, &ALIAS.parse().unwrap())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(link.subject, "u-1");
    assert_eq!(link.username.as_deref(), Some("jane"));

    let again = signed_in(f.log_in("u-1").await);
    assert_eq!(again.id, user.id);
}

#[tokio::test]
async fn forced_synchronization_updates_the_profile_on_later_logins() {
    let f = Fixture::new([jane()], |provider| IdentityProvider {
        sync_mode: SyncMode::Force,
        ..provider
    })
    .await;
    let user = signed_in(f.log_in("u-1").await);
    let tx = f.tx().await;
    tx.users()
        .update(User {
            first_name: Some("Old".to_owned()),
            ..user.clone()
        })
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let again = signed_in(f.log_in("u-1").await);
    assert_eq!(again.first_name.as_deref(), Some("Jane"));
    assert!(!again.email.unwrap().verified);
}

#[tokio::test]
async fn trusted_verified_emails_link_existing_accounts() {
    let f = Fixture::new([jane()], trusted).await;
    let existing = f
        .create_user(|realm| {
            User::new(
                UserId::generate(),
                realm.context(),
                "jdoe".parse().unwrap(),
                chrono::Utc::now(),
            )
            .with_email("jane@corp.example".parse().unwrap(), true)
        })
        .await;
    assert_eq!(signed_in(f.log_in("u-1").await).id, existing.id);
}

#[tokio::test]
async fn untrusted_or_unverified_matches_need_the_owner_to_sign_in() {
    let untrusted = Fixture::new([jane()], |provider| provider).await;
    let existing = untrusted
        .create_user(|realm| {
            User::new(
                UserId::generate(),
                realm.context(),
                "jdoe".parse().unwrap(),
                chrono::Utc::now(),
            )
            .with_email("jane@corp.example".parse().unwrap(), true)
        })
        .await;
    assert_eq!(
        untrusted.log_in("u-1").await,
        Arrival::Reauthenticate(existing)
    );

    let unverified = Fixture::new([jane()], trusted).await;
    let namesake = unverified
        .create_user(|realm| {
            User::new(
                UserId::generate(),
                realm.context(),
                "jane".parse().unwrap(),
                chrono::Utc::now(),
            )
            .with_email("other@corp.example".parse().unwrap(), false)
        })
        .await;
    let arrival = unverified.log_in("u-1").await;
    assert_eq!(arrival, Arrival::Reauthenticate(namesake.clone()));

    let (session, params) = unverified.answer("u-1").await;
    let identity = unverified.identify(session, &params).await.unwrap();
    let tx = unverified.tx().await;
    let linked = unverified
        .broker
        .link(
            unverified.context(tx.as_ref()),
            &unverified.provider,
            &identity,
            namesake.clone(),
        )
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(linked.id, namesake.id);
    assert_eq!(signed_in(unverified.log_in("u-1").await).id, namesake.id);
}

#[tokio::test]
async fn disabled_accounts_are_refused() {
    let f = Fixture::new([jane()], |provider| provider).await;
    let user = signed_in(f.log_in("u-1").await);
    let tx = f.tx().await;
    tx.users()
        .update(User {
            enabled: false,
            ..user
        })
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(
        f.log_in("u-1").await,
        Arrival::Refused(Refusal::UserDisabled)
    );
}

#[tokio::test]
async fn private_key_jwt_and_userinfo_reach_the_provider() {
    let f = Fixture::with_check(
        [json!({ "sub": "u-2", "email": "max@corp.example", "nickname": "max" })],
        |provider| IdentityProvider {
            config: OidcProviderConfig {
                userinfo: true,
                ..OidcProviderConfig::new(
                    IDP,
                    CLIENT_ID.parse().unwrap(),
                    ProviderClientAuthentication::PrivateKeyJwt {
                        algorithm: SignatureAlgorithm::Rs256,
                    },
                )
            }
            .into(),
            ..provider
        },
        |keys| FakeClientCheck::Keys(keys.jwks()),
    )
    .await;
    let (session, params) = f.answer("u-2").await;
    let identity = f.identify(session, &params).await.unwrap();
    assert_eq!(identity.username, None);
    assert_eq!(identity.claims["nickname"], json!("max"));
    let user = signed_in(f.log_in("u-2").await);
    assert_eq!(user.username.as_str(), "max@corp.example");
    f.mapper(IdpMapping::HardcodedRole(IdpHardcodedRole {
        role: RoleId::generate(),
    }))
    .await;
    assert_eq!(
        signed_in(f.log_in("u-2").await).id,
        user.id,
        "mappers granting deleted roles do not break logins"
    );
}

#[tokio::test]
async fn answers_that_do_not_verify_are_rejected() {
    let f = Fixture::new([jane()], |provider| provider).await;

    let (first, first_params) = f.answer("u-1").await;
    let (second, second_params) = f.answer("u-1").await;
    let swapped: Params = Params::parse(
        [
            (param::CODE, first_params.get(param::CODE).unwrap()),
            (param::STATE, second_params.get(param::STATE).unwrap()),
            (param::ISSUER, IDP),
        ]
        .map(|(name, value)| (name.to_owned(), value.to_owned())),
    )
    .unwrap();
    let error = f.identify(second, &swapped).await.unwrap_err();
    assert_eq!(error.kind(), BrokerErrorKind::InvalidResponse);

    let denied = Params::parse(
        [
            (param::ERROR, "access_denied"),
            (param::STATE, first_params.get(param::STATE).unwrap()),
        ]
        .map(|(name, value)| (name.to_owned(), value.to_owned())),
    )
    .unwrap();
    let error = f.identify(first.clone(), &denied).await.unwrap_err();
    assert_eq!(error.kind(), BrokerErrorKind::Denied);

    let foreign = Params::parse(
        [
            (param::CODE, first_params.get(param::CODE).unwrap()),
            (param::STATE, first_params.get(param::STATE).unwrap()),
            (param::ISSUER, "https://evil.example"),
        ]
        .map(|(name, value)| (name.to_owned(), value.to_owned())),
    )
    .unwrap();
    let error = f.identify(first.clone(), &foreign).await.unwrap_err();
    assert_eq!(error.kind(), BrokerErrorKind::InvalidResponse);

    let without_issuer = Params::parse(
        [
            (param::CODE, first_params.get(param::CODE).unwrap()),
            (param::STATE, first_params.get(param::STATE).unwrap()),
        ]
        .map(|(name, value)| (name.to_owned(), value.to_owned())),
    )
    .unwrap();
    let error = f.identify(first, &without_issuer).await.unwrap_err();
    assert_eq!(error.kind(), BrokerErrorKind::InvalidResponse);
}

#[tokio::test]
async fn accounts_linked_to_another_identity_of_the_provider_are_refused() {
    let f = Fixture::new(
        [
            jane(),
            json!({ "sub": "u-9", "preferred_username": "jane", "email": "j@corp.example" }),
        ],
        |provider| provider,
    )
    .await;
    signed_in(f.log_in("u-1").await);
    assert_eq!(
        f.log_in("u-9").await,
        Arrival::Refused(Refusal::AlreadyLinked)
    );
}
