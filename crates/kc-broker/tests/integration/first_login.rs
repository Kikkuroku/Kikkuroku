use std::sync::Arc;

use async_trait::async_trait;

use crate::common::{ALIAS, CLIENT_ID, Fixture, IDP, LoggedIn, signed_in};
use kc_authn::{Duplicate, Failure, FormField, Message, Page};
use kc_broker::testkit::FakeClientCheck;
use kc_broker::{BrokerErrorKind, FirstLogin, MappedUser, Refusal};
use kc_core::user_profile::{AsyncValidator, CustomViolation, ValidatorRegistry};
use kc_federation::Federations;
use kc_federation::testkit::{FakeFederation, FakeWrite, settings};
use kc_model::realm::SignatureAlgorithm;
use kc_model::vocabulary::{attribute, component};
use kc_model::{
    Component, ComponentId, FederationEditMode, IdentityProvider, IdpClaimToAttribute,
    IdpClaimToRole, IdpHardcodedRole, IdpMapping, LdapFederation, NewUsers, OidcProviderConfig,
    ProviderClientAuthentication, Quotas, Realm, Role, RoleId, SyncMode, User, UserId, UserOrigin,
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

const SUBJECT: &str = "u-1";
const JANE: &str = "jane";
const JANE_EMAIL: &str = "jane@corp.example";
const OTHER_EMAIL: &str = "other@corp.example";
const EXISTING_USERNAME: &str = "jdoe";
const NAMELESS_SUBJECT: &str = "u-3";
const NAMELESS_EMAIL: &str = "nameless@corp.example";

fn local(realm: &Realm, username: &str, email: &str, verified: bool) -> User {
    User::new(
        UserId::generate(),
        realm.context(),
        username.parse().unwrap(),
        kc_model::Timestamp::now(),
    )
    .with_email(email.parse().unwrap(), verified)
}

fn confirm_link(attribute: &'static str, value: &str) -> LoggedIn {
    LoggedIn::Page(Page::ConfirmLink {
        provider: ALIAS.to_owned(),
        duplicate: Duplicate {
            attribute,
            value: value.to_owned(),
        },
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
async fn forced_synchronization_keeps_the_address_another_account_holds_the_new_one() {
    let f = Fixture::new([jane()], |provider| IdentityProvider {
        sync_mode: SyncMode::Force,
        ..provider
    })
    .await;
    let user = signed_in(f.log_in(SUBJECT).await);
    let tx = f.tx().await;
    tx.users()
        .update(user.clone().with_email(OTHER_EMAIL.parse().unwrap(), true))
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let holder = f
        .create_user(|realm| local(realm, EXISTING_USERNAME, JANE_EMAIL, false))
        .await;

    let again = signed_in(f.log_in(SUBJECT).await);
    assert_eq!(again.id, user.id);
    let kept = again.email.unwrap();
    assert_eq!((kept.address.as_str(), kept.verified), (OTHER_EMAIL, true));
    assert_eq!(again.first_name.as_deref(), Some("Jane"));
    let tx = f.tx().await;
    let unchanged = tx.users().get(f.realm.context(), holder.id).await.unwrap();
    assert_eq!(unchanged, Some(holder));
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
                kc_model::Timestamp::now(),
            )
            .with_email("jane@corp.example".parse().unwrap(), true)
        })
        .await;
    assert_eq!(signed_in(f.log_in("u-1").await).id, existing.id);
}

#[tokio::test]
async fn untrusted_or_unverified_matches_ask_to_confirm_the_link() {
    let untrusted = Fixture::new([jane()], |provider| provider).await;
    untrusted
        .create_user(|realm| local(realm, EXISTING_USERNAME, JANE_EMAIL, true))
        .await;
    assert_eq!(
        untrusted.log_in(SUBJECT).await,
        confirm_link(attribute::EMAIL, JANE_EMAIL)
    );

    let unverified = Fixture::new([jane()], trusted).await;
    let namesake = unverified
        .create_user(|realm| local(realm, JANE, OTHER_EMAIL, false))
        .await;
    assert_eq!(
        unverified.log_in(SUBJECT).await,
        confirm_link(attribute::USERNAME, JANE)
    );

    let (session, params) = unverified.answer(SUBJECT).await;
    let identity = unverified.identify(session, &params).await.unwrap();
    let tx = unverified.tx().await;
    let first = FirstLogin::new(identity, MappedUser::default());
    let linked = unverified
        .complete(tx.as_ref(), &first, namesake.clone())
        .await;
    tx.commit().await.unwrap();
    assert_eq!(signed_in(linked).id, namesake.id);
    assert_eq!(signed_in(unverified.log_in(SUBJECT).await).id, namesake.id);
}

#[tokio::test]
async fn names_that_are_another_account_s_address_ask_to_confirm_the_link() {
    let named_like_address = Fixture::new(
        [json!({
            "sub": SUBJECT,
            "preferred_username": JANE_EMAIL,
            "email": OTHER_EMAIL,
            "given_name": "Not",
            "family_name": "Jane",
        })],
        |provider| provider,
    )
    .await;
    named_like_address
        .create_user(|realm| local(realm, EXISTING_USERNAME, JANE_EMAIL, true))
        .await;
    assert_eq!(
        named_like_address.log_in(SUBJECT).await,
        confirm_link(attribute::EMAIL, JANE_EMAIL)
    );

    let addressed_like_name = Fixture::new([jane()], |provider| provider).await;
    addressed_like_name
        .create_user(|realm| local(realm, JANE_EMAIL, OTHER_EMAIL, true))
        .await;
    assert_eq!(
        addressed_like_name.log_in(SUBJECT).await,
        confirm_link(attribute::USERNAME, JANE_EMAIL)
    );
}

#[tokio::test]
async fn a_proven_address_is_taken_off_the_account_that_claimed_it_unverified() {
    let f = Fixture::new([jane()], trusted).await;
    let f = Fixture {
        realm: optional_email(f.realm.clone()),
        ..f
    };
    let claimant = f
        .create_user(|realm| local(realm, EXISTING_USERNAME, JANE_EMAIL, false))
        .await;

    let user = signed_in(f.log_in(SUBJECT).await);

    assert_ne!(user.id, claimant.id);
    let email = user.email.unwrap();
    assert_eq!((email.address.as_str(), email.verified), (JANE_EMAIL, true));
    let tx = f.tx().await;
    let left = tx
        .users()
        .get(f.realm.context(), claimant.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(left.email, None);
    assert_eq!(left.username.as_str(), EXISTING_USERNAME);
}

#[tokio::test]
async fn a_claim_the_profile_requires_stays_and_collides() {
    let f = Fixture::new([jane()], trusted).await;
    let claimant = f
        .create_user(|realm| local(realm, EXISTING_USERNAME, JANE_EMAIL, false))
        .await;

    assert_eq!(
        f.log_in(SUBJECT).await,
        confirm_link(attribute::EMAIL, JANE_EMAIL)
    );
    let tx = f.tx().await;
    let kept = tx
        .users()
        .get(f.realm.context(), claimant.id)
        .await
        .unwrap();
    assert_eq!(kept, Some(claimant));
}

/// `realm` with a profile that asks nobody for an e-mail address.
fn optional_email(realm: Realm) -> Realm {
    let attributes = realm
        .user_profile
        .attributes
        .iter()
        .cloned()
        .map(|definition| {
            if definition.name == attribute::EMAIL {
                kc_model::realm::AttributeDefinition {
                    required: None,
                    ..definition
                }
            } else {
                definition
            }
        })
        .collect();
    Realm {
        user_profile: kc_model::realm::UserProfileConfig {
            attributes,
            ..realm.user_profile.clone()
        },
        ..realm
    }
}

#[tokio::test]
async fn missing_profile_attributes_are_reviewed_first() {
    let f = Fixture::new(
        [json!({ "sub": NAMELESS_SUBJECT, "email": NAMELESS_EMAIL })],
        |provider| provider,
    )
    .await;
    let LoggedIn::Page(Page::ReviewProfile { attributes, errors }) =
        f.log_in(NAMELESS_SUBJECT).await
    else {
        panic!("the profile is reviewed");
    };
    assert_eq!(errors, []);
    let value = |name: &str| {
        attributes
            .iter()
            .find(|field| field.name == name)
            .and_then(|field: &FormField| field.value.clone())
    };
    assert_eq!(value(attribute::EMAIL).as_deref(), Some(NAMELESS_EMAIL));
    assert_eq!(value(attribute::USERNAME).as_deref(), Some(NAMELESS_EMAIL));
    assert_eq!(value(attribute::FIRST_NAME), None);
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
        LoggedIn::Refused(Refusal::UserDisabled)
    );
}

#[tokio::test]
async fn private_key_jwt_and_userinfo_reach_the_provider() {
    let f = Fixture::with_check(
        [json!({
            "sub": "u-2",
            "email": "max@corp.example",
            "nickname": "max",
            "given_name": "Max",
            "family_name": "Mustermann",
        })],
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
            json!({
                "sub": "u-9",
                "preferred_username": "jane",
                "email": "j@corp.example",
                "given_name": "Jane",
                "family_name": "Doe",
            }),
        ],
        |provider| provider,
    )
    .await;
    signed_in(f.log_in("u-1").await);
    assert_eq!(
        f.log_in("u-9").await,
        LoggedIn::Failed(Failure::NotAuthenticated)
    );
}

#[tokio::test]
async fn new_identities_stop_at_the_tenant_s_user_quota() {
    let f = Fixture::new([jane()], trusted).await;
    let f = Fixture {
        quotas: Quotas {
            users: Some(0),
            ..Quotas::default()
        },
        ..f
    };
    assert_eq!(
        f.log_in(SUBJECT).await,
        LoggedIn::Page(Page::Error {
            message: Message::RegistrationNotAllowed
        })
    );
}

const TEAM: &str = "TEAM123456";
const KEY_ID: &str = "KEY1234567";
const PEM_BEGIN: &str = "-----BEGIN PRIVATE KEY-----";
const PEM_END: &str = "-----END PRIVATE KEY-----";
const LINE_BREAK: &str = "\n";

/// A provider-issued ES256 key: its PKCS #8 PEM, and its public JWK named `KEY_ID`.
fn issued_key() -> (String, kc_crypto::Jwk) {
    let realm = kc_model::TenantContext::new(kc_model::TenantId::generate())
        .realm(kc_model::RealmId::generate());
    let key = kc_crypto::generate_key(
        kc_model::RealmKeyId::generate(),
        realm,
        kc_model::KeyAlgorithm::Es256,
        kc_model::Timestamp::now(),
    )
    .unwrap();
    let kc_model::KeyMaterial::Pkcs8(der) = &key.material else {
        panic!("EC keys are PKCS #8")
    };
    let der = kc_crypto::from_base64url(der.expose()).unwrap();
    let pem = [PEM_BEGIN, &data_encoding::BASE64.encode(&der), PEM_END].join(LINE_BREAK);
    let jwk = kc_crypto::SigningKey::load(&key)
        .unwrap()
        .public_jwk()
        .unwrap();
    (
        pem,
        kc_crypto::Jwk {
            kid: Some(KEY_ID.to_owned()),
            ..jwk
        },
    )
}

#[tokio::test]
async fn signed_client_secrets_reach_the_provider() {
    let (pem, public) = issued_key();
    let f = Fixture::with_check(
        [jane()],
        |provider| IdentityProvider {
            config: OidcProviderConfig::new(
                IDP,
                CLIENT_ID.parse().unwrap(),
                ProviderClientAuthentication::SignedClientSecret {
                    issuer: TEAM.to_owned(),
                    key_id: KEY_ID.to_owned(),
                    private_key: kc_model::Secret::new(pem),
                },
            )
            .into(),
            ..provider
        },
        |_| FakeClientCheck::SignedSecret {
            issuer: TEAM.to_owned(),
            key: public,
        },
    )
    .await;
    assert_eq!(signed_in(f.log_in(SUBJECT).await).username.as_str(), JANE);
}

#[tokio::test]
async fn form_post_providers_are_asked_for_it() {
    let f = Fixture::new([jane()], |provider| IdentityProvider {
        config: OidcProviderConfig {
            response_mode: kc_model::ProviderResponseMode::FormPost,
            ..OidcProviderConfig::new(
                IDP,
                CLIENT_ID.parse().unwrap(),
                ProviderClientAuthentication::ClientSecretBasic {
                    secret: kc_model::Secret::new(crate::common::CLIENT_SECRET),
                },
            )
        }
        .into(),
        ..provider
    })
    .await;
    let (_, location) = f.start().await;
    assert!(location.query_pairs().any(|(name, value)| {
        name == kc_oidc::vocabulary::param::RESPONSE_MODE
            && value == kc_oidc::vocabulary::response_mode::FORM_POST
    }));
}

#[tokio::test]
async fn new_accounts_get_an_entry_at_a_writable_provider_taking_new_users() {
    let directory = FakeFederation::default();
    let f = Fixture {
        federations: Federations::default().with(component::LDAP, Arc::new(directory.clone())),
        ..Fixture::new([jane()], trusted).await
    };
    let tx = f.tx().await;
    let provider = tx
        .components()
        .create(Component::new(
            ComponentId::generate(),
            f.realm.context(),
            "directory",
            LdapFederation {
                edit_mode: FederationEditMode::Writable,
                new_users: NewUsers::Provider,
                ..settings()
            },
        ))
        .await
        .unwrap();
    tx.commit().await.unwrap();

    let user = signed_in(f.log_in("u-1").await);
    assert!(matches!(
        &user.origin,
        UserOrigin::Federated(link) if link.provider == provider.id && link.external_id == "created-jane"
    ));
    assert_eq!(
        directory.writes(),
        [FakeWrite::Created {
            external_id: "created-jane".to_owned(),
            username: "jane".to_owned(),
        }]
    );
}

/// Refuses values containing `bad` after yielding: an awaited validator, as components are.
struct Remote;

#[async_trait]
impl AsyncValidator for Remote {
    async fn check(
        &self,
        _: kc_model::RealmContext,
        _: &kc_model::StringMap,
        value: &str,
    ) -> Result<(), CustomViolation> {
        tokio::task::yield_now().await;
        if value.contains("bad") {
            Err(CustomViolation::new("badValue"))
        } else {
            Ok(())
        }
    }
}

#[tokio::test]
async fn values_an_awaited_validator_refuses_are_reviewed_first() {
    let identity = json!({
        "sub": "u-5",
        "preferred_username": "kim",
        "email": "kim@corp.example",
        "given_name": "Kim",
        "family_name": "Abadi",
    });
    let unchecked = Fixture::new([identity.clone()], |provider| provider).await;
    assert!(
        matches!(unchecked.log_in("u-5").await, LoggedIn::SignedIn(_)),
        "a complete profile signs in without review"
    );

    let f = Fixture::new([identity], |provider| provider).await;
    let checked_realm = Realm {
        user_profile: kc_model::realm::UserProfileConfig {
            attributes: f
                .realm
                .user_profile
                .attributes
                .iter()
                .cloned()
                .map(|definition| {
                    if definition.name.as_str() == attribute::LAST_NAME {
                        kc_model::realm::AttributeDefinition {
                            validations: definition
                                .validations
                                .iter()
                                .cloned()
                                .chain([kc_model::realm::Validation::Custom {
                                    validator: "remote".parse().unwrap(),
                                    config: kc_model::StringMap::new(),
                                }])
                                .collect(),
                            ..definition
                        }
                    } else {
                        definition
                    }
                })
                .collect(),
            ..f.realm.user_profile.clone()
        },
        ..f.realm.clone()
    };
    let f = Fixture {
        realm: checked_realm,
        validators: ValidatorRegistry::new()
            .with_awaited("remote".parse().unwrap(), Arc::new(Remote)),
        ..f
    };
    assert!(
        matches!(
            f.log_in("u-5").await,
            LoggedIn::Page(Page::ReviewProfile { .. })
        ),
        "the refused last name is reviewed"
    );
}
