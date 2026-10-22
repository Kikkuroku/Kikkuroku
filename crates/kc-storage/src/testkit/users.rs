use std::collections::BTreeSet;
use std::time::Duration;

use kc_model::realm::{EmailUsage, LoginSettings};
use kc_model::{
    AttestationFormat, AuthenticatorTransport, BackupState, Credential, CredentialData,
    CredentialId, FederatedIdentity, MembershipType, OrganizationMember, OtpCredential, OtpMode,
    Realm, RoleId, Secret, SecretHash, User, UserConsent, UserId, UserOrigin, WebAuthnCredential,
};

use super::{Fixture, assert_kind, at, expect_err, parse};
use crate::{ErrorKind, Page, Store, UserQuery};

pub async fn users(store: &dyn Store) {
    let f = Fixture::new(store, "acme").await;
    let tx = f.tx(store).await;
    let users = tx.users();

    let alice = users
        .create(
            f.user("Alice")
                .with_email(parse("Alice@Example.com"), true)
                .with_name("Alice", "Liddell")
                .with_attribute("department", ["it".to_owned(), "ops".to_owned()]),
        )
        .await
        .unwrap();
    let bob = users
        .create(User {
            enabled: false,
            ..f.user("bob").with_email(parse("bob@example.com"), false)
        })
        .await
        .unwrap();
    let client = tx.clients().create(f.client("svc")).await.unwrap();
    users
        .create(
            f.user("service-account-svc")
                .with_origin(UserOrigin::ServiceAccount(client.id)),
        )
        .await
        .unwrap();
    assert_kind(users.create(f.user("ALICE")).await, ErrorKind::Duplicate);
    let same_email = f
        .user("alice2")
        .with_email(parse("alice@example.com"), false);
    assert_kind(users.create(same_email.clone()).await, ErrorKind::Duplicate);

    assert_eq!(
        users
            .get_by_username(f.realm, &parse("alice"))
            .await
            .unwrap()
            .map(|u| u.id),
        Some(alice.id)
    );
    assert_eq!(
        users
            .get_by_email(f.realm, &parse("ALICE@example.com"))
            .await
            .unwrap()
            .map(|u| u.id),
        Some(alice.id)
    );

    let usernames = |found: Vec<User>| {
        found
            .into_iter()
            .map(|u| u.username.into())
            .collect::<Vec<String>>()
    };
    let count = |query: UserQuery| async move { users.count(f.realm, &query).await.unwrap() };
    assert_eq!(
        usernames(
            users
                .search(f.realm, &UserQuery::default(), Page::ALL)
                .await
                .unwrap()
        ),
        ["alice", "bob"]
    );
    assert_eq!(
        usernames(
            users
                .search(f.realm, &UserQuery::default(), Page::new(1, 1))
                .await
                .unwrap()
        ),
        ["bob"]
    );
    assert_eq!(
        count(UserQuery {
            include_service_accounts: true,
            ..UserQuery::default()
        })
        .await,
        3
    );
    assert_eq!(
        count(UserQuery {
            search: Some("EXAMPLE".into()),
            ..UserQuery::default()
        })
        .await,
        2
    );
    assert_eq!(
        count(UserQuery {
            search: Some("liddell".into()),
            ..UserQuery::default()
        })
        .await,
        1
    );
    assert_eq!(
        count(UserQuery {
            enabled: Some(false),
            ..UserQuery::default()
        })
        .await,
        1
    );
    assert_eq!(
        count(UserQuery {
            email_verified: Some(true),
            ..UserQuery::default()
        })
        .await,
        1
    );
    assert_eq!(
        count(UserQuery {
            username: Some("ali".into()),
            ..UserQuery::default()
        })
        .await,
        1
    );
    assert_eq!(
        count(UserQuery {
            username: Some("ali".into()),
            exact: true,
            ..UserQuery::default()
        })
        .await,
        0
    );
    let by_attribute = UserQuery {
        attributes: vec![("department".into(), "ops".into())],
        ..UserQuery::default()
    };
    assert_eq!(count(by_attribute).await, 1);

    let realm = tx.realms().get(f.realm).await.unwrap().unwrap();
    let shared = Realm {
        login: LoginSettings {
            email: EmailUsage::Shared,
            ..realm.login.clone()
        },
        ..realm
    };
    tx.realms().update(shared).await.unwrap();
    users.create(same_email).await.unwrap();
    assert_kind(
        users
            .get_by_email(f.realm, &parse("alice@example.com"))
            .await,
        ErrorKind::Duplicate,
    );

    assert_kind(
        users
            .update(User {
                username: parse("alice"),
                ..bob.clone()
            })
            .await,
        ErrorKind::Duplicate,
    );
    users
        .update(User {
            username: parse("robert"),
            ..bob
        })
        .await
        .unwrap();
    assert!(
        users
            .get_by_username(f.realm, &parse("bob"))
            .await
            .unwrap()
            .is_none()
    );
    users.create(f.user("no-email")).await.unwrap();
    let unverified = UserQuery {
        email_verified: Some(false),
        ..UserQuery::default()
    };
    assert_eq!(
        usernames(users.search(f.realm, &unverified, Page::ALL).await.unwrap()),
        ["alice2", "robert"]
    );
}

pub async fn user_relations_and_cascade(store: &dyn Store) {
    let f = Fixture::new(store, "acme").await;
    let tx = f.tx(store).await;
    let users = tx.users();

    let alice = users.create(f.user("alice")).await.unwrap();
    let bob = users.create(f.user("bob")).await.unwrap();
    let role = tx.roles().create(f.realm_role("viewer")).await.unwrap();
    let group = tx.groups().create(f.group("staff")).await.unwrap();
    let client = tx.clients().create(f.client("app")).await.unwrap();
    tx.identity_providers()
        .create(f.provider("google"))
        .await
        .unwrap();
    let organization = tx
        .organizations()
        .create(f.organization("Acme", "acme"))
        .await
        .unwrap();

    users.grant_role(f.realm, alice.id, role.id).await.unwrap();
    users.grant_role(f.realm, alice.id, role.id).await.unwrap();
    users.grant_role(f.realm, bob.id, role.id).await.unwrap();
    assert_kind(
        users
            .grant_role(f.realm, alice.id, RoleId::generate())
            .await,
        ErrorKind::InvalidReference,
    );
    assert_kind(
        users.grant_role(f.realm, UserId::generate(), role.id).await,
        ErrorKind::NotFound,
    );
    users.join_group(f.realm, alice.id, group.id).await.unwrap();
    users.join_group(f.realm, bob.id, group.id).await.unwrap();
    assert_eq!(
        users.role_mappings(f.realm, alice.id).await.unwrap(),
        BTreeSet::from([role.id])
    );
    assert_eq!(
        users.group_memberships(f.realm, alice.id).await.unwrap(),
        BTreeSet::from([group.id])
    );
    let members = users
        .group_members(f.realm, group.id, Page::ALL)
        .await
        .unwrap();
    assert_eq!(
        members.into_iter().map(|u| u.id).collect::<Vec<_>>(),
        [alice.id, bob.id]
    );
    assert!(users.leave_group(f.realm, bob.id, group.id).await.unwrap());
    assert!(!users.leave_group(f.realm, bob.id, group.id).await.unwrap());
    assert!(users.revoke_role(f.realm, bob.id, role.id).await.unwrap());

    let password = CredentialData::Password(SecretHash::from_phc("$argon2id$aGFzaA").unwrap());
    let credential = tx
        .credentials()
        .create(Credential::new(
            CredentialId::generate(),
            f.realm,
            alice.id,
            password,
            at(),
        ))
        .await
        .unwrap();
    tx.federated_identities()
        .create(FederatedIdentity::new(
            f.realm,
            alice.id,
            parse("google"),
            "g-123",
        ))
        .await
        .unwrap();
    tx.user_consents()
        .create(UserConsent::new(f.realm, alice.id, client.id, at()))
        .await
        .unwrap();
    assert!(
        tx.organizations()
            .add_member(f.realm, organization.id, alice.id, MembershipType::Managed)
            .await
            .unwrap()
    );

    assert!(users.delete(f.realm, alice.id).await.unwrap());
    assert!(
        tx.credentials()
            .get(f.realm, credential.id)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        tx.federated_identities()
            .get_by_subject(f.realm, &parse("google"), "g-123")
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        tx.user_consents()
            .get(f.realm, alice.id, client.id)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        users
            .users_with_role(f.realm, role.id, Page::ALL)
            .await
            .unwrap(),
        Vec::<User>::new()
    );
    assert_eq!(
        tx.organizations()
            .members(f.realm, organization.id, Page::ALL)
            .await
            .unwrap(),
        Vec::<OrganizationMember>::new()
    );
    assert!(users.get(f.realm, bob.id).await.unwrap().is_some());
}

pub async fn credentials(store: &dyn Store) {
    let f = Fixture::new(store, "acme").await;
    let tx = f.tx(store).await;
    let credentials = tx.credentials();
    let alice = tx.users().create(f.user("alice")).await.unwrap();
    let bob = tx.users().create(f.user("bob")).await.unwrap();
    let credential = |user: UserId, data: CredentialData| {
        Credential::new(CredentialId::generate(), f.realm, user, data, at())
    };

    let otp = credentials
        .create(credential(
            alice.id,
            CredentialData::Otp(OtpCredential {
                secret: Secret::new("JBSWY3DPEHPK3PXP"),
                algorithm: kc_model::realm::OtpAlgorithm::Sha1,
                digits: kc_model::realm::OtpDigits::Six,
                mode: OtpMode::Totp {
                    period: Duration::from_secs(30),
                    last_used_step: None,
                },
            }),
        ))
        .await
        .unwrap();
    let password = credentials
        .create(credential(
            alice.id,
            CredentialData::Password(SecretHash::from_phc("$argon2id$aGFzaA").unwrap()),
        ))
        .await
        .unwrap();
    let passkey = credentials
        .create(credential(
            alice.id,
            CredentialData::WebAuthn(WebAuthnCredential {
                credential_id: "Y3JlZA".into(),
                public_key: "a2V5".into(),
                aaguid: None,
                sign_count: 0,
                transports: BTreeSet::from([AuthenticatorTransport::Internal]),
                backup: BackupState::BackedUp,
                attestation: AttestationFormat::None,
                passkey: true,
            }),
        ))
        .await
        .unwrap();
    let history = credentials
        .create(credential(
            alice.id,
            CredentialData::PasswordHistory(vec![SecretHash::from_phc("$argon2id$b2xk").unwrap()]),
        ))
        .await
        .unwrap();
    assert_kind(
        credentials
            .create(credential(UserId::generate(), password.data.clone()))
            .await,
        ErrorKind::InvalidReference,
    );
    let listed = credentials.list_for_user(f.realm, alice.id).await.unwrap();
    assert_eq!(
        listed.iter().map(|c| c.id).collect::<Vec<_>>(),
        [passkey.id, password.id, otp.id, history.id]
    );
    assert_eq!(listed[3].data, history.data);

    let stored = credentials.get(f.realm, otp.id).await.unwrap().unwrap();
    let updated = credentials
        .update(stored.clone().with_label("phone"))
        .await
        .unwrap();
    assert_eq!(updated.version, stored.version + 1);
    let err = expect_err(credentials.update(stored.with_label("tablet")).await);
    assert_eq!(err.kind(), ErrorKind::StaleVersion);
    assert!(err.is_retryable());
    assert_eq!(
        credentials
            .get(f.realm, otp.id)
            .await
            .unwrap()
            .and_then(|c| c.label)
            .as_deref(),
        Some("phone")
    );
    assert_kind(
        credentials
            .update(Credential {
                user_id: bob.id,
                ..updated
            })
            .await,
        ErrorKind::Constraint,
    );

    assert!(credentials.delete(f.realm, otp.id).await.unwrap());
    assert!(!credentials.delete(f.realm, otp.id).await.unwrap());
}
