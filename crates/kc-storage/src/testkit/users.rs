use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use kc_model::realm::{EmailUsage, LoginSettings};
use kc_model::{
    AttestationFormat, AuthenticatorTransport, BackupState, Component, ComponentId, Credential,
    CredentialData, CredentialId, CredentialKind, CustomComponent, FederatedIdentity,
    FederationLink, MembershipType, OrganizationMember, OtpCredential, OtpMode, Realm, RealmId,
    RoleId, Secret, SecretHash, User, UserConsent, UserId, UserOrigin, WebAuthnCredential,
};

use super::{Fixture, assert_kind, at, expect_err, parse};
use crate::{ErrorKind, Holding, OriginFilter, Page, Store, UserQuery};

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

/// WebAuthn credential ids the lookup contract stores.
mod webauthn_names {
    pub(super) const TENANT: &str = "acme";
    pub(super) const OTHER_REALM: &str = "other";
    pub(super) const KEY_ID: &str = "a2V5LWlk";
    pub(super) const OTHER_KEY_ID: &str = "b3RoZXIta2V5";
    pub(super) const PUBLIC_KEY: &str = "cHVibGlj";
    pub(super) const ALICE: &str = "alice";
    pub(super) const BOB: &str = "bob";
}

fn authenticator(credential_id: &str, passkey: bool) -> CredentialData {
    CredentialData::WebAuthn(WebAuthnCredential {
        credential_id: credential_id.to_owned(),
        public_key: webauthn_names::PUBLIC_KEY.to_owned(),
        aaguid: None,
        sign_count: 0,
        transports: BTreeSet::new(),
        backup: BackupState::SingleDevice,
        attestation: AttestationFormat::None,
        passkey,
    })
}

pub async fn webauthn_credential_ids(store: &dyn Store) {
    use webauthn_names::{ALICE, BOB, KEY_ID, OTHER_KEY_ID, OTHER_REALM, TENANT};

    let f = Fixture::new(store, TENANT).await;
    let tx = f.tx(store).await;
    let credentials = tx.credentials();
    let alice = tx.users().create(f.user(ALICE)).await.unwrap();
    let bob = tx.users().create(f.user(BOB)).await.unwrap();
    let credential = |user: UserId, data: CredentialData| {
        Credential::new(CredentialId::generate(), f.realm, user, data, at())
    };
    let key = credentials
        .create(credential(alice.id, authenticator(KEY_ID, false)))
        .await
        .unwrap();

    assert_eq!(
        credentials.find_webauthn(f.realm, KEY_ID).await.unwrap(),
        Some(key.clone())
    );
    assert_eq!(
        credentials
            .find_webauthn(f.realm, OTHER_KEY_ID)
            .await
            .unwrap(),
        None
    );
    assert_kind(
        credentials
            .create(credential(bob.id, authenticator(KEY_ID, true)))
            .await,
        ErrorKind::Duplicate,
    );
    let passkey = credentials
        .create(credential(bob.id, authenticator(OTHER_KEY_ID, true)))
        .await
        .unwrap();
    assert_kind(
        credentials
            .update(Credential {
                data: authenticator(KEY_ID, true),
                ..passkey.clone()
            })
            .await,
        ErrorKind::Duplicate,
    );
    let relabelled = credentials
        .update(key.clone().with_label(ALICE))
        .await
        .unwrap();
    assert_eq!(
        credentials.find_webauthn(f.realm, KEY_ID).await.unwrap(),
        Some(relabelled)
    );

    let other = tx
        .realms()
        .create(Realm::new(
            RealmId::generate(),
            f.tenant,
            parse(OTHER_REALM),
        ))
        .await
        .unwrap()
        .context();
    let carol = tx
        .users()
        .create(User::new(UserId::generate(), other, parse(ALICE), at()))
        .await
        .unwrap();
    credentials
        .create(Credential::new(
            CredentialId::generate(),
            other,
            carol.id,
            authenticator(KEY_ID, true),
            at(),
        ))
        .await
        .unwrap();
    assert_eq!(
        credentials
            .find_webauthn(f.realm, KEY_ID)
            .await
            .unwrap()
            .map(|found| found.user_id),
        Some(alice.id)
    );

    assert!(credentials.delete(f.realm, key.id).await.unwrap());
    assert_eq!(
        credentials.find_webauthn(f.realm, KEY_ID).await.unwrap(),
        None
    );
}

/// What the user query contract creates and expects back.
mod query_names {
    pub(super) const TENANT: &str = "acme";
    pub(super) const READER: &str = "reader";
    pub(super) const ADMIN: &str = "admin";
    pub(super) const STAFF: &str = "staff";
    pub(super) const LEADS: &str = "leads";
    pub(super) const PROVIDER: &str = "google";
    pub(super) const SUBJECT: &str = "g-1";
    pub(super) const ORGANIZATION: &str = "Acme";
    pub(super) const ORGANIZATION_ALIAS: &str = "acme";
    pub(super) const STORAGE: &str = "ldap";
    pub(super) const STORAGE_TYPE: &str = "user-storage";
    pub(super) const PASSWORD_HASH: &str = "$argon2id$aGFzaA";
    pub(super) const ALICE: &str = "alice";
    pub(super) const BOB: &str = "bob";
    pub(super) const CAROL: &str = "carol";
    pub(super) const DAVE: &str = "dave";
    pub(super) const SERVICE: &str = "svc";
    pub(super) const SERVICE_ACCOUNT: &str = "service-account-svc";
}

pub async fn user_queries(store: &dyn Store) {
    use query_names::{
        ADMIN, ALICE, BOB, CAROL, DAVE, LEADS, ORGANIZATION, ORGANIZATION_ALIAS, PASSWORD_HASH,
        PROVIDER, READER, SERVICE, SERVICE_ACCOUNT, STAFF, STORAGE, STORAGE_TYPE, SUBJECT, TENANT,
    };

    let f = Fixture::new(store, TENANT).await;
    let tx = f.tx(store).await;
    let reader = tx.roles().create(f.realm_role(READER)).await.unwrap();
    let admin = tx
        .roles()
        .create(f.realm_role(ADMIN).with_composites([reader.id]))
        .await
        .unwrap();
    assert_eq!(
        tx.roles()
            .containing(f.realm, &BTreeSet::from([reader.id]))
            .await
            .unwrap(),
        BTreeSet::from([admin.id])
    );
    let staff = tx.groups().create(f.group(STAFF)).await.unwrap();
    let leads = tx
        .groups()
        .create(Fixture::subgroup(&staff, LEADS))
        .await
        .unwrap();
    tx.identity_providers()
        .create(f.provider(PROVIDER))
        .await
        .unwrap();
    let acme = tx
        .organizations()
        .create(f.organization(ORGANIZATION, ORGANIZATION_ALIAS))
        .await
        .unwrap();
    let component = tx
        .components()
        .create(Component::new(
            ComponentId::generate(),
            f.realm,
            STORAGE,
            CustomComponent::new(parse(STORAGE_TYPE), parse(STORAGE)),
        ))
        .await
        .unwrap();
    let create = |user: User| {
        let tx = &tx;
        async move { tx.users().create(user).await.unwrap() }
    };
    let alice = create(f.user(ALICE)).await;
    let bob = create(f.user(BOB)).await;
    let carol = create(f.user(CAROL)).await;
    let dave = create(
        f.user(DAVE)
            .with_origin(UserOrigin::Federated(FederationLink {
                provider: component.id,
                external_id: DAVE.to_owned(),
            })),
    )
    .await;
    let client = tx.clients().create(f.client(SERVICE)).await.unwrap();
    create(
        f.user(SERVICE_ACCOUNT)
            .with_origin(UserOrigin::ServiceAccount(client.id)),
    )
    .await;
    tx.users()
        .grant_role(f.realm, alice.id, reader.id)
        .await
        .unwrap();
    tx.users()
        .join_group(f.realm, bob.id, staff.id)
        .await
        .unwrap();
    tx.users()
        .join_group(f.realm, carol.id, leads.id)
        .await
        .unwrap();
    tx.federated_identities()
        .create(FederatedIdentity::new(
            f.realm,
            bob.id,
            parse(PROVIDER),
            SUBJECT,
        ))
        .await
        .unwrap();
    tx.organizations()
        .add_member(f.realm, acme.id, carol.id, MembershipType::Managed)
        .await
        .unwrap();
    tx.credentials()
        .create(Credential::new(
            CredentialId::generate(),
            f.realm,
            dave.id,
            CredentialData::Password(SecretHash::from_phc(PASSWORD_HASH).unwrap()),
            at(),
        ))
        .await
        .unwrap();

    let found = |query: UserQuery| {
        let tx = &tx;
        async move {
            let names: Vec<String> = tx
                .users()
                .search(f.realm, &query, Page::ALL)
                .await
                .unwrap()
                .into_iter()
                .map(|user| user.username.to_string())
                .collect();
            assert_eq!(
                tx.users().count(f.realm, &query).await.unwrap(),
                names.len() as u64
            );
            names
        }
    };
    assert_eq!(
        found(UserQuery {
            holding: Some(Holding {
                roles: BTreeSet::from([reader.id]),
                groups: BTreeSet::from([staff.id]),
            }),
            ..UserQuery::default()
        })
        .await,
        [ALICE, BOB]
    );
    assert_eq!(
        found(UserQuery {
            member_of: Some(BTreeSet::from([staff.id, leads.id])),
            ..UserQuery::default()
        })
        .await,
        [BOB, CAROL]
    );
    assert_eq!(
        found(UserQuery {
            linked_to: Some(parse(PROVIDER)),
            ..UserQuery::default()
        })
        .await,
        [BOB]
    );
    assert_eq!(
        found(UserQuery {
            organization: Some(acme.id),
            ..UserQuery::default()
        })
        .await,
        [CAROL]
    );
    assert_eq!(
        found(UserQuery {
            credential: Some(CredentialKind::Password),
            ..UserQuery::default()
        })
        .await,
        [DAVE]
    );
    for (origin, expected) in [
        (OriginFilter::FederatedBy(component.id), &[DAVE][..]),
        (OriginFilter::Federated, &[DAVE]),
        (OriginFilter::Local, &[ALICE, BOB, CAROL]),
    ] {
        assert_eq!(
            found(UserQuery {
                origin: Some(origin),
                ..UserQuery::default()
            })
            .await,
            expected,
            "{origin:?}"
        );
    }
    assert_eq!(
        found(UserQuery {
            origin: Some(OriginFilter::Local),
            include_service_accounts: true,
            ..UserQuery::default()
        })
        .await,
        [ALICE, BOB, CAROL],
        "service accounts are not local users"
    );
    assert_eq!(
        found(UserQuery {
            after: Some(parse(BOB)),
            ..UserQuery::default()
        })
        .await,
        [CAROL, DAVE]
    );
    assert_eq!(
        found(UserQuery {
            holding: Some(Holding::default()),
            ..UserQuery::default()
        })
        .await,
        Vec::<String>::new(),
        "holding nothing matches nobody"
    );
}

mod membership_names {
    pub(super) const TENANT: &str = "acme";
    pub(super) const ALICE: &str = "alice";
    pub(super) const BOB: &str = "bob";
    pub(super) const CAROL: &str = "carol";
    pub(super) const STAFF: &str = "staff";
    pub(super) const LEADS: &str = "leads";
}

pub async fn memberships_in_bulk(store: &dyn Store) {
    use membership_names::{ALICE, BOB, CAROL, LEADS, STAFF, TENANT};

    let f = Fixture::new(store, TENANT).await;
    let tx = f.tx(store).await;
    let users = tx.users();
    let alice = users.create(f.user(ALICE)).await.unwrap();
    let bob = users.create(f.user(BOB)).await.unwrap();
    let carol = users.create(f.user(CAROL)).await.unwrap();
    let staff = tx.groups().create(f.group(STAFF)).await.unwrap();
    let leads = tx.groups().create(f.group(LEADS)).await.unwrap();
    users.join_group(f.realm, alice.id, staff.id).await.unwrap();
    users.join_group(f.realm, alice.id, leads.id).await.unwrap();
    users.join_group(f.realm, bob.id, staff.id).await.unwrap();
    users.join_group(f.realm, carol.id, leads.id).await.unwrap();

    let asked = BTreeSet::from([alice.id, bob.id, UserId::generate()]);
    let memberships = users.memberships_of(f.realm, &asked).await.unwrap();
    assert_eq!(
        memberships,
        BTreeMap::from([
            (alice.id, BTreeSet::from([staff.id, leads.id])),
            (bob.id, BTreeSet::from([staff.id])),
        ]),
        "only the users asked for that have memberships"
    );
    assert_eq!(
        users
            .memberships_of(f.realm, &BTreeSet::new())
            .await
            .unwrap(),
        BTreeMap::new()
    );
}

pub async fn role_mappings_in_bulk(store: &dyn Store) {
    use membership_names::{ALICE, BOB, CAROL, LEADS, STAFF, TENANT};

    let f = Fixture::new(store, TENANT).await;
    let tx = f.tx(store).await;
    let users = tx.users();
    let alice = users.create(f.user(ALICE)).await.unwrap();
    let bob = users.create(f.user(BOB)).await.unwrap();
    let carol = users.create(f.user(CAROL)).await.unwrap();
    let staff = tx.roles().create(f.realm_role(STAFF)).await.unwrap();
    let leads = tx.roles().create(f.realm_role(LEADS)).await.unwrap();
    users.grant_role(f.realm, alice.id, staff.id).await.unwrap();
    users.grant_role(f.realm, alice.id, leads.id).await.unwrap();
    users.grant_role(f.realm, bob.id, staff.id).await.unwrap();
    users.grant_role(f.realm, carol.id, leads.id).await.unwrap();

    let asked = BTreeSet::from([alice.id, bob.id, UserId::generate()]);
    assert_eq!(
        users.role_mappings_of(f.realm, &asked).await.unwrap(),
        BTreeMap::from([
            (alice.id, BTreeSet::from([staff.id, leads.id])),
            (bob.id, BTreeSet::from([staff.id])),
        ]),
        "only the users asked for that have mappings"
    );
    assert_eq!(
        users
            .role_mappings_of(f.realm, &BTreeSet::new())
            .await
            .unwrap(),
        BTreeMap::new()
    );
}

pub async fn user_relations_in_bulk(store: &dyn Store) {
    use membership_names::{ALICE, BOB, CAROL, LEADS, STAFF, TENANT};

    let f = Fixture::new(store, TENANT).await;
    let tx = f.tx(store).await;
    let client = tx.clients().create(f.client("app")).await.unwrap();
    let mut ids = Vec::new();
    let mut organizations = Vec::new();
    for provider in [STAFF, LEADS] {
        tx.identity_providers()
            .create(f.provider(provider))
            .await
            .unwrap();
        let organization = tx
            .organizations()
            .create(f.organization(provider, provider))
            .await
            .unwrap();
        organizations.push(organization.id);
    }
    for name in [ALICE, BOB, CAROL] {
        let user = tx.users().create(f.user(name)).await.unwrap();
        for provider in [STAFF, LEADS] {
            tx.federated_identities()
                .create(FederatedIdentity::new(
                    f.realm,
                    user.id,
                    parse(provider),
                    name,
                ))
                .await
                .unwrap();
        }
        for organization in &organizations {
            tx.organizations()
                .add_member(f.realm, *organization, user.id, MembershipType::Managed)
                .await
                .unwrap();
        }
        tx.user_consents()
            .create(UserConsent::new(f.realm, user.id, client.id, at()))
            .await
            .unwrap();
        for data in [
            CredentialData::PasswordHistory(Vec::new()),
            CredentialData::Password(SecretHash::from_phc("$argon2id$aGFzaA").unwrap()),
        ] {
            tx.credentials()
                .create(Credential::new(
                    CredentialId::generate(),
                    f.realm,
                    user.id,
                    data,
                    at(),
                ))
                .await
                .unwrap();
        }
        ids.push(user.id);
    }
    let bare = tx.users().create(f.user("dave")).await.unwrap();
    let (alice, bob) = (ids[0], ids[1]);
    let asked = BTreeSet::from([alice, bob, bare.id, UserId::generate()]);
    let none = BTreeSet::new();

    macro_rules! read_alike {
        ($repository:expr, $one:ident, $many:ident) => {
            assert_eq!(
                $repository.$many(f.realm, &asked).await.unwrap(),
                BTreeMap::from([
                    (alice, $repository.$one(f.realm, alice).await.unwrap()),
                    (bob, $repository.$one(f.realm, bob).await.unwrap()),
                ]),
                "only the users asked for that have any, each as read alone"
            );
            assert_eq!(
                $repository.$many(f.realm, &none).await.unwrap(),
                BTreeMap::new()
            );
        };
    }
    read_alike!(tx.credentials(), list_for_user, list_for_users);
    read_alike!(tx.federated_identities(), list_for_user, list_for_users);
    read_alike!(tx.user_consents(), list_for_user, list_for_users);
    read_alike!(tx.organizations(), memberships_of, memberships_of_users);
}
