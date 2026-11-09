use std::collections::BTreeSet;
use std::num::NonZeroU32;

use kc_federation_ldap::{
    Bind, BindRefusal, Change, Directory, Filter, LdapDirectory, LdapErrorKind, PasswordWrite,
    Scope, Search,
};
use kc_model::{LdapConnection, LdapDn, LdapTransport, LdapUrl, Secret, X509Certificate};
use kc_net::Destinations;

use crate::common::{
    PEOPLE, PERSON_CLASS, USERS, admin, directory, person, refer_elsewhere, server,
};

/// A port nothing listens on.
const CLOSED: &str = "ldap://127.0.0.1:1";
const PAGE_SIZE: u32 = 2;

fn kind<T>(result: Result<T, kc_federation_ldap::LdapError>) -> Option<LdapErrorKind> {
    result.err().map(|err| err.kind())
}

/// The distinguished name and password of the person `index`.
fn credentials(index: usize) -> (LdapDn, Secret) {
    let (_, dn, password) = person(index);
    (LdapDn::parse(&dn).unwrap(), Secret::new(password))
}

#[tokio::test]
async fn searches_read_every_page_and_passwords_are_checked_by_binding() {
    let server = server().await;
    let people = LdapDn::parse(PEOPLE).unwrap();
    let everyone = Filter::equals("objectClass", PERSON_CLASS);
    let paged = directory(&LdapConnection {
        page_size: NonZeroU32::new(PAGE_SIZE),
        ..server.connection()
    })
    .unwrap();
    let unpaged = directory(&server.connection()).unwrap();
    for directory in [&paged, &unpaged] {
        let found = directory
            .search(&Search {
                base: &people,
                scope: Scope::OneLevel,
                filter: &everyone,
                attributes: &["uid", "CN"],
            })
            .await
            .unwrap();
        let uids: BTreeSet<&str> = found
            .iter()
            .filter_map(|entry| entry.first("UID"))
            .collect();
        let expected: BTreeSet<String> = (0..USERS).map(|index| person(index).0).collect();
        assert_eq!(
            uids,
            expected.iter().map(String::as_str).collect::<BTreeSet<_>>()
        );
        assert!(found.iter().all(|entry| entry.first("cn").is_some()));
        assert!(
            found
                .iter()
                .all(|entry| entry.values("userPassword").is_empty())
        );
    }

    let named = |uid: &str| {
        let filter = Filter::And(vec![everyone.clone(), Filter::equals("uid", uid)]);
        let paged = &paged;
        let people = &people;
        async move {
            paged
                .search(&Search {
                    base: people,
                    scope: Scope::Subtree,
                    filter: &filter,
                    attributes: &[],
                })
                .await
                .unwrap()
                .len()
        }
    };
    assert_eq!(named("user1").await, 1);
    assert_eq!(named("*").await, 0);
    assert_eq!(named("user1)(uid=*").await, 0);

    let (dn, password) = credentials(1);
    assert_eq!(
        paged.authenticate(&dn, &password).await.unwrap(),
        Bind::Accepted
    );
    assert_eq!(
        paged
            .authenticate(&dn, &Secret::new("wrong"))
            .await
            .unwrap(),
        Bind::Refused(BindRefusal::Credentials)
    );
    assert_eq!(
        paged.authenticate(&dn, &Secret::new("")).await.unwrap(),
        Bind::Refused(BindRefusal::Credentials)
    );
    let (other, _) = credentials(2);
    assert_eq!(
        paged.authenticate(&other, &password).await.unwrap(),
        Bind::Refused(BindRefusal::Credentials)
    );
}

#[tokio::test]
async fn searches_pass_over_references_to_other_servers() {
    let server = server().await;
    refer_elsewhere(&server).await;
    let people = LdapDn::parse(PEOPLE).unwrap();
    let everyone = Filter::equals("objectClass", PERSON_CLASS);
    for page_size in [NonZeroU32::new(PAGE_SIZE), None] {
        let directory = directory(&LdapConnection {
            page_size,
            ..server.connection()
        })
        .unwrap();
        let found = directory
            .search(&Search {
                base: &people,
                scope: Scope::Subtree,
                filter: &everyone,
                attributes: &["uid"],
            })
            .await
            .unwrap();
        assert_eq!(found.len(), USERS, "{page_size:?}");
    }
}

#[tokio::test]
async fn directories_outside_the_allowed_networks_are_not_connected_to() {
    let server = server().await;
    let refused = LdapDirectory::new(&server.connection(), &Destinations::default())
        .unwrap()
        .check()
        .await
        .unwrap_err();
    assert_eq!(refused.kind(), LdapErrorKind::Unavailable);
    assert!(refused.to_string().contains("may reach"), "{refused}");
    assert_eq!(
        kind(directory(&server.connection()).unwrap().check().await),
        None
    );
}

#[tokio::test]
async fn the_realm_binds_as_configured_at_the_first_server_that_answers() {
    let server = server().await;
    let check =
        |connection: LdapConnection| async move { directory(&connection).unwrap().check().await };
    assert_eq!(kind(check(server.connection()).await), None);
    assert_eq!(
        kind(
            check(LdapConnection {
                bind: admin("not-the-password"),
                ..server.connection()
            })
            .await
        ),
        Some(LdapErrorKind::Credentials)
    );
    assert_eq!(
        kind(directory(&LdapConnection {
            bind: admin(""),
            ..server.connection()
        })),
        Some(LdapErrorKind::Configuration)
    );
    let closed = LdapUrl::parse(CLOSED).unwrap();
    assert_eq!(
        kind(
            check(LdapConnection {
                urls: vec![closed.clone(), server.plain.clone()],
                ..server.connection()
            })
            .await
        ),
        None
    );
    assert_eq!(
        kind(
            check(LdapConnection {
                urls: vec![closed],
                ..server.connection()
            })
            .await
        ),
        Some(LdapErrorKind::Unavailable)
    );
}

#[tokio::test]
async fn tls_connections_trust_the_given_certificates() {
    let server = server().await;
    let trusting = |connection: LdapConnection| LdapConnection {
        trusted_certificates: vec![server.ca.clone()],
        ..connection
    };
    let start_tls = LdapConnection {
        transport: LdapTransport::StartTls,
        ..server.connection()
    };
    let ldaps = LdapConnection {
        urls: vec![server.tls.clone()],
        ..server.connection()
    };
    for connection in [trusting(start_tls.clone()), trusting(ldaps.clone())] {
        let directory = directory(&connection).unwrap();
        assert_eq!(kind(directory.check().await), None);
        let (dn, password) = credentials(0);
        assert_eq!(
            directory.authenticate(&dn, &password).await.unwrap(),
            Bind::Accepted
        );
    }
    for untrusted in [start_tls, ldaps] {
        assert_eq!(
            kind(directory(&untrusted).unwrap().check().await),
            Some(LdapErrorKind::Unavailable)
        );
    }
    let broken = LdapConnection {
        trusted_certificates: vec![X509Certificate::new("bm90IGEgY2VydGlmaWNhdGU=")],
        ..server.connection()
    };
    assert_eq!(kind(directory(&broken)), Some(LdapErrorKind::Configuration));
}

#[tokio::test]
async fn entries_are_added_changed_given_passwords_and_deleted() {
    let server = server().await;
    let directory = directory(&server.connection()).unwrap();
    let dn = LdapDn::parse(&format!("uid=newcomer,{PEOPLE}")).unwrap();
    let new_password = Secret::new("a-new-password");
    let text = |values: &[&str]| {
        values
            .iter()
            .map(|value| value.as_bytes().to_vec())
            .collect()
    };
    let attributes: Vec<(String, Vec<Vec<u8>>)> = vec![
        ("objectClass".to_owned(), text(&[PERSON_CLASS])),
        ("uid".to_owned(), text(&["newcomer"])),
        ("cn".to_owned(), text(&["New Comer"])),
        ("sn".to_owned(), text(&["Comer"])),
    ];
    directory.add(&dn, &attributes).await.unwrap();
    assert_eq!(
        kind(directory.add(&dn, &attributes).await),
        Some(LdapErrorKind::Refused),
        "the entry exists"
    );
    directory
        .modify(
            &dn,
            &[
                Change::replace("mail", ["new@example.org".to_owned()]),
                Change::Remove {
                    attribute: "cn".to_owned(),
                    values: text(&["New Comer"]),
                },
                Change::Add {
                    attribute: "cn".to_owned(),
                    values: text(&["Newcomer"]),
                },
            ],
        )
        .await
        .unwrap();
    let people = LdapDn::parse(PEOPLE).unwrap();
    let find = || {
        let filter = Filter::equals("uid", "newcomer");
        let (directory, people) = (&directory, &people);
        async move {
            directory
                .search(&Search {
                    base: people,
                    scope: Scope::OneLevel,
                    filter: &filter,
                    attributes: &["mail", "cn"],
                })
                .await
                .unwrap()
        }
    };
    let found = find().await;
    assert_eq!(found[0].first("mail"), Some("new@example.org"));
    assert_eq!(found[0].values("cn"), ["Newcomer"]);

    directory
        .set_password(&dn, &new_password, PasswordWrite::ModifyOperation)
        .await
        .unwrap();
    assert_eq!(
        directory.authenticate(&dn, &new_password).await.unwrap(),
        Bind::Accepted
    );
    assert_eq!(
        kind(
            directory
                .set_password(&dn, &Secret::new(""), PasswordWrite::ModifyOperation)
                .await
        ),
        Some(LdapErrorKind::Refused)
    );

    directory.delete(&dn).await.unwrap();
    assert_eq!(find().await, Vec::<kc_federation_ldap::Entry>::new());
    assert_eq!(
        kind(directory.delete(&dn).await),
        Some(LdapErrorKind::Refused)
    );
}
