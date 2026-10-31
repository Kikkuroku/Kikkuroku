use std::collections::BTreeSet;
use std::num::NonZeroU32;

use kc_federation_ldap::{Directory, Filter, LdapDirectory, LdapErrorKind, Scope, Search};
use kc_model::{LdapConnection, LdapDn, LdapTransport, LdapUrl, Secret, X509Certificate};

use crate::common::{PEOPLE, PERSON_CLASS, USERS, admin, person, refer_elsewhere, server};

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
    let paged = LdapDirectory::new(&LdapConnection {
        page_size: NonZeroU32::new(PAGE_SIZE),
        ..server.connection()
    })
    .unwrap();
    let unpaged = LdapDirectory::new(&server.connection()).unwrap();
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
    assert!(paged.authenticate(&dn, &password).await.unwrap());
    assert!(
        !paged
            .authenticate(&dn, &Secret::new("wrong"))
            .await
            .unwrap()
    );
    assert!(!paged.authenticate(&dn, &Secret::new("")).await.unwrap());
    let (other, _) = credentials(2);
    assert!(!paged.authenticate(&other, &password).await.unwrap());
}

#[tokio::test]
async fn searches_pass_over_references_to_other_servers() {
    let server = server().await;
    refer_elsewhere(&server).await;
    let people = LdapDn::parse(PEOPLE).unwrap();
    let everyone = Filter::equals("objectClass", PERSON_CLASS);
    for page_size in [NonZeroU32::new(PAGE_SIZE), None] {
        let directory = LdapDirectory::new(&LdapConnection {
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
async fn the_realm_binds_as_configured_at_the_first_server_that_answers() {
    let server = server().await;
    let check = |connection: LdapConnection| async move {
        LdapDirectory::new(&connection).unwrap().check().await
    };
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
        kind(LdapDirectory::new(&LdapConnection {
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
        let directory = LdapDirectory::new(&connection).unwrap();
        assert_eq!(kind(directory.check().await), None);
        let (dn, password) = credentials(0);
        assert!(directory.authenticate(&dn, &password).await.unwrap());
    }
    for untrusted in [start_tls, ldaps] {
        assert_eq!(
            kind(LdapDirectory::new(&untrusted).unwrap().check().await),
            Some(LdapErrorKind::Unavailable)
        );
    }
    let broken = LdapConnection {
        trusted_certificates: vec![X509Certificate::new("bm90IGEgY2VydGlmaWNhdGU=")],
        ..server.connection()
    };
    assert_eq!(
        kind(LdapDirectory::new(&broken)),
        Some(LdapErrorKind::Configuration)
    );
}
