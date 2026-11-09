//! A throw-away OpenLDAP server per test, with `USERS` people under `PEOPLE`, StartTLS and
//! LDAPS on a certificate of a test CA for `localhost`.

use std::collections::HashSet;

use kc_crypto::base64;
use kc_federation_ldap::{LdapDirectory, LdapResult, LdapUserFederation};
use kc_model::{LdapBind, LdapBindName, LdapConnection, LdapUrl, Secret, X509Certificate};
use kc_net::Destinations;
use ldap3::{Ldap, LdapConnAsync};
use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair};
use testcontainers_modules::testcontainers::core::{IntoContainerPort, WaitFor};
use testcontainers_modules::testcontainers::runners::AsyncRunner;
use testcontainers_modules::testcontainers::{ContainerAsync, GenericImage, ImageExt};

pub(crate) const ADMIN: &str = "cn=admin,dc=example,dc=org";
pub(crate) const ADMIN_PASSWORD: &str = "admin-secret";
pub(crate) const PEOPLE: &str = "ou=people,dc=example,dc=org";
pub(crate) const GROUPS: &str = "ou=groups,dc=example,dc=org";
pub(crate) const USERS: usize = 5;
pub(crate) const PERSON_CLASS: &str = "inetOrgPerson";
/// Below `PEOPLE`, a referral to another server.
const ELSEWHERE: &str = "ou=elsewhere,ou=people,dc=example,dc=org";

const IMAGE: &str = "osixia/openldap";
const TAG: &str = "1.5.0";
const READY: &str = "slapd starting";
const CERTIFICATES: &str = "/container/service/slapd/assets/certs/";
const LDAP_PORT: u16 = 389;
const LDAPS_PORT: u16 = 636;
const HOST: &str = "localhost";

pub(crate) struct Server {
    _container: ContainerAsync<GenericImage>,
    pub(crate) plain: LdapUrl,
    pub(crate) tls: LdapUrl,
    /// The certificate of the CA that issued the server's.
    pub(crate) ca: X509Certificate,
}

/// The test servers' addresses: the loopback interface.
pub(crate) fn local() -> Destinations {
    Destinations::new(["127.0.0.0/8".parse().unwrap(), "::1/128".parse().unwrap()])
}

pub(crate) fn directory(connection: &LdapConnection) -> LdapResult<LdapDirectory> {
    LdapDirectory::new(connection, &local())
}

pub(crate) fn federation() -> LdapUserFederation {
    LdapUserFederation::default().with_destinations(local())
}

impl Server {
    /// The plain connection binding as the directory's administrator.
    pub(crate) fn connection(&self) -> LdapConnection {
        LdapConnection::new(vec![self.plain.clone()], admin(ADMIN_PASSWORD))
    }
}

pub(crate) fn admin(password: &str) -> LdapBind {
    LdapBind::Simple {
        name: LdapBindName::parse(ADMIN).unwrap(),
        password: Secret::new(password),
    }
}

/// The `uid`, distinguished name and password of the person `index`.
pub(crate) fn person(index: usize) -> (String, String, String) {
    let uid = format!("user{index}");
    let dn = format!("uid={uid},{PEOPLE}");
    (uid, dn, format!("password-{index}"))
}

pub(crate) fn email(index: usize) -> String {
    format!("user{index}@example.org")
}

/// Parameters of the test CA's certificate.
fn authority() -> CertificateParams {
    let mut params = CertificateParams::default();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params
}

pub(crate) async fn server() -> Server {
    let ca = CertifiedIssuer::self_signed(authority(), KeyPair::generate().unwrap()).unwrap();
    let key = KeyPair::generate().unwrap();
    let certificate = CertificateParams::new(vec![HOST.to_owned()])
        .unwrap()
        .signed_by(&key, &ca)
        .unwrap();
    let container = GenericImage::new(IMAGE, TAG)
        .with_wait_for(WaitFor::message_on_stderr(READY))
        .with_exposed_port(LDAP_PORT.tcp())
        .with_exposed_port(LDAPS_PORT.tcp())
        .with_env_var("LDAP_ORGANISATION", "Example")
        .with_env_var("LDAP_DOMAIN", "example.org")
        .with_env_var("LDAP_ADMIN_PASSWORD", ADMIN_PASSWORD)
        .with_env_var("LDAP_TLS_VERIFY_CLIENT", "never")
        .with_copy_to(format!("{CERTIFICATES}ca.crt"), ca.pem().into_bytes())
        .with_copy_to(
            format!("{CERTIFICATES}ldap.crt"),
            certificate.pem().into_bytes(),
        )
        .with_copy_to(
            format!("{CERTIFICATES}ldap.key"),
            key.serialize_pem().into_bytes(),
        )
        .start()
        .await
        .expect("start OpenLDAP");
    let port = |port: u16| {
        let container = &container;
        async move {
            container
                .get_host_port_ipv4(port.tcp())
                .await
                .expect("container port")
        }
    };
    let plain = LdapUrl::parse(&format!("ldap://{HOST}:{}", port(LDAP_PORT).await)).unwrap();
    let tls = LdapUrl::parse(&format!("ldaps://{HOST}:{}", port(LDAPS_PORT).await)).unwrap();
    seed(&plain).await;
    Server {
        _container: container,
        plain,
        tls,
        ca: X509Certificate::new(base64(ca.der())),
    }
}

fn values(value: &str) -> HashSet<String> {
    HashSet::from([value.to_owned()])
}

/// A connection to `url` bound as the administrator.
async fn as_admin(url: &LdapUrl) -> Ldap {
    let (connection, mut ldap) = LdapConnAsync::new(url.as_str()).await.unwrap();
    tokio::spawn(async move { connection.drive().await });
    ldap.simple_bind(ADMIN, ADMIN_PASSWORD)
        .await
        .unwrap()
        .success()
        .unwrap();
    ldap
}

/// Adds `ELSEWHERE`, which subtree searches of `PEOPLE` answer with a reference besides the
/// entries.
pub(crate) async fn refer_elsewhere(server: &Server) {
    let mut ldap = as_admin(&server.plain).await;
    ldap.add(
        ELSEWHERE,
        vec![
            (
                "objectClass".to_owned(),
                HashSet::from(["referral".to_owned(), "extensibleObject".to_owned()]),
            ),
            ("ou".to_owned(), values("elsewhere")),
            (
                "ref".to_owned(),
                values("ldap://elsewhere.example/ou=people,dc=example,dc=org"),
            ),
        ],
    )
    .await
    .unwrap()
    .success()
    .unwrap();
    ldap.unbind().await.unwrap();
}

/// Adds `PEOPLE` and its `USERS` people as the administrator.
async fn seed(url: &LdapUrl) {
    let mut ldap = as_admin(url).await;
    ldap.add(
        PEOPLE,
        vec![
            ("objectClass".to_owned(), values("organizationalUnit")),
            ("ou".to_owned(), values("people")),
        ],
    )
    .await
    .unwrap()
    .success()
    .unwrap();
    for index in 0..USERS {
        let (uid, dn, password) = person(index);
        ldap.add(
            &dn,
            vec![
                ("objectClass".to_owned(), values(PERSON_CLASS)),
                ("uid".to_owned(), values(&uid)),
                ("cn".to_owned(), values(&format!("Person {index}"))),
                ("sn".to_owned(), values("Person")),
                ("givenName".to_owned(), values(&format!("Given {index}"))),
                ("mail".to_owned(), values(&email(index))),
                ("userPassword".to_owned(), values(&password)),
            ],
        )
        .await
        .unwrap()
        .success()
        .unwrap();
    }
    ldap.unbind().await.unwrap();
}

/// Adds the `groupOfUniqueNames` `cn=<name>` under `ou=groups` with `members` (distinguished
/// names), making `ou=groups` first if needed; OpenLDAP's `memberOf` overlay then lists the
/// group on each member.
pub(crate) async fn add_group(url: &LdapUrl, name: &str, members: &[String]) -> String {
    let (connection, mut ldap) = LdapConnAsync::new(url.as_str()).await.unwrap();
    tokio::spawn(async move { connection.drive().await });
    ldap.simple_bind(ADMIN, ADMIN_PASSWORD)
        .await
        .unwrap()
        .success()
        .unwrap();
    let values = |value: &str| HashSet::from([value.to_owned()]);
    ldap.add(
        GROUPS,
        vec![
            ("objectClass".to_owned(), values("organizationalUnit")),
            ("ou".to_owned(), values("groups")),
        ],
    )
    .await
    .unwrap();
    let dn = format!("cn={name},{GROUPS}");
    ldap.add(
        &dn,
        vec![
            ("objectClass".to_owned(), values("groupOfUniqueNames")),
            ("cn".to_owned(), values(name)),
            ("uniqueMember".to_owned(), members.iter().cloned().collect()),
        ],
    )
    .await
    .unwrap()
    .success()
    .unwrap();
    ldap.unbind().await.unwrap();
    dn
}

/// Adds the `posixGroup` `cn=<name>` under `ou=groups` naming its members by `uid`.
pub(crate) async fn add_posix_group(url: &LdapUrl, name: &str, uids: &[String]) {
    let (connection, mut ldap) = LdapConnAsync::new(url.as_str()).await.unwrap();
    tokio::spawn(async move { connection.drive().await });
    ldap.simple_bind(ADMIN, ADMIN_PASSWORD)
        .await
        .unwrap()
        .success()
        .unwrap();
    let values = |value: &str| HashSet::from([value.to_owned()]);
    ldap.add(
        GROUPS,
        vec![
            ("objectClass".to_owned(), values("organizationalUnit")),
            ("ou".to_owned(), values("groups")),
        ],
    )
    .await
    .unwrap();
    ldap.add(
        &format!("cn={name},{GROUPS}"),
        vec![
            ("objectClass".to_owned(), values("posixGroup")),
            ("cn".to_owned(), values(name)),
            ("gidNumber".to_owned(), values("1000")),
            ("memberUid".to_owned(), uids.iter().cloned().collect()),
        ],
    )
    .await
    .unwrap()
    .success()
    .unwrap();
    ldap.unbind().await.unwrap();
}
