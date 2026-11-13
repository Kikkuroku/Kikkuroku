//! Client certificates in place of passwords: the URL's `sslcert` and `sslkey` authenticate a
//! role PostgreSQL admits only by certificate.

use std::path::{Path, PathBuf};

use kc_storage_postgres::{PgStore, PoolSettings};
use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, DnType, IsCa, KeyPair};
use testcontainers_modules::postgres::Postgres;
use testcontainers_modules::testcontainers::runners::AsyncRunner;
use testcontainers_modules::testcontainers::{ContainerAsync, ImageExt};
use url::Url;
use uuid::Uuid;

use crate::support::{LABEL, LABEL_VALUE, POSTGRES_TAG, admin_url_of, database_owned_by};

/// The role certificates authenticate; PostgreSQL takes its name from the certificate.
const ROLE: &str = "kc_certified";
const HOST: &str = "localhost";
const LOOPBACK: &str = "127.0.0.1";
/// Where the server's files are copied in the container.
const SERVER_FILES: &str = "/certificates/";
/// The server's key, owned by `postgres` with mode 600 as PostgreSQL demands.
const SERVER_KEY: &str = "/var/lib/postgresql/server.key";
const CA: &str = "ca.crt";
const CLIENT_CERTIFICATE: &str = "client.crt";
const CLIENT_KEY: &str = "client.key";

struct CertifiedServer {
    _container: ContainerAsync<Postgres>,
    url: Url,
    database: String,
    files: PathBuf,
}

impl CertifiedServer {
    /// A server that admits `ROLE` over TLS with a certificate of its authority, and refuses it
    /// otherwise; its other roles sign in with passwords.
    async fn start() -> Self {
        let ca = CertifiedIssuer::self_signed(authority(), KeyPair::generate().unwrap()).unwrap();
        let server_key = KeyPair::generate().unwrap();
        let server = CertificateParams::new(vec![HOST.to_owned(), LOOPBACK.to_owned()])
            .unwrap()
            .signed_by(&server_key, &ca)
            .unwrap();
        let client_key = KeyPair::generate().unwrap();
        let client = client_params().signed_by(&client_key, &ca).unwrap();
        let hba = format!(
            "local all all trust\n\
             hostssl all {ROLE} all cert\n\
             hostnossl all {ROLE} all reject\n\
             host all all all scram-sha-256\n"
        );
        let start = format!(
            "install -o postgres -m 600 {SERVER_FILES}server.key {SERVER_KEY} && \
             exec docker-entrypoint.sh postgres -c ssl=on \
             -c ssl_cert_file={SERVER_FILES}server.crt -c ssl_key_file={SERVER_KEY} \
             -c ssl_ca_file={SERVER_FILES}{CA} -c hba_file={SERVER_FILES}pg_hba.conf"
        );
        let container = Postgres::default()
            .with_tag(POSTGRES_TAG)
            .with_label(LABEL, LABEL_VALUE)
            .with_copy_to(format!("{SERVER_FILES}{CA}"), ca.pem().into_bytes())
            .with_copy_to(
                format!("{SERVER_FILES}server.crt"),
                server.pem().into_bytes(),
            )
            .with_copy_to(
                format!("{SERVER_FILES}server.key"),
                server_key.serialize_pem().into_bytes(),
            )
            .with_copy_to(format!("{SERVER_FILES}pg_hba.conf"), hba.into_bytes())
            .with_cmd(["sh", "-c", &start])
            .start()
            .await
            .unwrap();
        let url = admin_url_of(&container).await;
        let database = database_owned_by(&url, ROLE).await;
        let files = std::env::temp_dir().join(format!("kc-certified-{}", Uuid::now_v7().simple()));
        std::fs::create_dir_all(&files).unwrap();
        for (name, content) in [
            (CA, ca.pem()),
            (CLIENT_CERTIFICATE, client.pem()),
            (CLIENT_KEY, client_key.serialize_pem()),
        ] {
            std::fs::write(files.join(name), content).unwrap();
        }
        Self {
            _container: container,
            url,
            database,
            files,
        }
    }

    /// The URL `ROLE` connects with over verified TLS, with the client certificate or without.
    fn role_url(&self, certificate: bool) -> String {
        let file = |name: &str| path(&self.files.join(name));
        let mut url = self.url.clone();
        url.set_username(ROLE).unwrap();
        url.set_password(None).unwrap();
        url.set_path(&self.database);
        url.query_pairs_mut()
            .append_pair("sslmode", "verify-full")
            .append_pair("sslrootcert", &file(CA));
        if certificate {
            url.query_pairs_mut()
                .append_pair("sslcert", &file(CLIENT_CERTIFICATE))
                .append_pair("sslkey", &file(CLIENT_KEY));
        }
        url.to_string()
    }
}

impl Drop for CertifiedServer {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.files).ok();
    }
}

fn authority() -> CertificateParams {
    let mut params = CertificateParams::default();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params
}

fn client_params() -> CertificateParams {
    let mut params = CertificateParams::default();
    params.distinguished_name.push(DnType::CommonName, ROLE);
    params
}

fn path(file: &Path) -> String {
    file.to_string_lossy().into_owned()
}

#[tokio::test]
async fn client_certificates_authenticate_in_place_of_passwords() {
    let server = CertifiedServer::start().await;

    let store = PgStore::connect(&server.role_url(true), &PoolSettings::default())
        .await
        .unwrap();
    store.migrate().await.unwrap();
    store.verify_schema().await.unwrap();

    let refused = PgStore::connect(&server.role_url(false), &PoolSettings::default()).await;
    assert!(refused.is_err());
}
