//! Key encryption keys of a Transit engine: `OpenBao` in a container, reached with a token from a
//! file or by logging in with a JWT.

use std::net::{Ipv4Addr, SocketAddr};
use std::num::NonZeroU64;
use std::path::{Path, PathBuf};

use kc_crypto::{JwkSet, JwsHeader, SigningKey, base64, from_base64url, generate_key, sign};
use kc_model::{KeyAlgorithm, RealmId, RealmKeyId, Tenant, TenantId, Timestamp};
use kc_server::config::{
    EncryptionConfig, KeyConfig, KeyId, KeySource, TransitAuth, TransitConfig, TransitPath,
};
use kc_server::key_encryption::key_encryption_keys;
use kc_storage::{ErrorKind, KeyEncryptionKeys, StorageResult};
use serde_json::{Value, json};
use testcontainers_modules::testcontainers::core::{ExecCommand, IntoContainerPort, WaitFor};
use testcontainers_modules::testcontainers::runners::AsyncRunner;
use testcontainers_modules::testcontainers::{ContainerAsync, GenericImage, ImageExt};
use tokio::net::TcpListener;
use url::Url;
use uuid::Uuid;

const IMAGE: &str = "openbao/openbao";
const TAG: &str = "2.7.1";
const READY: &str = "OpenBao server started";
const PORT: u16 = 8200;
const ROOT_TOKEN: &str = "root";
const TOKEN_HEADER: &str = "x-vault-token";
const DEVELOPMENT: [&str; 4] = [
    "server",
    "-dev",
    "-dev-root-token-id=root",
    "-dev-listen-address=0.0.0.0:8200",
];
/// TLS on a certificate of an authority whose certificate is written to `CA_FILE`.
const DEVELOPMENT_TLS: [&str; 2] = ["-dev-tls", "-dev-tls-cert-dir=/tmp"];
const CA_FILE: &str = "/tmp/vault-ca.pem";
/// The label of every container the tests start.
const LABEL: &str = "kikkuroku.tests";
const LABEL_VALUE: &str = "kc-server";

const KEY: &str = "kikkuroku";
const POLICY: &str = "kikkuroku";
const ROLE: &str = "kikkuroku";
const JWT_MOUNT: &str = "jwt";
const ISSUER: &str = "https://issuer.example";
const AUDIENCE: &str = "openbao";
const SUBJECT: &str = "system:serviceaccount:iam:kikkuroku";
const JWT_LIFETIME_SECS: i64 = 600;

const CONTEXT: &[u8] = b"kc-data-key$v1$tenant$1";
const DATA_KEY: &[u8] = &[7; 32];
/// The DER of an EC P-256 public key up to its point.
const P256_SPKI_PREFIX: &[u8] = &[
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04,
];

/// `OpenBao` in development mode, with a Transit key `KEY` the policy `POLICY` may use.
struct OpenBao {
    _container: ContainerAsync<GenericImage>,
    address: Url,
    http: reqwest::Client,
    /// The authority that issued the server's certificate, with TLS.
    ca: Option<Vec<u8>>,
}

impl OpenBao {
    async fn started(tls: bool) -> Self {
        let command = DEVELOPMENT
            .into_iter()
            .chain(tls.then_some(DEVELOPMENT_TLS).into_iter().flatten());
        let container = GenericImage::new(IMAGE, TAG)
            .with_wait_for(WaitFor::message_on_stdout(READY))
            .with_exposed_port(PORT.tcp())
            .with_cmd(command)
            .with_label(LABEL, LABEL_VALUE)
            .start()
            .await
            .unwrap();
        let port = container.get_host_port_ipv4(PORT.tcp()).await.unwrap();
        let scheme = if tls { "https" } else { "http" };
        let address = Url::parse(&format!("{scheme}://localhost:{port}")).unwrap();
        let ca = if tls {
            let mut read = container
                .exec(ExecCommand::new(["cat", CA_FILE]))
                .await
                .unwrap();
            Some(read.stdout_to_vec().await.unwrap())
        } else {
            None
        };
        let roots = ca
            .iter()
            .flat_map(|pem| reqwest::Certificate::from_pem_bundle(pem).unwrap());
        let http = reqwest::Client::builder()
            .tls_certs_merge(roots)
            .build()
            .unwrap();
        let bao = Self {
            _container: container,
            address,
            http,
            ca,
        };
        bao.write("sys/mounts/transit", json!({"type": "transit"}))
            .await;
        bao.write(&format!("transit/keys/{KEY}"), json!({})).await;
        let policy = format!(
            "path \"transit/encrypt/{KEY}\" {{ capabilities = [\"update\"] }}\n\
             path \"transit/decrypt/{KEY}\" {{ capabilities = [\"update\"] }}"
        );
        bao.write(
            &format!("sys/policies/acl/{POLICY}"),
            json!({"policy": policy}),
        )
        .await;
        bao
    }

    /// The answer of the server to writing `body` to `path` as root.
    async fn write(&self, path: &str, body: Value) -> Value {
        let response = self
            .http
            .post(self.address.join(&format!("v1/{path}")).unwrap())
            .header(TOKEN_HEADER, ROOT_TOKEN)
            .json(&body)
            .send()
            .await
            .unwrap();
        let status = response.status();
        let text = response.text().await.unwrap();
        assert!(status.is_success(), "{path}: {status} {text}");
        serde_json::from_str(&text).unwrap_or(Value::Null)
    }

    /// A token with `POLICY` only.
    async fn token(&self) -> String {
        let created = self
            .write("auth/token/create", json!({"policies": [POLICY]}))
            .await;
        created["auth"]["client_token"].as_str().unwrap().to_owned()
    }

    /// Logins at `JWT_MOUNT` as `ROLE` with JWTs `key` signed.
    async fn trust(&self, key: &SigningKey) {
        self.write(&format!("sys/auth/{JWT_MOUNT}"), json!({"type": "jwt"}))
            .await;
        self.write(
            &format!("auth/{JWT_MOUNT}/config"),
            json!({"jwt_validation_pubkeys": [public_pem(key)], "bound_issuer": ISSUER}),
        )
        .await;
        self.write(
            &format!("auth/{JWT_MOUNT}/role/{ROLE}"),
            json!({
                "role_type": "jwt",
                "bound_audiences": [AUDIENCE],
                "user_claim": "sub",
                "token_policies": [POLICY],
                "token_ttl": "1h",
            }),
        )
        .await;
    }

    fn transit(&self, auth: TransitAuth, directory: &Path) -> TransitConfig {
        TransitConfig {
            address: self.address.clone(),
            mount: path("transit"),
            key: path(KEY),
            namespace: None,
            auth,
            ca_file: self.ca.as_ref().map(|pem| {
                let file = directory.join("ca.pem");
                std::fs::write(&file, pem).unwrap();
                file
            }),
            timeout_secs: NonZeroU64::new(5).unwrap(),
        }
    }
}

fn path(path: &str) -> TransitPath {
    TransitPath::try_from(path.to_owned()).unwrap()
}

fn config(id: &str, transit: TransitConfig) -> EncryptionConfig {
    EncryptionConfig {
        key: KeyConfig {
            id: KeyId::try_from(id.to_owned()).unwrap(),
            source: KeySource::Transit {
                transit: Box::new(transit),
            },
        },
        previous: Vec::new(),
        accept_unsealed: false,
    }
}

/// A directory of its own for each test.
async fn directory() -> PathBuf {
    let directory = std::env::temp_dir().join(Uuid::now_v7().to_string());
    tokio::fs::create_dir(&directory).await.unwrap();
    directory
}

async fn written(directory: &Path, name: &str, text: &str) -> PathBuf {
    let file = directory.join(name);
    tokio::fs::write(&file, text).await.unwrap();
    file
}

fn signing_key() -> SigningKey {
    let realm = Tenant::new(
        TenantId::generate(),
        "acme".parse().unwrap(),
        Timestamp::now(),
    )
    .context()
    .realm(RealmId::generate());
    let stored = generate_key(
        RealmKeyId::generate(),
        realm,
        KeyAlgorithm::Es256,
        Timestamp::now(),
    )
    .unwrap();
    SigningKey::load(&stored).unwrap()
}

/// The PEM of the public half of the EC P-256 `key`.
fn public_pem(key: &SigningKey) -> String {
    let jwk = serde_json::to_value(JwkSet {
        keys: vec![key.public_jwk().unwrap()],
    })
    .unwrap();
    let coordinate = |name: &str| from_base64url(jwk["keys"][0][name].as_str().unwrap()).unwrap();
    let der: Vec<u8> = [P256_SPKI_PREFIX.to_vec(), coordinate("x"), coordinate("y")].concat();
    format!(
        "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",
        base64(&der)
    )
}

fn jwt(key: &SigningKey) -> String {
    let now = Timestamp::now().unix_seconds();
    let claims = json!({
        "iss": ISSUER,
        "sub": SUBJECT,
        "aud": AUDIENCE,
        "iat": now,
        "exp": now + JWT_LIFETIME_SECS,
    });
    sign(&JwsHeader::for_key(key), claims.to_string().as_bytes(), key).unwrap()
}

/// `keys` wrap `DATA_KEY` and unwrap it for `CONTEXT` only; the wrapped form.
async fn round_trip(keys: &KeyEncryptionKeys) -> Vec<u8> {
    let wrapped = keys.current().wrap(DATA_KEY, CONTEXT).await.unwrap();
    assert_eq!(
        keys.current()
            .unwrap(&wrapped, CONTEXT)
            .await
            .unwrap()
            .as_slice(),
        DATA_KEY
    );
    let other = keys
        .current()
        .unwrap(&wrapped, b"another")
        .await
        .unwrap_err();
    assert_eq!(other.kind(), ErrorKind::Encryption, "{other}");
    wrapped
}

fn kind(result: StorageResult<KeyEncryptionKeys>) -> ErrorKind {
    result.unwrap_err().kind()
}

#[tokio::test]
async fn data_keys_are_wrapped_by_the_engine_for_their_context() {
    let bao = OpenBao::started(false).await;
    let directory = directory().await;
    let token_file = written(&directory, "token", &format!("{}\n", bao.token().await)).await;
    let auth = TransitAuth::Token { token_file };
    let keys = key_encryption_keys(&config("openbao", bao.transit(auth, &directory)))
        .await
        .unwrap();

    let wrapped = round_trip(&keys).await;
    assert!(wrapped.starts_with(b"vault:v1:"), "the engine's ciphertext");

    bao.write(&format!("transit/keys/{KEY}/rotate"), json!({}))
        .await;
    let rotated = keys.current().wrap(DATA_KEY, CONTEXT).await.unwrap();
    assert!(
        rotated.starts_with(b"vault:v2:"),
        "the key's newest version"
    );
    assert_eq!(
        keys.current()
            .unwrap(&wrapped, CONTEXT)
            .await
            .unwrap()
            .as_slice(),
        DATA_KEY,
        "older versions still unwrap"
    );
    tokio::fs::remove_dir_all(directory).await.unwrap();
}

#[tokio::test]
async fn logins_with_a_jwt_are_repeated_once_the_token_is_refused() {
    let bao = OpenBao::started(true).await;
    let key = signing_key();
    bao.trust(&key).await;
    let directory = directory().await;
    let jwt_file = written(&directory, "jwt", &jwt(&key)).await;
    let auth = TransitAuth::Jwt {
        mount: path(JWT_MOUNT),
        role: path(ROLE),
        jwt_file,
    };
    let keys = key_encryption_keys(&config("openbao", bao.transit(auth, &directory)))
        .await
        .unwrap();
    let wrapped = round_trip(&keys).await;

    bao.write(
        &format!("sys/leases/revoke-prefix/auth/{JWT_MOUNT}/login"),
        json!({}),
    )
    .await;
    assert_eq!(
        keys.current()
            .unwrap(&wrapped, CONTEXT)
            .await
            .unwrap()
            .as_slice(),
        DATA_KEY,
        "a new login after the token was revoked"
    );
    tokio::fs::remove_dir_all(directory).await.unwrap();
}

#[tokio::test]
async fn refused_tokens_and_unreachable_servers_are_told_apart() {
    let bao = OpenBao::started(false).await;
    let directory = directory().await;
    let token_file = written(&directory, "token", "not-a-token").await;
    let auth = TransitAuth::Token { token_file };
    let refused =
        key_encryption_keys(&config("openbao", bao.transit(auth.clone(), &directory))).await;
    assert_eq!(kind(refused), ErrorKind::Encryption);

    let closed = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .unwrap()
        .local_addr()
        .unwrap();
    let unreachable = TransitConfig {
        address: Url::parse(&format!("http://{closed}")).unwrap(),
        ..bao.transit(auth, &directory)
    };
    let unavailable = key_encryption_keys(&config("openbao", unreachable)).await;
    assert_eq!(kind(unavailable), ErrorKind::Unavailable);
    tokio::fs::remove_dir_all(directory).await.unwrap();
}
