//! Key encryption keys of Google Cloud KMS, against a KMS, token endpoint and metadata server of
//! the test's own: the token endpoint checks the service account's signed assertions, KMS binds
//! each ciphertext to its additional authenticated data.

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU64;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use axum::extract::{Form, Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use kc_crypto::{SigningKey, UnverifiedJws, base64, from_base64url, generate_key};
use kc_model::{
    KeyAlgorithm, KeyMaterial, RealmId, RealmKeyId, TenantContext, TenantId, Timestamp,
};
use kc_server::config::{
    EncryptionConfig, GcpCredentialsConfig, GcpKeyName, GcpKmsConfig, KeyConfig, KeyId, KeySource,
};
use kc_server::key_encryption::key_encryption_keys;
use kc_storage::{ErrorKind, KeyEncryptionKeys, StorageResult};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use url::Url;
use uuid::Uuid;

const KEY: &str = "projects/acme-iam/locations/europe-west3/keyRings/kikkuroku/cryptoKeys/kek";
const ACCOUNT: &str = "kek@acme-iam.iam.gserviceaccount.com";
const KID: &str = "4e3f1b2c";
const CONTEXT: &[u8] = b"kc-data-key$v1$tenant$1";
const DATA_KEY: &[u8] = &[7; 32];

/// What the mock knows: the account's key, the tokens it issued and revoked, and the
/// ciphertexts it made, with their plaintext and additional authenticated data.
#[derive(Default)]
struct Mock {
    account: Option<Arc<SigningKey>>,
    token_uri: String,
    issued: Vec<String>,
    revoked: BTreeSet<String>,
    sealed: BTreeMap<String, (String, String)>,
}

type Shared = Arc<Mutex<Mock>>;

fn api_error(status: StatusCode, name: &str) -> (StatusCode, Json<Value>) {
    (
        status,
        Json(json!({"error": {"code": status.as_u16(), "message": name, "status": name}})),
    )
}

fn issue(mock: &Shared) -> Json<Value> {
    let mut mock = mock.lock().unwrap();
    let token = format!("ya29.{}", mock.issued.len());
    mock.issued.push(token.clone());
    Json(json!({"access_token": token, "expires_in": 3600, "token_type": "Bearer"}))
}

async fn token(
    State(mock): State<Shared>,
    Form(form): Form<BTreeMap<String, String>>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let refused = || {
        (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "invalid_grant", "error_description": "bad assertion"})),
        )
    };
    let (key, token_uri) = {
        let mock = mock.lock().unwrap();
        (
            mock.account.clone().ok_or_else(refused)?,
            mock.token_uri.clone(),
        )
    };
    if form.get("grant_type").map(String::as_str)
        != Some("urn:ietf:params:oauth:grant-type:jwt-bearer")
    {
        return Err(refused());
    }
    let assertion = form.get("assertion").ok_or_else(refused)?;
    let jws = UnverifiedJws::parse(assertion).map_err(|_| refused())?;
    if jws.header().kid.as_deref() != Some(KID) {
        return Err(refused());
    }
    let claims: Value =
        serde_json::from_slice(&jws.verify(key.as_ref()).map_err(|_| refused())?).unwrap();
    let expected = (
        claims["iss"] == ACCOUNT,
        claims["aud"] == token_uri.as_str(),
        claims["scope"] == "https://www.googleapis.com/auth/cloudkms",
    );
    if expected != (true, true, true) {
        return Err(refused());
    }
    Ok(issue(&mock))
}

async fn metadata(
    State(mock): State<Shared>,
    headers: HeaderMap,
) -> Result<Json<Value>, StatusCode> {
    if headers
        .get("metadata-flavor")
        .and_then(|value| value.to_str().ok())
        == Some("Google")
    {
        Ok(issue(&mock))
    } else {
        Err(StatusCode::FORBIDDEN)
    }
}

async fn kms(
    State(mock): State<Shared>,
    Path(method): Path<String>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> (StatusCode, Json<Value>) {
    let mut mock = mock.lock().unwrap();
    let token = headers
        .get("authorization")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .unwrap_or_default()
        .to_owned();
    if !mock.issued.contains(&token) || mock.revoked.contains(&token) {
        return api_error(StatusCode::UNAUTHORIZED, "UNAUTHENTICATED");
    }
    let aad = body["additionalAuthenticatedData"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    match method.strip_prefix(&format!("{KEY}:")) {
        Some("encrypt") => {
            let ciphertext = base64(format!("ct-{}", mock.sealed.len()).as_bytes());
            let plaintext = body["plaintext"].as_str().unwrap_or_default().to_owned();
            mock.sealed.insert(ciphertext.clone(), (plaintext, aad));
            (
                StatusCode::OK,
                Json(json!({"name": KEY, "ciphertext": ciphertext})),
            )
        }
        Some("decrypt") => {
            let ciphertext = body["ciphertext"].as_str().unwrap_or_default();
            match mock.sealed.get(ciphertext) {
                Some((plaintext, sealed_aad)) if *sealed_aad == aad => {
                    (StatusCode::OK, Json(json!({"plaintext": plaintext})))
                }
                _ => api_error(StatusCode::BAD_REQUEST, "INVALID_ARGUMENT"),
            }
        }
        _ => api_error(StatusCode::NOT_FOUND, "NOT_FOUND"),
    }
}

/// The mock at its address, with the account's key file written to `key_file`.
struct Google {
    mock: Shared,
    endpoint: Url,
    key_file: PathBuf,
}

impl Google {
    async fn started() -> Self {
        let mock = Shared::default();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
        let app = Router::new()
            .route("/token", post(token))
            .route(
                "/computeMetadata/v1/instance/service-accounts/default/token",
                get(metadata),
            )
            .route("/v1/{*method}", post(kms))
            .with_state(Arc::clone(&mock));
        tokio::spawn(async move { axum::serve(listener, app).await });

        let realm = TenantContext::new(TenantId::generate()).realm(RealmId::generate());
        let realm_key = generate_key(
            RealmKeyId::generate(),
            realm,
            KeyAlgorithm::Rs256,
            Timestamp::now(),
        )
        .unwrap();
        let der = match &realm_key.material {
            KeyMaterial::Pkcs8(der) => Some(der),
            KeyMaterial::Symmetric(_) => None,
        }
        .unwrap();
        let pem = format!(
            "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
            base64(&from_base64url(der.expose()).unwrap())
        );
        let token_uri = endpoint.join("token").unwrap().to_string();
        let key_file = std::env::temp_dir().join(Uuid::now_v7().to_string());
        let contents = json!({
            "type": "service_account", "project_id": "acme-iam", "private_key_id": KID,
            "private_key": pem, "client_email": ACCOUNT, "token_uri": token_uri,
        });
        tokio::fs::write(&key_file, contents.to_string())
            .await
            .unwrap();
        {
            let mut mock = mock.lock().unwrap();
            mock.account = Some(Arc::new(SigningKey::load(&realm_key).unwrap()));
            mock.token_uri = token_uri;
        }
        Self {
            mock,
            endpoint,
            key_file,
        }
    }

    fn config(&self, credentials: GcpCredentialsConfig) -> EncryptionConfig {
        config(&self.endpoint, credentials)
    }
}

impl Drop for Google {
    fn drop(&mut self) {
        drop(std::fs::remove_file(&self.key_file));
    }
}

fn config(endpoint: &Url, credentials: GcpCredentialsConfig) -> EncryptionConfig {
    EncryptionConfig {
        key: KeyConfig {
            id: KeyId::try_from("gcp-1".to_owned()).unwrap(),
            source: KeySource::GcpKms {
                gcp_kms: Box::new(GcpKmsConfig {
                    key: GcpKeyName::try_from(KEY.to_owned()).unwrap(),
                    endpoint: Some(endpoint.clone()),
                    credentials,
                    ca_file: None,
                    timeout_secs: NonZeroU64::new(5).unwrap(),
                }),
            },
        },
        previous: Vec::new(),
        accept_unsealed: false,
    }
}

async fn wrapped_and_unwrapped(keys: &KeyEncryptionKeys) -> StorageResult<Vec<u8>> {
    let wrapped = keys.current().wrap(DATA_KEY, CONTEXT).await?;
    keys.current()
        .unwrap(&wrapped, CONTEXT)
        .await
        .map(|key| key.to_vec())
}

#[tokio::test]
async fn service_accounts_wrap_data_keys_for_their_context() {
    let google = Google::started().await;
    let credentials = GcpCredentialsConfig::ServiceAccount {
        key_file: google.key_file.clone(),
    };
    let keys = key_encryption_keys(&google.config(credentials))
        .await
        .unwrap();
    assert_eq!(wrapped_and_unwrapped(&keys).await.unwrap(), DATA_KEY);
    assert_eq!(
        google.mock.lock().unwrap().issued.len(),
        1,
        "one token for every call"
    );

    let wrapped = keys.current().wrap(DATA_KEY, CONTEXT).await.unwrap();
    let elsewhere = keys
        .current()
        .unwrap(&wrapped, b"kc-data-key$v1$other$1")
        .await
        .unwrap_err();
    assert_eq!(elsewhere.kind(), ErrorKind::Encryption, "{elsewhere}");

    {
        let mut mock = google.mock.lock().unwrap();
        let issued = mock.issued.clone();
        mock.revoked.extend(issued);
    }
    assert_eq!(
        wrapped_and_unwrapped(&keys).await.unwrap(),
        DATA_KEY,
        "a refused token is replaced"
    );
    assert_eq!(google.mock.lock().unwrap().issued.len(), 2);
}

#[tokio::test]
async fn metadata_servers_give_the_tokens_of_workload_identities() {
    let google = Google::started().await;
    let credentials = GcpCredentialsConfig::Metadata {
        endpoint: Some(google.endpoint.clone()),
    };
    let keys = key_encryption_keys(&google.config(credentials))
        .await
        .unwrap();
    assert_eq!(wrapped_and_unwrapped(&keys).await.unwrap(), DATA_KEY);
}

#[tokio::test]
async fn broken_key_files_and_kms_out_of_reach_are_told_apart() {
    let google = Google::started().await;
    tokio::fs::write(&google.key_file, r#"{"type": "authorized_user"}"#)
        .await
        .unwrap();
    let credentials = GcpCredentialsConfig::ServiceAccount {
        key_file: google.key_file.clone(),
    };
    let broken = key_encryption_keys(&google.config(credentials))
        .await
        .unwrap_err();
    assert_eq!(broken.kind(), ErrorKind::Encryption, "{broken}");

    let nowhere = Url::parse("http://127.0.0.1:9/").unwrap();
    let metadata = GcpCredentialsConfig::Metadata {
        endpoint: Some(nowhere.clone()),
    };
    let unreachable = key_encryption_keys(&config(&nowhere, metadata))
        .await
        .unwrap_err();
    assert_eq!(unreachable.kind(), ErrorKind::Unavailable, "{unreachable}");
}
