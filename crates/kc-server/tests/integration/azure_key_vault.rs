//! Key encryption keys of Azure Key Vault, against a vault, Entra ID token endpoint and instance
//! metadata service of the test's own. The vault keeps what it wraps as it is, so the context
//! check is the server's own.

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU64;
use std::sync::{Arc, Mutex};

use axum::extract::{Form, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use kc_model::Secret;
use kc_server::config::{
    AzureCredentialsConfig, AzureKeyVaultConfig, AzureName, EncryptionConfig, KeyConfig, KeyId,
    KeySource,
};
use kc_server::key_encryption::key_encryption_keys;
use kc_storage::{ErrorKind, KeyEncryptionKeys, StorageResult};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use url::Url;
use uuid::Uuid;

const TENANT: &str = "acme.onmicrosoft.com";
const CLIENT: &str = "0b1c2d3e-kikkuroku";
const CLIENT_SECRET: &str = "s3cret";
const FEDERATED_TOKEN: &str = "eyJhbGciOiJSUzI1NiJ9.e30.c2ln";
const RESOURCE: &str = "https://vault.azure.net";
const KEY: &str = "kek";
const VERSION: &str = "4c3b2a19";
const CONTEXT: &[u8] = b"kc-data-key$v1$tenant$1";
const DATA_KEY: &[u8] = &[7; 32];

/// The tokens the mock issued and revoked, and what its vault wrapped.
#[derive(Default)]
struct Mock {
    vault: String,
    issued: Vec<String>,
    revoked: BTreeSet<String>,
    wrapped: BTreeMap<String, String>,
}

type Shared = Arc<Mutex<Mock>>;

fn issue(mock: &Shared, expires_in: &Value) -> Json<Value> {
    let mut mock = mock.lock().unwrap();
    let token = format!("eyJ0eXAi.{}", mock.issued.len());
    mock.issued.push(token.clone());
    Json(json!({"token_type": "Bearer", "access_token": token, "expires_in": expires_in}))
}

async fn entra(
    State(mock): State<Shared>,
    Path(tenant): Path<String>,
    Form(form): Form<BTreeMap<String, String>>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let field = |name: &str| form.get(name).map(String::as_str);
    let proven = field("client_secret") == Some(CLIENT_SECRET)
        || (field("client_assertion_type")
            == Some("urn:ietf:params:oauth:client-assertion-type:jwt-bearer")
            && field("client_assertion") == Some(FEDERATED_TOKEN));
    let asked = tenant == TENANT
        && field("grant_type") == Some("client_credentials")
        && field("client_id") == Some(CLIENT)
        && field("scope") == Some("https://vault.azure.net/.default");
    if asked && proven {
        Ok(issue(&mock, &json!(3599)))
    } else {
        Err((
            StatusCode::UNAUTHORIZED,
            Json(json!({"error": "invalid_client", "error_description": "AADSTS7000215"})),
        ))
    }
}

async fn imds(
    State(mock): State<Shared>,
    Query(query): Query<BTreeMap<String, String>>,
    headers: HeaderMap,
) -> Result<Json<Value>, StatusCode> {
    let metadata = headers
        .get("metadata")
        .and_then(|value| value.to_str().ok())
        == Some("true");
    let asked = query.get("api-version").map(String::as_str) == Some("2018-02-01")
        && query.get("resource").map(String::as_str) == Some(RESOURCE);
    if metadata && asked {
        Ok(issue(&mock, &json!("3599")))
    } else {
        Err(StatusCode::BAD_REQUEST)
    }
}

fn vault_error(status: StatusCode, code: &str) -> (StatusCode, Json<Value>) {
    (
        status,
        Json(json!({"error": {"code": code, "message": code}})),
    )
}

async fn vault(
    State(mock): State<Shared>,
    Path(path): Path<String>,
    Query(query): Query<BTreeMap<String, String>>,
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
        return vault_error(StatusCode::UNAUTHORIZED, "Unauthorized");
    }
    if query.get("api-version").map(String::as_str) != Some("7.4") || body["alg"] != "RSA-OAEP-256"
    {
        return vault_error(StatusCode::BAD_REQUEST, "BadParameter");
    }
    let kid = format!("{}keys/{KEY}/{VERSION}", mock.vault);
    let value = body["value"].as_str().unwrap_or_default().to_owned();
    match path.as_str() {
        "kek/wrapkey" => {
            let ciphertext = format!("ct{}", mock.wrapped.len());
            mock.wrapped.insert(ciphertext.clone(), value);
            (
                StatusCode::OK,
                Json(json!({"kid": kid, "value": ciphertext})),
            )
        }
        "kek/4c3b2a19/unwrapkey" => match mock.wrapped.get(&value) {
            Some(plaintext) => (
                StatusCode::OK,
                Json(json!({"kid": kid, "value": plaintext})),
            ),
            None => vault_error(StatusCode::BAD_REQUEST, "BadParameter"),
        },
        _ => vault_error(StatusCode::NOT_FOUND, "KeyNotFound"),
    }
}

async fn azure() -> (Shared, Url) {
    let mock = Shared::default();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
    mock.lock().unwrap().vault = endpoint.to_string();
    let app = Router::new()
        .route("/{tenant}/oauth2/v2.0/token", post(entra))
        .route("/metadata/identity/oauth2/token", get(imds))
        .route("/keys/{*path}", post(vault))
        .with_state(Arc::clone(&mock));
    tokio::spawn(async move { axum::serve(listener, app).await });
    (mock, endpoint)
}

fn name(name: &str) -> AzureName {
    AzureName::try_from(name.to_owned()).unwrap()
}

fn config(endpoint: &Url, credentials: AzureCredentialsConfig) -> EncryptionConfig {
    EncryptionConfig {
        key: KeyConfig {
            id: KeyId::try_from("azure-1".to_owned()).unwrap(),
            source: KeySource::AzureKeyVault {
                azure_key_vault: Box::new(AzureKeyVaultConfig {
                    vault: endpoint.clone(),
                    key: name(KEY),
                    credentials,
                    resource: Some(Url::parse(RESOURCE).unwrap()),
                    authority: Some(endpoint.clone()),
                    ca_file: None,
                    timeout_secs: NonZeroU64::new(5).unwrap(),
                }),
            },
        },
        previous: Vec::new(),
        accept_unsealed: false,
    }
}

fn client_secret(secret: &str) -> AzureCredentialsConfig {
    AzureCredentialsConfig::ClientSecret {
        tenant_id: name(TENANT),
        client_id: name(CLIENT),
        client_secret: Secret::new(secret),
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
async fn applications_wrap_data_keys_for_their_context() {
    let (mock, endpoint) = azure().await;
    let keys = key_encryption_keys(&config(&endpoint, client_secret(CLIENT_SECRET)))
        .await
        .unwrap();
    assert_eq!(wrapped_and_unwrapped(&keys).await.unwrap(), DATA_KEY);
    assert_eq!(
        mock.lock().unwrap().issued.len(),
        1,
        "one token for every call"
    );

    let wrapped = keys.current().wrap(DATA_KEY, CONTEXT).await.unwrap();
    assert!(
        String::from_utf8(wrapped.clone())
            .unwrap()
            .starts_with("4c3b2a19:"),
        "the key version is stored with the ciphertext"
    );
    let elsewhere = keys
        .current()
        .unwrap(&wrapped, b"kc-data-key$v1$other$1")
        .await
        .unwrap_err();
    assert_eq!(elsewhere.kind(), ErrorKind::Encryption, "{elsewhere}");

    {
        let mut mock = mock.lock().unwrap();
        let issued = mock.issued.clone();
        mock.revoked.extend(issued);
    }
    assert_eq!(
        wrapped_and_unwrapped(&keys).await.unwrap(),
        DATA_KEY,
        "a refused token is replaced"
    );
    assert_eq!(mock.lock().unwrap().issued.len(), 2);
}

#[tokio::test]
async fn workload_and_managed_identities_get_tokens_of_their_own() {
    let (_, endpoint) = azure().await;
    let token_file = std::env::temp_dir().join(Uuid::now_v7().to_string());
    tokio::fs::write(&token_file, format!("{FEDERATED_TOKEN}\n"))
        .await
        .unwrap();
    let workload = AzureCredentialsConfig::WorkloadIdentity {
        tenant_id: name(TENANT),
        client_id: name(CLIENT),
        token_file: token_file.clone(),
    };
    let keys = key_encryption_keys(&config(&endpoint, workload))
        .await
        .unwrap();
    assert_eq!(wrapped_and_unwrapped(&keys).await.unwrap(), DATA_KEY);
    tokio::fs::remove_file(&token_file).await.unwrap();

    let managed = AzureCredentialsConfig::ManagedIdentity {
        client_id: None,
        endpoint: Some(endpoint.clone()),
    };
    let keys = key_encryption_keys(&config(&endpoint, managed))
        .await
        .unwrap();
    assert_eq!(wrapped_and_unwrapped(&keys).await.unwrap(), DATA_KEY);
}

#[tokio::test]
async fn refused_applications_and_vaults_out_of_reach_are_told_apart() {
    let (_, endpoint) = azure().await;
    let refused = key_encryption_keys(&config(&endpoint, client_secret("wrong")))
        .await
        .unwrap_err();
    assert_eq!(refused.kind(), ErrorKind::Encryption, "{refused}");

    let nowhere = Url::parse("http://127.0.0.1:9/").unwrap();
    let unreachable = key_encryption_keys(&config(&nowhere, client_secret(CLIENT_SECRET)))
        .await
        .unwrap_err();
    assert_eq!(unreachable.kind(), ErrorKind::Unavailable, "{unreachable}");
}
