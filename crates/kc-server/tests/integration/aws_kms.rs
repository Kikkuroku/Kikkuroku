//! Key encryption keys of AWS KMS: moto's KMS and STS in a container, reached with access keys
//! or with temporary keys of a role assumed with a web identity token.

use std::num::NonZeroU64;
use std::path::PathBuf;

use kc_model::Secret;
use kc_server::config::{
    AwsCredentialsConfig, AwsKmsConfig, AwsName, AwsRegion, EncryptionConfig, KeyConfig, KeyId,
    KeySource,
};
use kc_server::key_encryption::key_encryption_keys;
use kc_storage::{ErrorKind, KeyEncryptionKeys, StorageResult};
use serde_json::Value;
use testcontainers_modules::testcontainers::core::{IntoContainerPort, WaitFor};
use testcontainers_modules::testcontainers::runners::AsyncRunner;
use testcontainers_modules::testcontainers::{ContainerAsync, GenericImage, ImageExt};
use url::Url;
use uuid::Uuid;

const IMAGE: &str = "motoserver/moto";
const TAG: &str = "5.2.4";
const READY: &str = "Running on";
const PORT: u16 = 5000;
/// The label of every container the tests start.
const LABEL: &str = "kikkuroku.tests";
const LABEL_VALUE: &str = "kc-server";
const REGION: &str = "eu-central-1";
const ROLE: &str = "arn:aws:iam::123456789012:role/kikkuroku";

const CONTEXT: &[u8] = b"kc-data-key$v1$tenant$1";
const DATA_KEY: &[u8] = &[7; 32];

/// moto, answering KMS and STS on one endpoint.
struct Moto {
    _container: ContainerAsync<GenericImage>,
    endpoint: Url,
}

impl Moto {
    async fn started() -> Self {
        let container = GenericImage::new(IMAGE, TAG)
            .with_wait_for(WaitFor::message_on_stderr(READY))
            .with_exposed_port(PORT.tcp())
            .with_label(LABEL, LABEL_VALUE)
            .start()
            .await
            .unwrap();
        let port = container.get_host_port_ipv4(PORT.tcp()).await.unwrap();
        Self {
            _container: container,
            endpoint: Url::parse(&format!("http://127.0.0.1:{port}/")).unwrap(),
        }
    }

    /// The id of a new symmetric key, created as moto takes any caller.
    async fn key(&self) -> String {
        let answer: Value = reqwest::Client::new()
            .post(self.endpoint.clone())
            .header("content-type", "application/x-amz-json-1.1")
            .header("x-amz-target", "TrentService.CreateKey")
            .header(
                "authorization",
                format!(
                    "AWS4-HMAC-SHA256 Credential=test/20261106/{REGION}/kms/aws4_request, \
                     SignedHeaders=host, Signature=0"
                ),
            )
            .body("{}")
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        answer["KeyMetadata"]["KeyId"].as_str().unwrap().to_owned()
    }
}

/// The KMS key `key` at `endpoint`, called with `credentials`.
fn config(endpoint: &Url, key: &str, credentials: AwsCredentialsConfig) -> EncryptionConfig {
    EncryptionConfig {
        key: KeyConfig {
            id: KeyId::try_from("aws-1".to_owned()).unwrap(),
            source: KeySource::AwsKms {
                aws_kms: Box::new(AwsKmsConfig {
                    key: name(key),
                    region: AwsRegion::try_from(REGION.to_owned()).unwrap(),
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

fn name(name: &str) -> AwsName {
    AwsName::try_from(name.to_owned()).unwrap()
}

fn access_keys() -> AwsCredentialsConfig {
    AwsCredentialsConfig::Keys {
        access_key_id: Secret::new("AKIDEXAMPLE"),
        secret_access_key: Secret::new("wJalrXUtnFEMI"),
        session_token: None,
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
async fn kms_keys_wrap_data_keys_for_their_context() {
    let moto = Moto::started().await;
    let key = moto.key().await;
    let keys = key_encryption_keys(&config(&moto.endpoint, &key, access_keys()))
        .await
        .unwrap();
    assert_eq!(keys.current().id(), "aws-1");
    assert_eq!(wrapped_and_unwrapped(&keys).await.unwrap(), DATA_KEY);

    let wrapped = keys.current().wrap(DATA_KEY, CONTEXT).await.unwrap();
    assert_ne!(wrapped, DATA_KEY, "KMS's ciphertext, not the key");
    let elsewhere = keys
        .current()
        .unwrap(&wrapped, b"kc-data-key$v1$other$1")
        .await
        .unwrap_err();
    assert_eq!(elsewhere.kind(), ErrorKind::Encryption, "{elsewhere}");

    let unknown = key_encryption_keys(&config(
        &moto.endpoint,
        &Uuid::now_v7().to_string(),
        access_keys(),
    ))
    .await
    .unwrap_err();
    assert_eq!(unknown.kind(), ErrorKind::Encryption, "{unknown}");
}

#[tokio::test]
async fn roles_are_assumed_with_a_web_identity_token() {
    let moto = Moto::started().await;
    let key = moto.key().await;
    let token_file = std::env::temp_dir().join(Uuid::now_v7().to_string());
    tokio::fs::write(&token_file, "eyJhbGciOiJSUzI1NiJ9.e30.c2ln\n")
        .await
        .unwrap();
    let credentials = AwsCredentialsConfig::WebIdentity {
        role_arn: name(ROLE),
        token_file: token_file.clone(),
        session_name: name("kikkuroku"),
        sts_endpoint: Some(moto.endpoint.clone()),
    };
    let keys = key_encryption_keys(&config(&moto.endpoint, &key, credentials))
        .await
        .unwrap();
    assert_eq!(wrapped_and_unwrapped(&keys).await.unwrap(), DATA_KEY);
    tokio::fs::remove_file(&token_file).await.unwrap();

    let missing = AwsCredentialsConfig::WebIdentity {
        role_arn: name(ROLE),
        token_file: PathBuf::from("/nonexistent/token"),
        session_name: name("kikkuroku"),
        sts_endpoint: Some(moto.endpoint.clone()),
    };
    let refused = key_encryption_keys(&config(&moto.endpoint, &key, missing))
        .await
        .unwrap_err();
    assert_eq!(refused.kind(), ErrorKind::Encryption, "{refused}");
}

#[tokio::test]
async fn kms_out_of_reach_is_unavailable() {
    let nowhere = Url::parse("http://127.0.0.1:9/").unwrap();
    let unreachable = key_encryption_keys(&config(&nowhere, "alias/kikkuroku", access_keys()))
        .await
        .unwrap_err();
    assert_eq!(unreachable.kind(), ErrorKind::Unavailable, "{unreachable}");
}
