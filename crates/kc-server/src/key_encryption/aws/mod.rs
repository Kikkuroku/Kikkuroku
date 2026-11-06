//! Keys of AWS KMS.

mod credentials;
mod failure;
mod service;
mod sigv4;
mod sts;
mod vocabulary;

use std::collections::BTreeMap;
use std::fmt;
use std::time::Duration;

use async_trait::async_trait;
use chrono::Utc;
use kc_crypto::{Zeroizing, base64, base64url, from_base64};
use kc_storage::{KeyEncryptionKey, StorageResult};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use self::credentials::{Credentials, Keys, StaticKeys, WebIdentity};
use self::failure::Failure;
use self::service::Service;
use self::vocabulary::{
    CONTENT_TYPE_HEADER, CONTEXT_ENTRY, DECRYPT, ENCRYPT, KMS, KMS_CONTENT_TYPE, STS, TARGET_HEADER,
};
use super::trust::authorities;
use crate::config::{AwsCredentialsConfig, AwsKmsConfig, KeyId};
use crate::outbound;

/// A key of AWS KMS. Wraps data keys with KMS's `Encrypt`, bound to their context through the
/// encryption context, and unwraps them with its `Decrypt`: the key never leaves KMS.
pub(super) struct AwsKmsKey {
    id: KeyId,
    key: String,
    kms: Service,
    credentials: Box<dyn Credentials>,
}

impl AwsKmsKey {
    /// The key `config` names, as `id`; its CA file read.
    pub(super) async fn new(id: &KeyId, config: &AwsKmsConfig) -> StorageResult<Self> {
        let rejected = |reason: String| {
            let at = config
                .endpoint
                .as_ref()
                .map_or(config.region.as_str(), |url| url.as_str());
            kc_storage::StorageError::encryption(format!(
                "the key encryption key {id} in {at}: {reason}"
            ))
        };
        let roots = authorities(config.ca_file.as_deref())
            .await
            .map_err(rejected)?;
        let client =
            outbound::client_trusting(Duration::from_secs(config.timeout_secs.get()), roots)
                .map_err(|error| rejected(error.to_string()))?;
        let reason = |failure: Failure| match failure {
            Failure::Unavailable(reason) | Failure::Keys(reason) | Failure::Rejected(reason) => {
                reason
            }
        };
        let kms = Service::new(
            client.clone(),
            config.endpoint.as_ref(),
            &config.region,
            KMS,
        )
        .map_err(|failure| rejected(reason(failure)))?;
        let credentials: Box<dyn Credentials> = match &config.credentials {
            AwsCredentialsConfig::Keys {
                access_key_id,
                secret_access_key,
                session_token,
            } => Box::new(StaticKeys(Keys {
                access_key_id: access_key_id.clone(),
                secret_access_key: secret_access_key.clone(),
                session_token: session_token.clone(),
            })),
            AwsCredentialsConfig::WebIdentity {
                role_arn,
                token_file,
                session_name,
                sts_endpoint,
            } => {
                let sts = Service::new(client, sts_endpoint.as_ref(), &config.region, STS)
                    .map_err(|failure| rejected(reason(failure)))?;
                Box::new(WebIdentity::new(
                    sts,
                    role_arn.clone(),
                    session_name.clone(),
                    token_file.clone(),
                ))
            }
        };
        Ok(Self {
            id: id.clone(),
            key: config.key.as_str().to_owned(),
            kms,
            credentials,
        })
    }

    /// KMS's answer to `target` with `body`. Keys KMS refused are replaced once, when the
    /// credentials have others.
    async fn call<T: DeserializeOwned>(
        &self,
        target: &str,
        body: &impl Serialize,
    ) -> StorageResult<T> {
        let failed = |failure: Failure| failure.into_error(&self.id, &self.kms.endpoint);
        let payload = Zeroizing::new(
            serde_json::to_vec(body)
                .map_err(|error| failed(Failure::Rejected(error.to_string())))?,
        );
        let keys = self.credentials.keys(Utc::now()).await.map_err(failed)?;
        match self.answer(target, &payload, &keys).await {
            Err(Failure::Keys(_)) if self.credentials.refused(&keys).await => {
                let keys = self.credentials.keys(Utc::now()).await.map_err(failed)?;
                self.answer(target, &payload, &keys).await.map_err(failed)
            }
            answer => answer.map_err(failed),
        }
    }

    async fn answer<T: DeserializeOwned>(
        &self,
        target: &str,
        payload: &[u8],
        keys: &Keys,
    ) -> Result<T, Failure> {
        let headers = [
            (CONTENT_TYPE_HEADER, KMS_CONTENT_TYPE),
            (TARGET_HEADER, target),
        ];
        let answer = self
            .kms
            .post(&headers, payload.to_vec(), Some(keys), Utc::now())
            .await?;
        if answer.status.is_success() {
            serde_json::from_slice(&answer.body)
                .map_err(|error| Failure::Rejected(format!("{UNREADABLE}: {error}")))
        } else {
            let error: KmsError = serde_json::from_slice(&answer.body).unwrap_or_default();
            Err(Failure::of(answer.status, &error.kind, &error.message))
        }
    }

    fn context(context: &[u8]) -> BTreeMap<&'static str, String> {
        BTreeMap::from([(CONTEXT_ENTRY, base64url(context))])
    }
}

impl fmt::Debug for AwsKmsKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AwsKmsKey")
            .field("id", &self.id)
            .field("key", &self.key)
            .field("endpoint", &self.kms.endpoint.as_str())
            .finish_non_exhaustive()
    }
}

#[async_trait]
impl KeyEncryptionKey for AwsKmsKey {
    fn id(&self) -> &str {
        self.id.as_str()
    }

    async fn wrap(&self, data_key: &[u8], context: &[u8]) -> StorageResult<Vec<u8>> {
        let plaintext = Zeroizing::new(base64(data_key));
        let encrypt = Encrypt {
            key_id: &self.key,
            plaintext: &plaintext,
            encryption_context: Self::context(context),
        };
        let encrypted: Encrypted = self.call(ENCRYPT, &encrypt).await?;
        from_base64(&encrypted.ciphertext_blob).map_err(|error| {
            Failure::Rejected(error.to_string()).into_error(&self.id, &self.kms.endpoint)
        })
    }

    async fn unwrap(&self, wrapped: &[u8], context: &[u8]) -> StorageResult<Zeroizing<Vec<u8>>> {
        let decrypt = Decrypt {
            key_id: &self.key,
            ciphertext_blob: &base64(wrapped),
            encryption_context: Self::context(context),
        };
        let decrypted: Decrypted = self.call(DECRYPT, &decrypt).await?;
        let plaintext = Zeroizing::new(decrypted.plaintext);
        from_base64(&plaintext)
            .map(Zeroizing::new)
            .map_err(|error| {
                Failure::Rejected(error.to_string()).into_error(&self.id, &self.kms.endpoint)
            })
    }
}

const UNREADABLE: &str = "the answer of KMS is unreadable";

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
struct Encrypt<'a> {
    key_id: &'a str,
    plaintext: &'a str,
    encryption_context: BTreeMap<&'static str, String>,
}

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
struct Decrypt<'a> {
    key_id: &'a str,
    ciphertext_blob: &'a str,
    encryption_context: BTreeMap<&'static str, String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Encrypted {
    ciphertext_blob: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Decrypted {
    plaintext: String,
}

/// An error answer: its type and message, as KMS names them.
#[derive(Default, Deserialize)]
struct KmsError {
    #[serde(rename = "__type", default)]
    kind: String,
    #[serde(alias = "Message", default)]
    message: String,
}
