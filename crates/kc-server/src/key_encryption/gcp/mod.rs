//! Keys of Google Cloud KMS.

mod account;
mod failure;
mod metadata;
mod tokens;
mod vocabulary;

use std::fmt;
use std::time::Duration;

use async_trait::async_trait;
use chrono::Utc;
use kc_crypto::{Zeroizing, base64, from_base64};
use kc_model::Secret;
use kc_storage::{KeyEncryptionKey, StorageError, StorageResult};
use reqwest::header::HeaderValue;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use url::Url;

use self::account::ServiceAccount;
use self::failure::Failure;
use self::metadata::Metadata;
use self::tokens::{TokenSource, Tokens};
use self::vocabulary::{
    API_VERSION, AUTHORIZATION, BEARER, DECRYPT, DEFAULT_ENDPOINT, DEFAULT_METADATA, ENCRYPT,
    METHOD_SEPARATOR, PATH_SEPARATOR,
};
use super::answer::answer;
use super::trust::authorities;
use crate::config::{GcpCredentialsConfig, GcpKmsConfig, KeyId};
use crate::outbound;

/// A key of Cloud KMS. Wraps data keys with its `encrypt`, bound to their context as additional
/// authenticated data, and unwraps them with its `decrypt`: the key never leaves KMS.
pub(super) struct GcpKmsKey {
    id: KeyId,
    client: reqwest::Client,
    encrypt: Url,
    decrypt: Url,
    tokens: Tokens,
}

impl GcpKmsKey {
    /// The key `config` names, as `id`; its CA file and service account key read.
    pub(super) async fn new(id: &KeyId, config: &GcpKmsConfig) -> StorageResult<Self> {
        let rejected = |reason: String| {
            StorageError::encryption(format!(
                "the key encryption key {id} ({}): {reason}",
                config.key
            ))
        };
        let roots = authorities(config.ca_file.as_deref())
            .await
            .map_err(rejected)?;
        let client =
            outbound::client_trusting(Duration::from_secs(config.timeout_secs.get()), roots)
                .map_err(|error| rejected(error.to_string()))?;
        let default = |url: &str| Url::parse(url).map_err(|error| rejected(error.to_string()));
        let endpoint = match &config.endpoint {
            Some(endpoint) => endpoint.clone(),
            None => default(DEFAULT_ENDPOINT)?,
        };
        let method = |name: &str| {
            let path = [
                API_VERSION,
                PATH_SEPARATOR,
                config.key.as_str(),
                METHOD_SEPARATOR,
                name,
            ]
            .concat();
            endpoint
                .join(&path)
                .map_err(|error| rejected(error.to_string()))
        };
        let source: Box<dyn TokenSource> = match &config.credentials {
            GcpCredentialsConfig::ServiceAccount { key_file } => Box::new(
                ServiceAccount::read(key_file, client.clone())
                    .await
                    .map_err(|failure| rejected(failure.reason()))?,
            ),
            GcpCredentialsConfig::Metadata { endpoint } => {
                let endpoint = match endpoint {
                    Some(endpoint) => endpoint.clone(),
                    None => default(DEFAULT_METADATA)?,
                };
                Box::new(
                    Metadata::new(client.clone(), &endpoint)
                        .map_err(|failure| rejected(failure.reason()))?,
                )
            }
        };
        Ok(Self {
            id: id.clone(),
            encrypt: method(ENCRYPT)?,
            decrypt: method(DECRYPT)?,
            client,
            tokens: Tokens::new(source),
        })
    }

    /// KMS's answer to posting `body` to `url`. A token KMS refused is replaced once.
    async fn call<T: DeserializeOwned>(
        &self,
        url: &Url,
        body: &impl Serialize,
    ) -> StorageResult<T> {
        let failed = |failure: Failure| failure.into_error(&self.id, url);
        let payload = Zeroizing::new(
            serde_json::to_vec(body)
                .map_err(|error| failed(Failure::Rejected(error.to_string())))?,
        );
        let token = self.tokens.token(Utc::now()).await.map_err(failed)?;
        match self.answer(url, &payload, &token).await {
            Err(Failure::Keys(_)) => {
                self.tokens.refused(&token).await;
                let token = self.tokens.token(Utc::now()).await.map_err(failed)?;
                self.answer(url, &payload, &token).await.map_err(failed)
            }
            answered => answered.map_err(failed),
        }
    }

    async fn answer<T: DeserializeOwned>(
        &self,
        url: &Url,
        payload: &[u8],
        token: &Secret,
    ) -> Result<T, Failure> {
        let request = self
            .client
            .post(url.clone())
            .header(AUTHORIZATION, bearer(token)?)
            .header(
                reqwest::header::CONTENT_TYPE,
                kc_media::MediaType::Json.as_str(),
            )
            .body(payload.to_vec());
        let answer = answer(request).await?;
        if answer.status.is_success() {
            serde_json::from_slice(&answer.body)
                .map_err(|error| Failure::Rejected(format!("{UNREADABLE}: {error}")))
        } else {
            Err(failure::of(answer.status, &answer.body))
        }
    }
}

/// `token` as an `Authorization` header that is never logged.
fn bearer(token: &Secret) -> Result<HeaderValue, Failure> {
    HeaderValue::from_str(&format!("{BEARER} {}", token.expose()))
        .map(|mut value| {
            value.set_sensitive(true);
            value
        })
        .map_err(|_| Failure::Rejected(UNSENDABLE_TOKEN.to_owned()))
}

impl fmt::Debug for GcpKmsKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GcpKmsKey")
            .field("id", &self.id)
            .field("encrypt", &self.encrypt.as_str())
            .finish_non_exhaustive()
    }
}

#[async_trait]
impl KeyEncryptionKey for GcpKmsKey {
    fn id(&self) -> &str {
        self.id.as_str()
    }

    async fn wrap(&self, data_key: &[u8], context: &[u8]) -> StorageResult<Vec<u8>> {
        let plaintext = Zeroizing::new(base64(data_key));
        let encrypt = Encrypt {
            plaintext: &plaintext,
            additional_authenticated_data: &base64(context),
        };
        let encrypted: Encrypted = self.call(&self.encrypt, &encrypt).await?;
        from_base64(&encrypted.ciphertext).map_err(|error| {
            Failure::Rejected(error.to_string()).into_error(&self.id, &self.encrypt)
        })
    }

    async fn unwrap(&self, wrapped: &[u8], context: &[u8]) -> StorageResult<Zeroizing<Vec<u8>>> {
        let decrypt = Decrypt {
            ciphertext: &base64(wrapped),
            additional_authenticated_data: &base64(context),
        };
        let decrypted: Decrypted = self.call(&self.decrypt, &decrypt).await?;
        let plaintext = Zeroizing::new(decrypted.plaintext);
        from_base64(&plaintext)
            .map(Zeroizing::new)
            .map_err(|error| {
                Failure::Rejected(error.to_string()).into_error(&self.id, &self.decrypt)
            })
    }
}

const UNREADABLE: &str = "the answer of KMS is unreadable";
const UNSENDABLE_TOKEN: &str = "the access token holds characters a header cannot";

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Encrypt<'a> {
    plaintext: &'a str,
    additional_authenticated_data: &'a str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Decrypt<'a> {
    ciphertext: &'a str,
    additional_authenticated_data: &'a str,
}

#[derive(Deserialize)]
struct Encrypted {
    ciphertext: String,
}

#[derive(Deserialize)]
struct Decrypted {
    plaintext: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn access_tokens_go_out_as_headers_that_are_never_logged() {
        let header = bearer(&Secret::new("ya29.token")).ok().unwrap();
        assert!(header.is_sensitive());
        assert_eq!(header.to_str().ok(), Some("Bearer ya29.token"));
        assert!(bearer(&Secret::new("line\nbreak")).is_err());
    }
}
