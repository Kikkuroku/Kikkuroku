//! RSA keys of Azure key vaults and managed HSMs.

mod entra;
mod failure;
mod imds;
mod vocabulary;

use std::fmt;
use std::time::Duration;

use async_trait::async_trait;
use kc_crypto::{Zeroizing, base64url, from_base64url, same_bytes, sha256};
use kc_model::{Secret, Timestamp};
use kc_storage::{KeyEncryptionKey, StorageError, StorageResult};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use url::Url;

use self::entra::{Application, Proof};
use self::failure::{Failure, of};
use self::imds::ManagedIdentity;
use self::vocabulary::{
    ALGORITHM, API_VERSION, API_VERSION_PARAMETER, AUTHORIZATION, DEFAULT_AUTHORITY, DEFAULT_IMDS,
    DEFAULT_SCOPE, KEYS, RESOURCE_SCHEME, UNWRAP, VERSION_SEPARATOR, WRAP,
};
use super::answer::answer;
use super::tokens::{TokenSource, Tokens, bearer};
use super::trust::authorities;
use crate::config::{AzureCredentialsConfig, AzureKeyVaultConfig, AzureName, KeyId};
use crate::outbound;

/// The bytes of the digest of a data key's context, ahead of the data key in what is wrapped.
const DIGEST_BYTES: usize = 32;
const LABEL_SEPARATOR: char = '.';

/// An RSA key of a vault. Wraps data keys with the vault's `wrapkey` (RSA-OAEP-256) and
/// unwraps them with its `unwrapkey`: the key never leaves the vault. RSA-OAEP has no
/// associated data, so what is wrapped is the SHA-256 of the data key's context followed by the
/// data key, and unwrapping checks the digest.
pub(super) struct AzureKeyVaultKey {
    id: KeyId,
    client: reqwest::Client,
    vault: Url,
    key: AzureName,
    wrap: Url,
    tokens: Tokens,
}

impl AzureKeyVaultKey {
    /// The key `config` names, as `id`; its CA file read.
    pub(super) async fn new(id: &KeyId, config: &AzureKeyVaultConfig) -> StorageResult<Self> {
        let rejected = |reason: String| {
            StorageError::encryption(format!(
                "the key encryption key {id} ({} in {}): {reason}",
                config.key, config.vault
            ))
        };
        let roots = authorities(config.ca_file.as_deref())
            .await
            .map_err(rejected)?;
        let client =
            outbound::client_trusting(Duration::from_secs(config.timeout_secs.get()), roots)
                .map_err(|error| rejected(error.to_string()))?;
        let default = |url: &str| Url::parse(url).map_err(|error| rejected(error.to_string()));
        let resource = config
            .resource
            .as_ref()
            .map(|resource| resource.as_str().trim_end_matches('/').to_owned())
            .or_else(|| resource_of(&config.vault))
            .ok_or_else(|| rejected(NO_VAULT.to_owned()))?;
        let authority = match &config.authority {
            Some(authority) => authority.clone(),
            None => default(DEFAULT_AUTHORITY)?,
        };
        let application = |tenant: &AzureName, client_id: &AzureName, proof: Proof| {
            Application::new(
                client.clone(),
                &authority,
                tenant,
                client_id.clone(),
                [resource.as_str(), DEFAULT_SCOPE].concat(),
                proof,
            )
            .map_err(|failure| rejected(failure.reason()))
        };
        let source: Box<dyn TokenSource> = match &config.credentials {
            AzureCredentialsConfig::ClientSecret {
                tenant_id,
                client_id,
                client_secret,
            } => Box::new(application(
                tenant_id,
                client_id,
                Proof::Secret(client_secret.clone()),
            )?),
            AzureCredentialsConfig::WorkloadIdentity {
                tenant_id,
                client_id,
                token_file,
            } => Box::new(application(
                tenant_id,
                client_id,
                Proof::FederatedToken(token_file.clone()),
            )?),
            AzureCredentialsConfig::ManagedIdentity {
                client_id,
                endpoint,
            } => {
                let endpoint = match endpoint {
                    Some(endpoint) => endpoint.clone(),
                    None => default(DEFAULT_IMDS)?,
                };
                Box::new(
                    ManagedIdentity::new(client.clone(), &endpoint, &resource, client_id.as_ref())
                        .map_err(|failure| rejected(failure.reason()))?,
                )
            }
        };
        let wrap = operation(&config.vault, &config.key, None, WRAP)
            .map_err(|failure| rejected(failure.reason()))?;
        Ok(Self {
            id: id.clone(),
            client,
            vault: config.vault.clone(),
            key: config.key.clone(),
            wrap,
            tokens: Tokens::new(source),
        })
    }

    /// The vault's answer to posting `body` to `url`. A token the vault refused is replaced
    /// once.
    async fn call<T: DeserializeOwned>(
        &self,
        url: &Url,
        body: &impl Serialize,
    ) -> StorageResult<T> {
        let failed = |failure: Failure| failure.into_error(&self.id, &self.vault);
        let payload = Zeroizing::new(
            serde_json::to_vec(body)
                .map_err(|error| failed(Failure::Rejected(error.to_string())))?,
        );
        let token = self.tokens.token(Timestamp::now()).await.map_err(failed)?;
        match self.answer(url, &payload, &token).await {
            Err(Failure::Keys(_)) => {
                self.tokens.refused(&token).await;
                let token = self.tokens.token(Timestamp::now()).await.map_err(failed)?;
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
            Err(of(answer.status, &answer.body))
        }
    }

    fn rejected(&self, reason: &str) -> StorageError {
        Failure::Rejected(reason.to_owned()).into_error(&self.id, &self.vault)
    }
}

/// The resource a vault's tokens are for: its host without the vault's name, e.g.
/// `https://vault.azure.net` for `https://acme.vault.azure.net`.
fn resource_of(vault: &Url) -> Option<String> {
    vault
        .host_str()
        .and_then(|host| host.split_once(LABEL_SEPARATOR))
        .filter(|(name, domain)| !name.is_empty() && domain.contains(LABEL_SEPARATOR))
        .map(|(_, domain)| [RESOURCE_SCHEME, domain].concat())
}

/// The URL of `method` on `key` of `vault`, of its `version` or its newest one.
fn operation(
    vault: &Url,
    key: &AzureName,
    version: Option<&str>,
    method: &str,
) -> Result<Url, Failure> {
    let path = [KEYS, key.as_str()]
        .into_iter()
        .chain(version)
        .chain([method])
        .collect::<Vec<_>>()
        .join("/");
    vault
        .join(&path)
        .map(|mut url| {
            url.query_pairs_mut()
                .append_pair(API_VERSION_PARAMETER, API_VERSION);
            url
        })
        .map_err(|error| Failure::Rejected(error.to_string()))
}

/// A key version as the vault names it: ASCII letters and digits.
fn plain_version(version: &str) -> bool {
    !version.is_empty() && version.bytes().all(|byte| byte.is_ascii_alphanumeric())
}

impl fmt::Debug for AzureKeyVaultKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AzureKeyVaultKey")
            .field("id", &self.id)
            .field("wrap", &self.wrap.as_str())
            .finish_non_exhaustive()
    }
}

#[async_trait]
impl KeyEncryptionKey for AzureKeyVaultKey {
    fn id(&self) -> &str {
        self.id.as_str()
    }

    async fn wrap(&self, data_key: &[u8], context: &[u8]) -> StorageResult<Vec<u8>> {
        let wrapped = Zeroizing::new([sha256(context).as_slice(), data_key].concat());
        let value = Zeroizing::new(base64url(&wrapped));
        let request = Operation {
            alg: ALGORITHM,
            value: &value,
        };
        let answered: Wrapped = self.call(&self.wrap, &request).await?;
        let version = answered
            .kid
            .rsplit('/')
            .next()
            .filter(|version| plain_version(version))
            .ok_or_else(|| self.rejected(NO_VERSION))?;
        Ok(format!("{version}{VERSION_SEPARATOR}{}", answered.value).into_bytes())
    }

    async fn unwrap(&self, wrapped: &[u8], context: &[u8]) -> StorageResult<Zeroizing<Vec<u8>>> {
        let (version, value) = std::str::from_utf8(wrapped)
            .ok()
            .and_then(|text| text.split_once(VERSION_SEPARATOR))
            .filter(|(version, _)| plain_version(version))
            .ok_or_else(|| self.rejected(NOT_WRAPPED))?;
        let url = operation(&self.vault, &self.key, Some(version), UNWRAP)
            .map_err(|failure| failure.into_error(&self.id, &self.vault))?;
        let request = Operation {
            alg: ALGORITHM,
            value,
        };
        let answered: Unwrapped = self.call(&url, &request).await?;
        let plaintext = Zeroizing::new(answered.value);
        let unwrapped = Zeroizing::new(
            from_base64url(&plaintext).map_err(|error| self.rejected(&error.to_string()))?,
        );
        let (digest, data_key) = unwrapped
            .split_at_checked(DIGEST_BYTES)
            .ok_or_else(|| self.rejected(OTHER_CONTEXT))?;
        if same_bytes(digest, &sha256(context)) {
            Ok(Zeroizing::new(data_key.to_vec()))
        } else {
            Err(self.rejected(OTHER_CONTEXT))
        }
    }
}

const UNREADABLE: &str = "the answer of the vault is unreadable";
const NO_VAULT: &str =
    "the vault's address has no host of the form <vault>.<domain>: configure its resource";
const NO_VERSION: &str = "the vault named no plain key version";
const NOT_WRAPPED: &str = "the wrapped data key is no key version and ciphertext of a vault";
const OTHER_CONTEXT: &str = "the data key was wrapped for another context";

#[derive(Serialize)]
struct Operation<'a> {
    alg: &'a str,
    value: &'a str,
}

#[derive(Deserialize)]
struct Wrapped {
    kid: String,
    value: String,
}

#[derive(Deserialize)]
struct Unwrapped {
    value: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_are_for_the_vault_s_domain() {
        let resource = |vault: &str| resource_of(&Url::parse(vault).unwrap());
        assert_eq!(
            resource("https://acme-iam.vault.azure.net/").as_deref(),
            Some("https://vault.azure.net")
        );
        assert_eq!(
            resource("https://acme.managedhsm.azure.net").as_deref(),
            Some("https://managedhsm.azure.net")
        );
        assert_eq!(resource("https://localhost:8443/"), None);
    }

    #[test]
    fn operations_name_the_key_its_version_and_the_api_version() {
        let vault = Url::parse("https://acme.vault.azure.net/").unwrap();
        let key = AzureName::try_from("kek".to_owned()).unwrap();
        let unwrap = operation(&vault, &key, Some("0f1e2d"), UNWRAP)
            .ok()
            .unwrap();
        assert_eq!(
            unwrap.as_str(),
            "https://acme.vault.azure.net/keys/kek/0f1e2d/unwrapkey?api-version=7.4"
        );
        assert!(plain_version("0f1e2d3c"));
        assert!(!plain_version("../x"));
    }
}
