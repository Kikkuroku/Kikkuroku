//! Keys of the Transit secrets engine of `OpenBao` and Vault.

mod credentials;
mod vocabulary;

use std::error::Error;
use std::fmt;
use std::time::Duration;

use async_trait::async_trait;
use kc_crypto::{Zeroizing, base64, from_base64};
use kc_model::Secret;
use kc_storage::{KeyEncryptionKey, StorageError, StorageResult};
use reqwest::StatusCode;
use reqwest::header::HeaderValue;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use url::Url;

use self::credentials::{Credentials, JwtLogin, TokenFile};
use self::vocabulary::{
    API_VERSION, AUTH, DECRYPT, ENCRYPT, HTTP, LOGIN, MAX_ANSWER_BYTES, NAMESPACE_HEADER, REASONS,
    TOKEN_HEADER,
};
use crate::config::{KeyId, TransitAuth, TransitConfig, TransitPath};
use crate::outbound::{self, BodyError, HTTPS, limited_body};

/// A key of a Transit engine. Wraps data keys with the engine's `encrypt`, bound to their
/// context as associated data, and unwraps them with its `decrypt`: the key never leaves the
/// engine.
pub(super) struct TransitKey {
    id: KeyId,
    server: Server,
    encrypt: Url,
    decrypt: Url,
    credentials: Box<dyn Credentials>,
}

impl TransitKey {
    /// The key `config` names, as `id`; its CA file read.
    pub(super) async fn new(id: &KeyId, config: &TransitConfig) -> StorageResult<Self> {
        let server = Server::new(config)
            .await
            .map_err(|failure| failure.into_error(id, &config.address))?;
        let operation = |name: &'static str| {
            server.url(
                config
                    .mount
                    .segments()
                    .chain([name])
                    .chain(config.key.segments()),
            )
        };
        let encrypt = operation(ENCRYPT);
        let decrypt = operation(DECRYPT);
        let credentials: Box<dyn Credentials> = match &config.auth {
            TransitAuth::Token { token_file } => Box::new(TokenFile::new(token_file.clone())),
            TransitAuth::Jwt {
                mount,
                role,
                jwt_file,
            } => Box::new(JwtLogin::new(
                server.url([AUTH].into_iter().chain(mount.segments()).chain([LOGIN])),
                role.clone(),
                jwt_file.clone(),
            )),
        };
        Ok(Self {
            id: id.clone(),
            server,
            encrypt,
            decrypt,
            credentials,
        })
    }

    /// The engine's answer to posting `body` to `url`. A token the server refused is replaced
    /// once, when the credentials have another.
    async fn call<T: DeserializeOwned>(
        &self,
        url: &Url,
        body: &(impl Serialize + Sync),
    ) -> StorageResult<T> {
        let failed = |failure: Failure| failure.into_error(&self.id, &self.server.address);
        let token = self.credentials.token(&self.server).await.map_err(failed)?;
        match self.server.post(url, Some(&token), body).await {
            Err(Failure::Refused(_)) if self.credentials.refused(&token).await => {
                let token = self.credentials.token(&self.server).await.map_err(failed)?;
                self.server
                    .post(url, Some(&token), body)
                    .await
                    .map_err(failed)
            }
            answer => answer.map_err(failed),
        }
    }
}

impl fmt::Debug for TransitKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TransitKey")
            .field("id", &self.id)
            .field("encrypt", &self.encrypt.as_str())
            .finish_non_exhaustive()
    }
}

#[async_trait]
impl KeyEncryptionKey for TransitKey {
    fn id(&self) -> &str {
        self.id.as_str()
    }

    async fn wrap(&self, data_key: &[u8], context: &[u8]) -> StorageResult<Vec<u8>> {
        let plaintext = Zeroizing::new(base64(data_key));
        let encrypt = Encrypt {
            plaintext: &plaintext,
            associated_data: &base64(context),
        };
        let encrypted: Answer<Encrypted> = self.call(&self.encrypt, &encrypt).await?;
        Ok(encrypted.data.ciphertext.into_bytes())
    }

    async fn unwrap(&self, wrapped: &[u8], context: &[u8]) -> StorageResult<Zeroizing<Vec<u8>>> {
        let ciphertext = std::str::from_utf8(wrapped).map_err(|_| {
            Failure::Rejected(NOT_TRANSIT_CIPHERTEXT.to_owned())
                .into_error(&self.id, &self.server.address)
        })?;
        let decrypt = Decrypt {
            ciphertext,
            associated_data: &base64(context),
        };
        let decrypted: Answer<Decrypted> = self.call(&self.decrypt, &decrypt).await?;
        let plaintext = Zeroizing::new(decrypted.data.plaintext);
        from_base64(&plaintext)
            .map(Zeroizing::new)
            .map_err(|error| {
                Failure::Rejected(error.to_string()).into_error(&self.id, &self.server.address)
            })
    }
}

const NOT_TRANSIT_CIPHERTEXT: &str = "the wrapped data key is no ciphertext of a Transit engine";

/// The server a Transit key is on.
pub(super) struct Server {
    client: reqwest::Client,
    address: Url,
    namespace: Option<TransitPath>,
}

impl Server {
    async fn new(config: &TransitConfig) -> Result<Self, Failure> {
        let address = &config.address;
        if !matches!(address.scheme(), HTTP | HTTPS) || address.cannot_be_a_base() {
            return Err(Failure::Rejected(NOT_HTTP.to_owned()));
        }
        if address.scheme() == HTTP {
            tracing::warn!(
                address = %address,
                "data keys travel to the Transit engine unencrypted: its address is not https"
            );
        }
        let roots = match &config.ca_file {
            Some(file) => {
                let pem = tokio::fs::read(file).await.map_err(|error| {
                    Failure::Rejected(format!("the CA file {}: {error}", file.display()))
                })?;
                reqwest::Certificate::from_pem_bundle(&pem).map_err(|error| {
                    Failure::Rejected(format!("the CA file {}: {error}", file.display()))
                })?
            }
            None => Vec::new(),
        };
        let client =
            outbound::client_trusting(Duration::from_secs(config.timeout_secs.get()), roots)
                .map_err(|error| Failure::Rejected(error.to_string()))?;
        Ok(Self {
            client,
            address: address.clone(),
            namespace: config.namespace.clone(),
        })
    }

    /// The address of the API's `segments`.
    fn url<'a>(&self, segments: impl IntoIterator<Item = &'a str>) -> Url {
        let mut url = self.address.clone();
        if let Ok(mut path) = url.path_segments_mut() {
            path.pop_if_empty().push(API_VERSION).extend(segments);
        }
        url
    }

    /// The answer to posting `body` to `url` with `token`.
    async fn post<T: DeserializeOwned>(
        &self,
        url: &Url,
        token: Option<&Secret>,
        body: &(impl Serialize + Sync),
    ) -> Result<T, Failure> {
        let request = self.client.post(url.clone()).json(body);
        let request = match token {
            Some(token) => request.header(TOKEN_HEADER, sensitive(token)?),
            None => request,
        };
        let request = match &self.namespace {
            Some(namespace) => request.header(NAMESPACE_HEADER, namespace.as_str()),
            None => request,
        };
        let response = outbound::traced(request)
            .send()
            .await
            .map_err(|error| Failure::Unavailable(error.to_string()))?;
        let status = response.status();
        let body = Zeroizing::new(limited_body(response, MAX_ANSWER_BYTES).await.map_err(
            |error| match error {
                BodyError::Transport(error) => Failure::Unavailable(error.to_string()),
                BodyError::TooLarge => Failure::Rejected(TOO_LARGE.to_owned()),
            },
        )?);
        if status.is_success() {
            serde_json::from_slice(&body)
                .map_err(|error| Failure::Rejected(format!("{UNREADABLE}: {error}")))
        } else {
            let reasons = serde_json::from_slice::<Errors>(&body)
                .map(|answer| answer.errors.join(REASONS))
                .unwrap_or_default();
            Err(Failure::of(status, format!("{status} {reasons}")))
        }
    }
}

/// `token` as a header value that is never logged.
fn sensitive(token: &Secret) -> Result<HeaderValue, Failure> {
    HeaderValue::from_str(token.expose())
        .map(|mut value| {
            value.set_sensitive(true);
            value
        })
        .map_err(|_| Failure::Rejected(UNSENDABLE_TOKEN.to_owned()))
}

const NOT_HTTP: &str = "the address is no http or https URL";
const TOO_LARGE: &str = "the answer is too large";
const UNREADABLE: &str = "the answer is unreadable";
const UNSENDABLE_TOKEN: &str = "the token holds characters a header cannot";

/// Why the engine did not do what it was asked.
#[derive(Debug)]
pub(super) enum Failure {
    /// The server was not reached, did not answer in time, or cannot answer now.
    Unavailable(String),
    /// The server refused the token.
    Refused(String),
    /// The server refused the request, or its answer is unusable.
    Rejected(String),
}

impl Failure {
    fn of(status: StatusCode, reason: String) -> Self {
        if status == StatusCode::FORBIDDEN {
            Self::Refused(reason)
        } else if status.is_server_error() || status == StatusCode::TOO_MANY_REQUESTS {
            Self::Unavailable(reason)
        } else {
            Self::Rejected(reason)
        }
    }

    fn into_error(self, id: &KeyId, address: &Url) -> StorageError {
        match self {
            Self::Unavailable(reason) => StorageError::unavailable(Unavailable(format!(
                "the key encryption key {id} at {address}: {reason}"
            ))),
            Self::Refused(reason) | Self::Rejected(reason) => StorageError::encryption(format!(
                "the key encryption key {id} at {address}: {reason}"
            )),
        }
    }
}

#[derive(Debug)]
struct Unavailable(String);

impl fmt::Display for Unavailable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl Error for Unavailable {}

#[derive(Serialize)]
struct Encrypt<'a> {
    plaintext: &'a str,
    associated_data: &'a str,
}

#[derive(Serialize)]
struct Decrypt<'a> {
    ciphertext: &'a str,
    associated_data: &'a str,
}

#[derive(Deserialize)]
struct Answer<T> {
    data: T,
}

#[derive(Deserialize)]
struct Encrypted {
    ciphertext: String,
}

#[derive(Deserialize)]
struct Decrypted {
    plaintext: String,
}

#[derive(Deserialize)]
struct Errors {
    #[serde(default)]
    errors: Vec<String>,
}
