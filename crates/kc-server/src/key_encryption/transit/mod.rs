//! Keys of the Transit secrets engine of `OpenBao` and Vault.

mod credentials;
mod failure;
mod server;
mod vocabulary;

use std::fmt;

use async_trait::async_trait;
use kc_crypto::{Zeroizing, base64, from_base64};
use kc_storage::{KeyEncryptionKey, StorageResult};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use url::Url;

use self::credentials::{Credentials, JwtLogin, TokenFile};
use self::failure::Failure;
use self::server::Server;
use self::vocabulary::{AUTH, DECRYPT, ENCRYPT, LOGIN};
use crate::config::{KeyId, TransitAuth, TransitConfig};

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
