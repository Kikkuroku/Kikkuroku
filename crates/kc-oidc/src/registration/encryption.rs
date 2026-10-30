use kc_model::{ClientAuthentication, ClientEncryption, JweAlgorithms};
use serde_json::Value;

use super::ClientMetadata;
use crate::error::{OAuthError, OAuthResult, Reason};
use crate::vocabulary::registration as refusal;

impl ClientMetadata {
    /// What is encrypted for the client, for `jwks_uri` or `jwks` unless they are the keys of
    /// its `authentication`; an encrypting client needs keys.
    pub(super) fn encryption(
        &self,
        authentication: &ClientAuthentication,
    ) -> OAuthResult<ClientEncryption> {
        let authenticates_with_keys = matches!(
            authentication,
            ClientAuthentication::PrivateKeyJwt(_)
                | ClientAuthentication::SelfSignedTlsClientAuth(_)
        );
        let published = self.jwks_uri.is_some() || self.jwks.is_some();
        let encryption = ClientEncryption {
            keys: if published && !authenticates_with_keys {
                Some(self.keys()?)
            } else {
                None
            },
            id_token: algorithms(
                self.id_token_encrypted_response_alg.as_deref(),
                self.id_token_encrypted_response_enc.as_deref(),
            )?,
            userinfo: algorithms(
                self.userinfo_encrypted_response_alg.as_deref(),
                self.userinfo_encrypted_response_enc.as_deref(),
            )?,
        };
        let encrypting = encryption.id_token.is_some() || encryption.userinfo.is_some();
        if encrypting && !published {
            return Err(Reason::InvalidClientMetadata(
                refusal::ENCRYPTION_KEYS_REQUIRED.to_owned(),
            )
            .into());
        }
        Ok(encryption)
    }
}

/// The JWE algorithms `alg` and `enc` name; none without either, `A128CBC-HS256` for a
/// missing `enc`.
pub(super) fn algorithms(
    alg: Option<&str>,
    enc: Option<&str>,
) -> OAuthResult<Option<JweAlgorithms>> {
    let named = |name: &str| Value::String(name.to_owned());
    match (alg, enc) {
        (None, None) => Ok(None),
        (None, Some(_)) => {
            Err(Reason::InvalidClientMetadata(refusal::ENC_WITHOUT_ALG.to_owned()).into())
        }
        (Some(alg), enc) => {
            let unsupported = |name: &str| {
                OAuthError::from(Reason::InvalidClientMetadata(
                    [refusal::UNSUPPORTED_ENCRYPTION, name].concat(),
                ))
            };
            let key_management =
                serde_json::from_value(named(alg)).map_err(|_| unsupported(alg))?;
            let content = enc
                .map(|enc| serde_json::from_value(named(enc)).map_err(|_| unsupported(enc)))
                .transpose()?
                .unwrap_or_default();
            Ok(Some(JweAlgorithms {
                key_management,
                content,
            }))
        }
    }
}
