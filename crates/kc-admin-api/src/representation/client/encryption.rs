use kc_crypto::JwkSet;
use kc_model::validation::Refused;
use kc_model::{ClientEncryption, Invalid, JwksSource};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use url::Url;

use super::EncryptionRepresentation;
use crate::violation::Refusal;
use crate::vocabulary::field;

/// What is encrypted for the client, and the keys it is encrypted for.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct ClientEncryptionRepresentation {
    /// Where the client publishes the keys content is encrypted for; with neither this nor
    /// `jwks`, the keys of its `private_key_jwt` or `self_signed_tls_client_auth`
    /// authentication.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub jwks_uri: Option<Url>,
    /// The client's JWK Set of keys content is encrypted for.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub jwks: Option<Value>,
    /// ID tokens are encrypted for the client; `None`: only signed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id_token: Option<EncryptionRepresentation>,
    /// User info is encrypted for the client; `None`: plain JSON.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub userinfo: Option<EncryptionRepresentation>,
}

impl From<&ClientEncryption> for ClientEncryptionRepresentation {
    fn from(encryption: &ClientEncryption) -> Self {
        let (jwks_uri, jwks) = match &encryption.keys {
            Some(JwksSource::Url(url)) => (Some(url.clone()), None),
            Some(JwksSource::Inline(document)) => (None, serde_json::from_str(document).ok()),
            None => (None, None),
        };
        Self {
            jwks_uri,
            jwks,
            id_token: encryption.id_token.map(Into::into),
            userinfo: encryption.userinfo.map(Into::into),
        }
    }
}

impl ClientEncryptionRepresentation {
    /// Refused for both `jwksUri` and `jwks`, and for `jwks` that is no JWK Set.
    pub(super) fn encryption(self) -> Result<ClientEncryption, Refused> {
        let refused = |refused: Refused| refused.within(field::ENCRYPTION);
        let keys = match (self.jwks_uri, self.jwks) {
            (Some(url), None) => Some(JwksSource::Url(url)),
            (None, Some(jwks)) => Some(
                serde_json::from_value::<JwkSet>(jwks.clone())
                    .map(|_| JwksSource::Inline(jwks.to_string()))
                    .map_err(|error| {
                        refused(Refused::new(
                            field::JWKS,
                            Invalid::Malformed {
                                reason: error.to_string(),
                            },
                        ))
                    })?,
            ),
            (None, None) => None,
            (Some(_), Some(_)) => {
                return Err(refused(Refused::new(field::JWKS, Refusal::OneKeySource)));
            }
        };
        Ok(ClientEncryption {
            keys,
            id_token: self.id_token.map(Into::into),
            userinfo: self.userinfo.map(Into::into),
        })
    }
}
