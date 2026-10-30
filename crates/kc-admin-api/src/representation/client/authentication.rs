use kc_crypto::x509::DistinguishedName;
use kc_crypto::{JwkSet, hash_secret};
use kc_model::Invalid;
use kc_model::validation::Refused;
use kc_model::{
    CertificateIdentity, ClientAuthentication, ClientSecret, JwksSource, ProvidedSecret,
    SecretHash, StoredSecret, Timestamp,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use url::Url;

use crate::violation::Refusal;
use crate::vocabulary::field;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(
    tag = "method",
    rename_all = "snake_case",
    deny_unknown_fields,
    rename_all_fields = "camelCase"
)]
pub enum ClientAuthenticationRepresentation {
    /// A public client: no credentials, PKCE required.
    #[default]
    #[serde(rename = "none")]
    Public,
    /// `client_secret_basic` or `client_secret_post` with a server-generated secret, or with
    /// `secret` when one is given.
    ClientSecret {
        /// Read-only: when the secret stops being accepted.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        secret_expires_at: Option<Timestamp>,
        /// Read-only: when the secret replaced by the last rotation stops being accepted.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        previous_secret_expires_at: Option<Timestamp>,
        /// Write-only: replaces the secret at once, without a grace period for the old one.
        #[serde(default, skip_serializing)]
        secret: Option<ProvidedSecret>,
    },
    /// `private_key_jwt` with the keys at `jwks_uri` or in the JWK Set `jwks`.
    PrivateKeyJwt {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        jwks_uri: Option<Url>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        jwks: Option<Value>,
    },
    /// `tls_client_auth` (RFC 8705): a TLS client certificate naming the client as `identity`
    /// says (a subject DN in RFC 4514 form, or one subject alternative name).
    TlsClientAuth { identity: CertificateIdentity },
    /// `self_signed_tls_client_auth`: a TLS client certificate found in the `x5c` of the keys
    /// at `jwks_uri` or in the JWK Set `jwks`.
    SelfSignedTlsClientAuth {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        jwks_uri: Option<Url>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        jwks: Option<Value>,
    },
}

impl From<&ClientAuthentication> for ClientAuthenticationRepresentation {
    fn from(authentication: &ClientAuthentication) -> Self {
        match authentication {
            ClientAuthentication::None => Self::Public,
            ClientAuthentication::ClientSecret(secret) => Self::ClientSecret {
                secret_expires_at: secret.current.expires_at,
                previous_secret_expires_at: secret
                    .previous
                    .as_ref()
                    .and_then(|previous| previous.expires_at),
                secret: None,
            },
            ClientAuthentication::PrivateKeyJwt(JwksSource::Url(url)) => Self::PrivateKeyJwt {
                jwks_uri: Some(url.clone()),
                jwks: None,
            },
            ClientAuthentication::PrivateKeyJwt(JwksSource::Inline(jwks)) => Self::PrivateKeyJwt {
                jwks_uri: None,
                jwks: serde_json::from_str(jwks).ok(),
            },
            ClientAuthentication::TlsClientAuth(identity) => Self::TlsClientAuth {
                identity: identity.clone(),
            },
            ClientAuthentication::SelfSignedTlsClientAuth(JwksSource::Url(url)) => {
                Self::SelfSignedTlsClientAuth {
                    jwks_uri: Some(url.clone()),
                    jwks: None,
                }
            }
            ClientAuthentication::SelfSignedTlsClientAuth(JwksSource::Inline(jwks)) => {
                Self::SelfSignedTlsClientAuth {
                    jwks_uri: None,
                    jwks: serde_json::from_str(jwks).ok(),
                }
            }
        }
    }
}

impl ClientAuthenticationRepresentation {
    /// `current` when the method stays secret authentication, otherwise the new method; a
    /// client switching to secrets gets `fresh_secret` (and without one must be given a
    /// secret), and a given secret always replaces the stored one.
    pub(super) fn authentication(
        self,
        current: ClientAuthentication,
        fresh_secret: Option<&SecretHash>,
    ) -> Result<ClientAuthentication, Refused> {
        match (self, current) {
            (Self::Public, _) => Ok(ClientAuthentication::None),
            (
                Self::ClientSecret {
                    secret: Some(given),
                    ..
                },
                _,
            ) => Ok(secret_authentication(hash_secret(given.expose()))),
            (Self::ClientSecret { .. }, current @ ClientAuthentication::ClientSecret(_)) => {
                Ok(current)
            }
            (Self::ClientSecret { .. }, _) => fresh_secret
                .map(|fresh| secret_authentication(fresh.clone()))
                .ok_or_else(|| Refused::new(field::AUTHENTICATION, Refusal::SecretRequired)),
            (Self::PrivateKeyJwt { jwks_uri, jwks }, _) => {
                key_source(jwks_uri, jwks).map(ClientAuthentication::PrivateKeyJwt)
            }
            (Self::SelfSignedTlsClientAuth { jwks_uri, jwks }, _) => {
                key_source(jwks_uri, jwks).map(ClientAuthentication::SelfSignedTlsClientAuth)
            }
            (Self::TlsClientAuth { identity }, _) => {
                let valid = match &identity {
                    CertificateIdentity::SubjectDn(subject) => {
                        subject.parse::<DistinguishedName>().is_ok()
                    }
                    _ => true,
                };
                if valid {
                    Ok(ClientAuthentication::TlsClientAuth(identity))
                } else {
                    Err(Refused::new(
                        field::IDENTITY,
                        Invalid::Malformed {
                            reason: field::SUBJECT_DN_SYNTAX.to_owned(),
                        },
                    )
                    .within(field::AUTHENTICATION))
                }
            }
        }
    }
}

/// The keys at `jwks_uri` or in the JWK Set `jwks`; exactly one of them.
fn key_source(jwks_uri: Option<Url>, jwks: Option<Value>) -> Result<JwksSource, Refused> {
    match (jwks_uri, jwks) {
        (Some(url), None) => Ok(JwksSource::Url(url)),
        (None, Some(jwks)) => serde_json::from_value::<JwkSet>(jwks.clone())
            .map(|_| JwksSource::Inline(jwks.to_string()))
            .map_err(|err| {
                Refused::new(
                    field::JWKS,
                    Invalid::Malformed {
                        reason: err.to_string(),
                    },
                )
                .within(field::AUTHENTICATION)
            }),
        _ => Err(Refused::new(field::AUTHENTICATION, Refusal::OneKeySource)),
    }
}

fn secret_authentication(hash: SecretHash) -> ClientAuthentication {
    ClientAuthentication::ClientSecret(ClientSecret::new(StoredSecret {
        hash,
        expires_at: None,
    }))
}
