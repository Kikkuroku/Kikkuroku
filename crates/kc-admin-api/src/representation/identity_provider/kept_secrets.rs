use kc_crypto::{SigningKey, pkcs8_from_pem};
use kc_model::validation::{FieldPath, Refused};
use kc_model::{
    IdentityProviderConfig, Invalid, KeyAlgorithm, ProviderClientAuthentication, Secret,
};

use crate::vocabulary::field;

use super::authentication::ProviderAuthenticationRepresentation;

/// Where a provider's secret or key goes: the issuer and endpoints of an OpenID provider, the
/// token endpoint of an OAuth 2.0 one.
pub(super) fn destination(config: &IdentityProviderConfig) -> Option<String> {
    match config {
        IdentityProviderConfig::Oidc(oidc) => {
            serde_json::to_string(&(&oidc.issuer, &oidc.endpoints)).ok()
        }
        IdentityProviderConfig::OAuth2(oauth2) => Some(oauth2.endpoints.token.to_string()),
        IdentityProviderConfig::Saml(_) | IdentityProviderConfig::Custom(_) => None,
    }
}

/// How the realm authenticates to its provider as `given` says, at `at`; a method without its
/// secret or key keeps the one of the `current` method of its kind.
pub(super) fn client_authentication(
    given: ProviderAuthenticationRepresentation,
    current: Option<&ProviderClientAuthentication>,
    at: &FieldPath,
) -> Result<ProviderClientAuthentication, Refused> {
    let at = at.at(field::CLIENT_AUTHENTICATION);
    let kept = |given: Option<String>, current: Option<&Secret>, member: &str| {
        given
            .filter(|secret| !secret.is_empty())
            .map(Secret::new)
            .or_else(|| current.cloned())
            .ok_or_else(|| Refused::new(at.at(member), Invalid::Required))
    };
    let current_secret = current.and_then(|current| match current {
        ProviderClientAuthentication::ClientSecretBasic { secret }
        | ProviderClientAuthentication::ClientSecretPost { secret } => Some(secret),
        _ => None,
    });
    let current_key = current.and_then(|current| match current {
        ProviderClientAuthentication::SignedClientSecret { private_key, .. } => Some(private_key),
        _ => None,
    });
    let secret = |given| kept(given, current_secret, field::PROVIDER_SECRET);
    match given {
        ProviderAuthenticationRepresentation::ClientSecretBasic { secret: given } => {
            secret(given).map(|secret| ProviderClientAuthentication::ClientSecretBasic { secret })
        }
        ProviderAuthenticationRepresentation::ClientSecretPost { secret: given } => {
            secret(given).map(|secret| ProviderClientAuthentication::ClientSecretPost { secret })
        }
        ProviderAuthenticationRepresentation::PrivateKeyJwt { algorithm } => {
            Ok(ProviderClientAuthentication::PrivateKeyJwt { algorithm })
        }
        ProviderAuthenticationRepresentation::SignedClientSecret {
            issuer,
            key_id,
            private_key,
        } => {
            let private_key = kept(private_key, current_key, field::PRIVATE_KEY)?;
            pkcs8_from_pem(private_key.expose())
                .and_then(|der| SigningKey::imported(key_id.as_str(), KeyAlgorithm::Es256, &der))
                .map_err(|err| {
                    Refused::new(
                        at.at(field::PRIVATE_KEY),
                        Invalid::Malformed {
                            reason: err.to_string(),
                        },
                    )
                })?;
            Ok(ProviderClientAuthentication::SignedClientSecret {
                issuer,
                key_id,
                private_key,
            })
        }
    }
}
