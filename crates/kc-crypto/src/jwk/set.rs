use kc_model::KeyManagementAlgorithm;
use serde::{Deserialize, Deserializer, Serialize};

use super::{Jwk, JwkAlgorithm, JwkParams};
use crate::vocabulary::jwk::ENCRYPTION_USE;

/// A JWK Set (RFC 7517 section 5). Reading it leaves out the keys it does not understand: other
/// key types and algorithms, missing members, an `x5c` of another key.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct JwkSet {
    pub keys: Vec<Jwk>,
}

impl<'de> Deserialize<'de> for JwkSet {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        struct Members {
            keys: Vec<serde_json::Value>,
        }
        let members = Members::deserialize(deserializer)?;
        Ok(Self {
            keys: members
                .keys
                .into_iter()
                .filter_map(|key| serde_json::from_value(key).ok())
                .collect(),
        })
    }
}

impl JwkSet {
    pub fn find(&self, kid: &str) -> Option<&Jwk> {
        self.keys.iter().find(|key| key.kid.as_deref() == Some(kid))
    }

    /// The key named `kid` that is not for encryption; without `kid`, the only such key.
    pub fn signing_key(&self, kid: Option<&str>) -> Option<&Jwk> {
        let signing: Vec<&Jwk> = self
            .keys
            .iter()
            .filter(|key| key.usage.as_deref() != Some(ENCRYPTION_USE))
            .collect();
        match (kid, signing.as_slice()) {
            (Some(kid), _) => signing
                .into_iter()
                .find(|key| key.kid.as_deref() == Some(kid)),
            (None, [only]) => Some(only),
            (None, _) => None,
        }
    }

    /// The first RSA key for encryption (`use: enc`) that `algorithm` may encrypt for; without
    /// one, the set's only key when it names no use.
    pub fn encryption_key(&self, algorithm: KeyManagementAlgorithm) -> Option<&Jwk> {
        let fits = |key: &&Jwk| {
            matches!(key.params, JwkParams::Rsa { .. })
                && key
                    .alg
                    .is_none_or(|alg| alg == JwkAlgorithm::KeyManagement(algorithm))
        };
        self.keys
            .iter()
            .filter(|key| key.usage.as_deref() == Some(ENCRYPTION_USE))
            .find(fits)
            .or_else(|| match self.keys.as_slice() {
                [only] if only.usage.is_none() => Some(only).filter(fits),
                _ => None,
            })
    }
}
