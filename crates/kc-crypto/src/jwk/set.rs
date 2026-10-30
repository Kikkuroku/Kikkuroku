use serde::{Deserialize, Serialize};

use super::Jwk;
use crate::vocabulary::jwk::ENCRYPTION_USE;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct JwkSet {
    pub keys: Vec<Jwk>,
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
}
