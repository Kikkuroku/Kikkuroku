use std::fmt;
use std::num::NonZeroU64;
use std::path::PathBuf;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use url::Url;

use super::defaults;

/// A key of Google Cloud KMS, and how to reach it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct GcpKmsConfig {
    /// `projects/<project>/locations/<location>/keyRings/<ring>/cryptoKeys/<key>`.
    pub key: GcpKeyName,
    /// The KMS endpoint, e.g. a Private Service Connect one; `https://cloudkms.googleapis.com`
    /// by default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<Url>,
    /// How the server gets access tokens.
    pub credentials: GcpCredentialsConfig,
    /// A PEM file of the authorities trusted for the endpoints' certificates besides the
    /// system's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_file: Option<PathBuf>,
    /// Seconds a request to KMS or for an access token may take.
    #[serde(default = "timeout_secs")]
    pub timeout_secs: NonZeroU64,
}

/// Who calls KMS.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "method", rename_all = "snake_case")]
pub enum GcpCredentialsConfig {
    /// The JSON key file of a service account: the server signs its requests for access tokens
    /// with the key and sends them to the file's `token_uri`.
    ServiceAccount {
        /// The key file's path.
        key_file: PathBuf,
    },
    /// Access tokens of the metadata server of the instance or pod, as Compute Engine and GKE
    /// Workload Identity give them.
    Metadata {
        /// `http://metadata.google.internal` by default.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        endpoint: Option<Url>,
    },
}

const fn timeout_secs() -> NonZeroU64 {
    defaults::GCP_TIMEOUT_SECS
}

/// The resource name of a key of Cloud KMS: `projects/<project>/locations/<location>/
/// keyRings/<ring>/cryptoKeys/<key>`, the names of ASCII letters, digits, `-` and `_`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(try_from = "String", into = "String")]
pub struct GcpKeyName(String);

impl GcpKeyName {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for GcpKeyName {
    type Error = String;

    fn try_from(name: String) -> Result<Self, Self::Error> {
        let segments: Vec<&str> = name.split(SEPARATOR).collect();
        let shaped = segments.len() == SEGMENTS
            && segments.chunks(2).zip(COLLECTIONS).all(|(pair, collection)| {
                matches!(pair, [kind, id] if *kind == collection
                    && (1..=MAX_ID_CHARS).contains(&id.len())
                    && id.bytes().all(|byte| byte.is_ascii_alphanumeric() || ID_PUNCTUATION.contains(&byte)))
            });
        if shaped {
            Ok(Self(name))
        } else {
            Err(INVALID_KEY_NAME.to_owned())
        }
    }
}

impl From<GcpKeyName> for String {
    fn from(name: GcpKeyName) -> Self {
        name.0
    }
}

impl fmt::Display for GcpKeyName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

const SEPARATOR: char = '/';
const COLLECTIONS: [&str; 4] = ["projects", "locations", "keyRings", "cryptoKeys"];
/// A collection's name and an id for each of [`COLLECTIONS`].
const SEGMENTS: usize = COLLECTIONS.len() * 2;
const ID_PUNCTUATION: &[u8] = b"-_";
const MAX_ID_CHARS: usize = 63;
const INVALID_KEY_NAME: &str = "a Cloud KMS key is \
    projects/<project>/locations/<location>/keyRings/<ring>/cryptoKeys/<key>, the names of at \
    most 63 ASCII letters, digits, `-` and `_`";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_names_are_the_resource_names_of_crypto_keys() {
        let name = |name: &str| GcpKeyName::try_from(name.to_owned());
        assert!(
            name("projects/acme-iam/locations/europe-west3/keyRings/kikkuroku/cryptoKeys/kek")
                .is_ok()
        );
        assert!(
            name("projects/acme/locations/global/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1")
                .is_err()
        );
        assert!(name("projects/acme/locations/global/keyRings/r/keys/k").is_err());
        assert!(name("projects/acme/locations/global/keyRings/r/cryptoKeys/").is_err());
        assert!(name("projects/acme/locations/global/keyRings/r/cryptoKeys/k?x").is_err());
    }
}
