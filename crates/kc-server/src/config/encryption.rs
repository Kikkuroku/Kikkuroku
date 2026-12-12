use std::fmt;
use std::num::NonZeroU64;
use std::path::PathBuf;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use url::Url;

use super::aws_kms::AwsKmsConfig;
use super::azure_key_vault::AzureKeyVaultConfig;
use super::defaults;
use super::gcp_kms::GcpKmsConfig;

/// The key encryption keys wrapping the data keys that seal secrets at rest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct EncryptionConfig {
    /// Wraps new data keys.
    pub key: KeyConfig,
    /// Keys that wrapped data keys before `key`, unwrapping those still.
    #[serde(default)]
    pub previous: Vec<KeyConfig>,
    /// Whether stored secrets that are not sealed are read. Off, reading one fails, so a value
    /// written past the server is not taken for a secret. Turn it on only while a database
    /// that held secrets before it got a key is being sealed (`kc-server rekey`): each such
    /// read is logged as a warning, and the value is sealed when its row is written next.
    #[serde(default)]
    pub accept_unsealed: bool,
}

impl EncryptionConfig {
    /// What the store does with stored secrets that are not sealed.
    #[cfg(feature = "postgres")]
    pub(crate) fn unsealed_secrets(&self) -> kc_storage_postgres::UnsealedSecrets {
        if self.accept_unsealed {
            kc_storage_postgres::UnsealedSecrets::Accepted
        } else {
            kc_storage_postgres::UnsealedSecrets::Refused
        }
    }
}

/// A key encryption key: the id stored next to every data key it wraps, and where it is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct KeyConfig {
    /// Stored next to every data key this key wraps: a new key needs a new id.
    pub id: KeyId,
    /// Where the key is: one of `file`, `transit`, `aws_kms`, `gcp_kms` and `azure_key_vault`.
    #[serde(flatten)]
    pub source: KeySource,
}

/// Where a key encryption key is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(untagged)]
pub enum KeySource {
    /// A file holding the base64 of the key's 32 bytes, read at startup.
    File {
        /// The file's path.
        file: PathBuf,
    },
    /// A key of the Transit secrets engine of `OpenBao` or Vault, which wraps and unwraps data
    /// keys itself: the key never leaves the engine.
    Transit {
        /// The engine, the key and how to reach them.
        transit: Box<TransitConfig>,
    },
    /// A key of AWS KMS, which wraps and unwraps data keys itself: the key never leaves KMS.
    AwsKms {
        /// The key and how to reach KMS.
        aws_kms: Box<AwsKmsConfig>,
    },
    /// A key of Google Cloud KMS, which wraps and unwraps data keys itself: the key never leaves
    /// KMS.
    GcpKms {
        /// The key and how to reach KMS.
        gcp_kms: Box<GcpKmsConfig>,
    },
    /// An RSA key of an Azure key vault or managed HSM, which wraps and unwraps data keys
    /// itself: the key never leaves the vault.
    AzureKeyVault {
        /// The key and how to reach the vault.
        azure_key_vault: Box<AzureKeyVaultConfig>,
    },
}

/// A key of a Transit secrets engine, and how to reach it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TransitConfig {
    /// The server, e.g. `https://openbao.example.com:8200`.
    pub address: Url,
    /// Where the engine is mounted.
    #[serde(default = "transit_mount")]
    pub mount: TransitPath,
    /// The key's name in the engine.
    pub key: TransitPath,
    /// The namespace of the engine (`X-Vault-Namespace`), on servers that have namespaces.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<TransitPath>,
    /// How the server signs in to the engine.
    pub auth: TransitAuth,
    /// A PEM file of the authorities trusted for the server's certificate besides the system's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_file: Option<PathBuf>,
    /// Seconds a request to the server may take.
    #[serde(default = "transit_timeout_secs")]
    pub timeout_secs: NonZeroU64,
}

/// How the server learns who calls the engine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "method", rename_all = "snake_case")]
pub enum TransitAuth {
    /// The token in `token_file`, read for every request, so that an agent may renew it.
    Token {
        /// The file holding the token.
        token_file: PathBuf,
    },
    /// Logs in as `role` with the JWT in `jwt_file` (e.g. a projected service account token),
    /// read at every login, at the `jwt` or `kubernetes` auth method mounted at `mount`; logs in
    /// again before the token it got expires.
    Jwt {
        /// Where the auth method is mounted, e.g. `kubernetes`.
        mount: TransitPath,
        /// The role to log in as.
        role: TransitPath,
        /// The file holding the JWT, e.g.
        /// `/var/run/secrets/kubernetes.io/serviceaccount/token`.
        jwt_file: PathBuf,
    },
}

fn transit_mount() -> TransitPath {
    TransitPath(defaults::TRANSIT_MOUNT.to_owned())
}

const fn transit_timeout_secs() -> NonZeroU64 {
    defaults::TRANSIT_TIMEOUT_SECS
}

/// A mount, key or role of a Transit server: segments of ASCII letters, digits, `-`, `_` and
/// `.` separated by `/`, none of them empty, `.` or `..`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(try_from = "String", into = "String")]
pub struct TransitPath(String);

impl TransitPath {
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The segments of the path.
    pub fn segments(&self) -> impl Iterator<Item = &str> {
        self.0.split(PATH_SEPARATOR)
    }
}

impl TryFrom<String> for TransitPath {
    type Error = String;

    fn try_from(path: String) -> Result<Self, Self::Error> {
        let valid = path.len() <= MAX_TRANSIT_PATH_CHARS
            && path.split(PATH_SEPARATOR).all(|segment| {
                !segment.is_empty()
                    && !matches!(segment, CURRENT_SEGMENT | PARENT_SEGMENT)
                    && segment.bytes().all(|byte| {
                        byte.is_ascii_alphanumeric() || PATH_PUNCTUATION.contains(&byte)
                    })
            });
        if valid {
            Ok(Self(path))
        } else {
            Err(format!(
                "{INVALID_TRANSIT_PATH} {MAX_TRANSIT_PATH_CHARS} characters"
            ))
        }
    }
}

impl From<TransitPath> for String {
    fn from(path: TransitPath) -> Self {
        path.0
    }
}

impl fmt::Display for TransitPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

const PATH_SEPARATOR: char = '/';
const PATH_PUNCTUATION: &[u8] = b"-_.";
const CURRENT_SEGMENT: &str = ".";
const PARENT_SEGMENT: &str = "..";
const MAX_TRANSIT_PATH_CHARS: usize = 256;
const INVALID_TRANSIT_PATH: &str = "a Transit mount, key or role is segments of ASCII letters, \
                                    digits, `-`, `_` and `.` separated by `/`, none of them \
                                    empty, `.` or `..`, of at most";

/// Names a key encryption key next to every data key it wraps, so a key keeps its id: up to
/// [`MAX_KEY_ID_CHARS`] printable ASCII characters other than space.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema)]
#[serde(try_from = "GivenKeyId", into = "String")]
#[schemars(with = "String")]
pub struct KeyId(String);

/// A key id as the configuration gives it. The environment hands a value that looks like a
/// number over as one, which would lose leading zeros (`007` is 7) and so the id of the data
/// keys a key wrapped: refused, with how to give it.
#[derive(Deserialize)]
#[serde(untagged)]
enum GivenKeyId {
    Text(String),
    Number(serde_json::Number),
}

impl TryFrom<GivenKeyId> for KeyId {
    type Error = String;

    fn try_from(given: GivenKeyId) -> Result<Self, Self::Error> {
        match given {
            GivenKeyId::Text(id) => Self::try_from(id),
            GivenKeyId::Number(number) => Err(format!("{NUMERIC_KEY_ID} ('\"{number}\"')")),
        }
    }
}

impl KeyId {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for KeyId {
    type Error = String;

    fn try_from(id: String) -> Result<Self, Self::Error> {
        let printable = !id.is_empty() && id.bytes().all(|byte| byte.is_ascii_graphic());
        if !printable {
            return Err(UNPRINTABLE_KEY_ID.to_owned());
        }
        if id.len() > MAX_KEY_ID_CHARS {
            return Err(format!("{LONG_KEY_ID} {MAX_KEY_ID_CHARS} characters"));
        }
        Ok(Self(id))
    }
}

impl From<KeyId> for String {
    fn from(id: KeyId) -> Self {
        id.0
    }
}

impl fmt::Display for KeyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// The most characters of a [`KeyId`].
pub const MAX_KEY_ID_CHARS: usize = 128;
const UNPRINTABLE_KEY_ID: &str =
    "a key id is printable ASCII characters other than space, at least one";
const LONG_KEY_ID: &str = "a key id has at most";
const NUMERIC_KEY_ID: &str = "a key id that looks like a number reaches the configuration as a \
                              number: give it a letter, as kek-1, or quote it in the environment";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_ids_are_printable_and_short() {
        assert!(KeyId::try_from("kms:eu-1/2026-10".to_owned()).is_ok());
        assert!(KeyId::try_from(String::new()).is_err());
        assert!(KeyId::try_from("2026 10".to_owned()).is_err());
        assert!(KeyId::try_from("k\u{e9}y".to_owned()).is_err());
        assert!(KeyId::try_from("k".repeat(MAX_KEY_ID_CHARS)).is_ok());
        assert!(KeyId::try_from("k".repeat(MAX_KEY_ID_CHARS + 1)).is_err());
    }
}
