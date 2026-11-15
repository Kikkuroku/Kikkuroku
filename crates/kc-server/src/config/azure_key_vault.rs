use std::fmt;
use std::num::NonZeroU64;
use std::path::PathBuf;

use kc_model::Secret;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use url::Url;

use super::{defaults, reference};

/// An RSA key of an Azure key vault or managed HSM, and how to reach it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct AzureKeyVaultConfig {
    /// The vault, e.g. `https://acme-iam.vault.azure.net`, or a managed HSM.
    pub vault: Url,
    /// The key's name in the vault.
    pub key: AzureName,
    /// How the server signs in to Microsoft Entra ID.
    pub credentials: AzureCredentialsConfig,
    /// The resource the vault's tokens are for; by default the vault's host without its name
    /// (`https://vault.azure.net`), which a private endpoint's host does not tell.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<Url>,
    /// Microsoft Entra ID; `https://login.microsoftonline.com` by default, another for a
    /// national cloud.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authority: Option<Url>,
    /// A PEM file of the authorities trusted for the endpoints' certificates besides the
    /// system's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_file: Option<PathBuf>,
    /// Seconds a request to the vault or for an access token may take.
    #[serde(default = "timeout_secs")]
    pub timeout_secs: NonZeroU64,
}

/// Who calls the vault.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "method", rename_all = "snake_case")]
pub enum AzureCredentialsConfig {
    /// An application's client secret, e.g. `file:/run/secrets/kek-client-secret`.
    ClientSecret {
        /// The directory (tenant) id.
        tenant_id: AzureName,
        /// The application (client) id.
        client_id: AzureName,
        /// The application's client secret.
        #[serde(deserialize_with = "reference::secret")]
        #[schemars(extend("x-secret" = true))]
        client_secret: Secret,
    },
    /// The federated token in `token_file` as the application's client assertion, as workload
    /// identities of AKS present it; the file is read at every renewal.
    WorkloadIdentity {
        /// The directory (tenant) id.
        tenant_id: AzureName,
        /// The application (client) id.
        client_id: AzureName,
        /// The file holding the federated token, `AZURE_FEDERATED_TOKEN_FILE` on AKS.
        token_file: PathBuf,
    },
    /// Tokens of the instance metadata service for a managed identity: the system-assigned one,
    /// or the user-assigned one of `client_id`.
    ManagedIdentity {
        /// The client id of a user-assigned identity; the system-assigned one when unset.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        client_id: Option<AzureName>,
        /// `http://169.254.169.254` by default.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        endpoint: Option<Url>,
    },
}

const fn timeout_secs() -> NonZeroU64 {
    defaults::AZURE_TIMEOUT_SECS
}

/// A key, tenant or client name of Azure: ASCII letters, digits, `-` and `.`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(try_from = "String", into = "String")]
pub struct AzureName(String);

impl AzureName {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for AzureName {
    type Error = String;

    fn try_from(name: String) -> Result<Self, Self::Error> {
        let valid = (1..=MAX_NAME_CHARS).contains(&name.len())
            && name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || NAME_PUNCTUATION.contains(&byte));
        if valid {
            Ok(Self(name))
        } else {
            Err(format!("{INVALID_NAME} {MAX_NAME_CHARS} characters"))
        }
    }
}

impl From<AzureName> for String {
    fn from(name: AzureName) -> Self {
        name.0
    }
}

impl fmt::Display for AzureName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

const NAME_PUNCTUATION: &[u8] = b"-.";
const MAX_NAME_CHARS: usize = 127;
const INVALID_NAME: &str = "an Azure key, tenant or client name is ASCII letters, digits, `-` and `.`, at least one and \
     at most";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_checked() {
        assert!(AzureName::try_from("kikkuroku-kek".to_owned()).is_ok());
        assert!(AzureName::try_from("acme.onmicrosoft.com".to_owned()).is_ok());
        assert!(AzureName::try_from("keys/kek".to_owned()).is_err());
        assert!(AzureName::try_from(String::new()).is_err());
    }
}
