use std::path::PathBuf;

use kc_model::{ClientIdentifier, ProvidedSecret, Secret, Username};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::{AdminUiConfig, defaults, reference};

/// What the server publishes about its admin API, nothing by default, how large the documents
/// it imports may be, and where its browser admin UI runs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct AdminConfig {
    /// Serve the admin API's OpenAPI document at `/admin/v1/openapi.json` and the JSON Schema of
    /// realm documents at `/admin/v1/realm-document.schema.json`.
    pub openapi: bool,
    /// Serve Swagger UI for that document at `/admin/v1/swagger-ui`; serves the document too.
    pub swagger_ui: bool,
    /// The largest realm or tenant document the import endpoints take, in bytes; modules of
    /// WebAssembly components count in base64.
    pub document_max_bytes: usize,
    /// The browser admin UI.
    pub ui: AdminUiConfig,
}

impl Default for AdminConfig {
    fn default() -> Self {
        Self {
            openapi: false,
            swagger_ui: false,
            document_max_bytes: defaults::ADMIN_DOCUMENT_MAX_BYTES,
            ui: AdminUiConfig::default(),
        }
    }
}

/// The account API, where users manage their own account.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct AccountConfig {
    /// Serve the account API's OpenAPI document at `/account/v1/openapi.json`.
    pub openapi: bool,
}

/// An initial administrator, created in the system tenant's `master` realm when missing.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct BootstrapConfig {
    /// The initial administrator's username.
    pub admin_username: Option<Username>,
    /// The initial administrator's password.
    #[serde(default, deserialize_with = "reference::optional_secret")]
    #[schemars(extend("x-secret" = true))]
    pub admin_password: Option<Secret>,
    /// A confidential client whose service account holds `realm-admin`, for automation through
    /// the client credentials grant.
    pub admin_client: Option<AdminClientConfig>,
}

/// The bootstrap admin client.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct AdminClientConfig {
    /// The client's `client_id`.
    pub client_id: ClientIdentifier,
    /// The client's secret, at least 32 characters.
    #[serde(deserialize_with = "reference::secret")]
    #[schemars(extend("x-secret" = true))]
    pub secret: ProvidedSecret,
}

/// Realm documents imported at startup, before serving.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct ImportConfig {
    /// One directory per tenant, named like the tenant, holding realm documents (`*.json`,
    /// `*.yaml`, `*.yml`); unset, nothing is imported.
    pub directory: Option<PathBuf>,
    /// What happens to the realms of the documents that exist already.
    pub existing: ExistingRealms,
}

/// What a startup import does with the realms of its documents that exist already.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ExistingRealms {
    /// Leaves them as they are, so restarts change nothing.
    #[default]
    Skip,
    /// Converges them to the document: its entities overwrite theirs, and what earlier imports
    /// created and the document leaves out is deleted.
    Converge,
}
