use std::path::PathBuf;

use kc_model::{ClientIdentifier, ProvidedSecret, Secret, Username};
use serde::{Deserialize, Serialize};

use super::reference;

/// What the server publishes about its admin API; nothing by default.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AdminConfig {
    /// Serve the admin API's OpenAPI document at `/admin/v1/openapi.json` and the JSON Schema of
    /// realm documents at `/admin/v1/realm-document.schema.json`.
    pub openapi: bool,
    /// Serve Swagger UI for that document at `/admin/v1/swagger-ui`; serves the document too.
    pub swagger_ui: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AccountConfig {
    /// Serve the account API's OpenAPI document at `/account/v1/openapi.json`.
    pub openapi: bool,
}

/// An initial administrator, created in the system tenant's `master` realm when missing.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootstrapConfig {
    pub admin_username: Option<Username>,
    #[serde(default, deserialize_with = "reference::optional_secret")]
    pub admin_password: Option<Secret>,
    /// A confidential client whose service account holds `realm-admin`, for automation through
    /// the client credentials grant.
    pub admin_client: Option<AdminClientConfig>,
}

/// The bootstrap admin client.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminClientConfig {
    pub client_id: ClientIdentifier,
    #[serde(deserialize_with = "reference::secret")]
    pub secret: ProvidedSecret,
}

/// Realm documents imported at startup, before serving.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ImportConfig {
    /// One directory per tenant, named like the tenant, holding realm documents (`*.json`,
    /// `*.yaml`, `*.yml`); `None` imports nothing.
    pub directory: Option<PathBuf>,
    pub existing: ExistingRealms,
}

/// What a startup import does with the realms of its documents that exist already.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExistingRealms {
    /// Leaves them as they are, so restarts change nothing.
    #[default]
    Skip,
    /// Converges them to the document: its entities overwrite theirs, and what earlier imports
    /// created and the document leaves out is deleted.
    Converge,
}
