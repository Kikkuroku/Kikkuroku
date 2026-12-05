use std::collections::BTreeSet;
use std::sync::Arc;

use async_trait::async_trait;
use kc_model::{ModuleHash, ProviderId, StringMap, TenantId};
use schemars::JsonSchema;
use serde::Serialize;
use serde_json::Value;

pub(crate) const DISABLED: &str = "this server runs no components of realms";

/// What a WebAssembly component says about itself.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ComponentDescription {
    pub name: String,
    pub version: String,
    /// The extension points it implements.
    pub points: Vec<String>,
    /// The hosts it sends HTTP requests to; `{setting}` stands for the host of the URL in that
    /// installation setting.
    pub hosts: Vec<String>,
    /// JSON Schema of its installation settings.
    pub installation_schema: Option<Value>,
    /// JSON Schema of the settings of each use.
    pub usage_schema: Option<Value>,
    /// The installation settings it keeps secret.
    pub secret_settings: BTreeSet<String>,
}

/// A component the server compiled, and how it checks its installation settings.
pub trait InspectedComponent: Send + Sync {
    fn description(&self) -> ComponentDescription;

    /// `settings` with their keys spelt as the component's schema names them.
    fn installation_settings(&self, settings: Value) -> Value;

    /// Whether `settings` are installation settings it takes; why not, naming paths, never
    /// values.
    fn check_installation(&self, settings: &Value) -> Result<(), String>;

    /// Whether `settings` are settings of one use it takes; why not, naming paths, never
    /// values.
    fn check_usage(&self, settings: &StringMap) -> Result<(), String>;
}

/// The server's WebAssembly runtime as the admin API uses it for the components realms install.
#[async_trait]
pub trait RealmComponents: Send + Sync {
    /// The largest module taken, in bytes; `None` when realms run no components.
    fn module_limit(&self) -> Option<usize>;

    /// Whether the server provides a provider of `name` itself, which realms' components
    /// cannot take.
    fn provides(&self, name: &ProviderId) -> bool;

    /// The module `hash` (`bytes`, which hash to it) compiled and described for `tenant`,
    /// whose share of the server's compilations it takes, or why the server does not run it.
    async fn inspect(
        &self,
        tenant: TenantId,
        hash: &ModuleHash,
        bytes: Vec<u8>,
    ) -> Result<Arc<dyn InspectedComponent>, String>;
}

/// What the admin API uses unless the server runs components of realms: every inspection is
/// refused.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoRealmComponents;

#[async_trait]
impl RealmComponents for NoRealmComponents {
    fn module_limit(&self) -> Option<usize> {
        None
    }

    fn provides(&self, _: &ProviderId) -> bool {
        false
    }

    async fn inspect(
        &self,
        _: TenantId,
        _: &ModuleHash,
        _: Vec<u8>,
    ) -> Result<Arc<dyn InspectedComponent>, String> {
        Err(DISABLED.to_owned())
    }
}
