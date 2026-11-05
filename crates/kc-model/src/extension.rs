use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::Timestamp;
use crate::context::{RealmContext, impl_realm_scoped};
use crate::ids::{RealmExtensionId, RealmId, TenantId};
use crate::names::{ModuleHash, ProviderId};
use crate::secret::Secret;

/// The bytes of a WebAssembly component, stored once per realm under their hash.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtensionModule {
    pub tenant_id: TenantId,
    pub realm_id: RealmId,
    pub hash: ModuleHash,
    pub bytes: Vec<u8>,
    pub created_at: Timestamp,
}

impl ExtensionModule {
    #[must_use]
    pub fn new(realm: RealmContext, hash: ModuleHash, bytes: Vec<u8>, now: Timestamp) -> Self {
        Self {
            tenant_id: realm.tenant_id(),
            realm_id: realm.realm_id(),
            hash,
            bytes,
            created_at: now,
        }
    }
}

impl_realm_scoped!(ExtensionModule => ExtensionModule);

/// A WebAssembly component installed in a realm under a name: the realm's mappers, validators
/// and event sinks name it as their provider.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RealmExtension {
    pub id: RealmExtensionId,
    pub tenant_id: TenantId,
    pub realm_id: RealmId,
    /// Unique within the realm.
    pub name: ProviderId,
    /// The module it runs, stored in the same realm.
    pub module: ModuleHash,
    /// A disabled extension is not called; what names it fails as with an unknown provider.
    pub enabled: bool,
    pub settings: ExtensionSettings,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

impl RealmExtension {
    #[must_use]
    pub fn new(
        id: RealmExtensionId,
        realm: RealmContext,
        name: ProviderId,
        module: ModuleHash,
        now: Timestamp,
    ) -> Self {
        Self {
            id,
            tenant_id: realm.tenant_id(),
            realm_id: realm.realm_id(),
            name,
            module,
            enabled: true,
            settings: ExtensionSettings::default(),
            created_at: now,
            updated_at: now,
        }
    }
}

impl_realm_scoped!(RealmExtension => Extension);

/// The installation settings of an extension: the plain ones, and the secret ones, which the
/// storage seals.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtensionSettings {
    #[serde(default)]
    pub values: Map<String, Value>,
    #[serde(default)]
    pub secrets: BTreeMap<String, Secret>,
}

impl ExtensionSettings {
    /// All settings as one JSON object, the secrets in plain text, as the extension reads them.
    pub fn exposed(&self) -> Value {
        Value::Object(self.plain())
    }

    /// All settings, the secrets in plain text.
    pub fn plain(&self) -> Map<String, Value> {
        self.values
            .clone()
            .into_iter()
            .chain(
                self.secrets.iter().map(|(name, secret)| {
                    (name.clone(), Value::String(secret.expose().to_owned()))
                }),
            )
            .collect()
    }
}
