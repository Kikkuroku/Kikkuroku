use std::borrow::Cow;
use std::fmt;

use kc_crypto::{base64, from_base64};
use kc_model::{ExtensionModule, ModuleHash};
use schemars::JsonSchema;
use serde::de::Error;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// A module the realm's WebAssembly components run. Installations name it by its hash, which an
/// import computes again from the bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExtensionModuleDocument {
    pub hash: ModuleHash,
    pub module: ModuleBytes,
}

impl From<&ExtensionModule> for ExtensionModuleDocument {
    fn from(module: &ExtensionModule) -> Self {
        Self {
            hash: module.hash.clone(),
            module: ModuleBytes(module.bytes.clone()),
        }
    }
}

/// A module's bytes, base64 in documents.
#[derive(Clone, PartialEq, Eq)]
pub struct ModuleBytes(pub Vec<u8>);

impl fmt::Debug for ModuleBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple(stringify!(ModuleBytes))
            .field(&self.0.len())
            .finish()
    }
}

impl Serialize for ModuleBytes {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&base64(&self.0))
    }
}

impl<'de> Deserialize<'de> for ModuleBytes {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = Cow::<str>::deserialize(deserializer)?;
        from_base64(&text).map(Self).map_err(D::Error::custom)
    }
}

impl JsonSchema for ModuleBytes {
    fn schema_name() -> Cow<'static, str> {
        stringify!(ModuleBytes).into()
    }

    fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({"type": "string", "contentEncoding": "base64"})
    }
}
