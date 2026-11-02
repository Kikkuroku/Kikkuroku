use std::collections::{BTreeMap, BTreeSet};

use kc_model::validation::{FieldPath, Refusals, Refused};
use kc_model::{ExtensionSettings, Invalid, ModuleHash, ProviderId, RealmExtension, Secret};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use super::yes;
use crate::components::{ComponentDescription, InspectedComponent};
use crate::vocabulary::field;

/// A WebAssembly component installed in the realm. Its mappers, validators and event sinks name
/// it as their provider.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExtensionRepresentation {
    /// Unique in the realm; it cannot change.
    pub name: ProviderId,
    /// The hash of a module uploaded to the realm.
    pub module: ModuleHash,
    #[serde(default = "yes")]
    pub enabled: bool,
    /// Installation settings, checked against the component's schema. Secret ones are written
    /// but never read back; one left out keeps its value, one set to `null` loses it.
    #[serde(default)]
    pub settings: Map<String, Value>,
    /// The secret settings that hold a value; ignored when written.
    #[serde(default)]
    #[schemars(extend("readOnly" = true))]
    pub secret_settings: BTreeSet<String>,
}

impl From<&RealmExtension> for ExtensionRepresentation {
    fn from(extension: &RealmExtension) -> Self {
        Self {
            name: extension.name.clone(),
            module: extension.module.clone(),
            enabled: extension.enabled,
            settings: extension.settings.values.clone(),
            secret_settings: extension.settings.secrets.keys().cloned().collect(),
        }
    }
}

impl ExtensionRepresentation {
    /// The installation settings these are for `component`: keys spelt as its schema names
    /// them, its secret ones kept apart (`kept` holds those left out), checked against its
    /// schema.
    pub(crate) fn settings(
        &self,
        component: &dyn InspectedComponent,
        kept: &ExtensionSettings,
    ) -> Result<ExtensionSettings, Refusals> {
        let refused = |at: FieldPath, reason: &str| {
            vec![Refused::new(
                at,
                Invalid::Malformed {
                    reason: reason.to_owned(),
                },
            )]
        };
        let secret = component.description().secret_settings;
        let named = match component.installation_settings(Value::Object(self.settings.clone())) {
            Value::Object(named) => named,
            _ => Map::new(),
        };
        let (submitted, values): (Map<String, Value>, Map<String, Value>) = named
            .into_iter()
            .partition(|(name, _)| secret.contains(name));
        let (cleared, submitted): (Map<String, Value>, Map<String, Value>) = submitted
            .into_iter()
            .partition(|(_, value)| value.is_null());
        let submitted = submitted
            .into_iter()
            .map(|(name, value)| match value {
                Value::String(text) => Ok((name, Secret::new(text))),
                _ => Err(refused(
                    FieldPath::member(field::SETTINGS).at(&name),
                    field::SECRET_NOT_TEXT,
                )),
            })
            .collect::<Result<BTreeMap<String, Secret>, Refusals>>()?;
        let secrets = kept
            .secrets
            .iter()
            .filter(|(name, _)| secret.contains(*name) && !cleared.contains_key(*name))
            .map(|(name, value)| (name.clone(), value.clone()))
            .chain(submitted)
            .collect();
        let settings = ExtensionSettings { values, secrets };
        component
            .check_installation(&settings.exposed())
            .map_err(|reason| refused(FieldPath::member(field::SETTINGS), &reason))?;
        Ok(settings)
    }
}

/// A module uploaded to the realm, and what its component says about itself.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ExtensionModuleRepresentation {
    pub hash: ModuleHash,
    /// In bytes.
    pub size: usize,
    #[serde(flatten)]
    pub component: ComponentDescription,
}
