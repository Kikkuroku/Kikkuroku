use std::collections::BTreeSet;
use std::sync::Arc;

use kc_model::StringMap;
use serde_json::{Map, Value};

use crate::error::WasmResult;
use crate::hosts;
use crate::settings::{self, SettingsSchema};

use super::Component;

impl Component {
    /// The JSON Schema of its installation settings, as it declared it.
    pub fn installation_schema(&self) -> Option<&Value> {
        self.loaded
            .installation
            .as_ref()
            .map(SettingsSchema::document)
    }

    /// The JSON Schema of the settings of each use, as it declared it.
    pub fn usage_schema(&self) -> Option<&Value> {
        self.loaded.usage.as_ref().map(SettingsSchema::document)
    }

    /// The installation settings the component marks secret.
    pub fn secret_settings(&self) -> BTreeSet<String> {
        self.loaded
            .installation
            .as_ref()
            .map(|schema| schema.secrets().clone())
            .unwrap_or_default()
    }

    /// `settings` with their keys spelt as the component's installation schema names them,
    /// matched ignoring case, `_` and `-`, as environment variables are read in lower case.
    pub fn installation_settings(&self, settings: Value) -> Value {
        match &self.loaded.installation {
            Some(schema) => schema.named(settings),
            None => settings,
        }
    }

    /// Whether `settings` are installation settings the component takes, the hosts it names
    /// among them included.
    pub fn check_installation(&self, settings: &Value) -> WasmResult<()> {
        settings::check(self.loaded.installation.as_ref(), settings)?;
        self.granted_hosts(settings).map(drop)
    }

    /// The hosts the component may send HTTP requests to when installed with `installation`.
    pub(crate) fn granted_hosts(&self, installation: &Value) -> WasmResult<Arc<[String]>> {
        hosts::granted(&self.loaded.hosts, installation)
    }

    /// Whether `settings` are settings of one use the component takes.
    pub fn check_usage(&self, settings: &StringMap) -> WasmResult<()> {
        let object: Map<String, Value> = settings
            .iter()
            .map(|(key, value)| (key.clone(), Value::String(value.clone())))
            .collect();
        settings::check(self.loaded.usage.as_ref(), &Value::Object(object))
    }
}
