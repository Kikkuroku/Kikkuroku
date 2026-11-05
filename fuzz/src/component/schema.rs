use std::collections::BTreeSet;

use kc_wasm::SettingsSchema;
use serde_json::{Map, Value, json};

/// Values of the settings checked; an error naming one leaks it.
const MARKER: &str = "kc-fuzz-setting-value";
const PROPERTIES: &str = "properties";

/// Reads `data` as a settings schema a component declares. Parsing and checking never panic;
/// errors of checks name no value of the settings; secret settings are among the properties; and
/// keys matched to the properties loosely keep every setting.
pub fn component_schema(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(schema) = SettingsSchema::parse(text) else {
        return;
    };
    let properties: BTreeSet<String> = schema
        .document()
        .get(PROPERTIES)
        .and_then(Value::as_object)
        .map(|properties| properties.keys().cloned().collect())
        .unwrap_or_default();
    assert!(schema.secrets().is_subset(&properties));
    let settings: Map<String, Value> = properties
        .iter()
        .flat_map(|name| [name.clone(), name.to_uppercase()])
        .enumerate()
        .map(|(index, key)| (key, Value::String(format!("{MARKER}-{index}"))))
        .collect();
    for instance in [
        Value::Null,
        json!({}),
        schema.document().clone(),
        Value::Object(settings.clone()),
    ] {
        if let Err(error) = schema.check(&instance) {
            assert!(
                text.contains(MARKER) || !error.to_string().contains(MARKER),
                "{error}"
            );
        }
    }
    let named = schema.named(Value::Object(settings.clone()));
    assert_eq!(values(&named), values(&Value::Object(settings)));
}

fn values(settings: &Value) -> BTreeSet<String> {
    settings
        .as_object()
        .into_iter()
        .flatten()
        .filter_map(|(_, value)| value.as_str().map(str::to_owned))
        .collect()
}
