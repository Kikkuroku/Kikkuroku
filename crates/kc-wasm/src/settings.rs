use std::collections::BTreeSet;

use jsonschema::Validator;
use serde_json::Value;

use crate::error::{WasmError, WasmErrorKind, WasmResult};

const PROPERTIES: &str = "properties";
const WRITE_ONLY: &str = "writeOnly";
/// Left out when keys are matched to the schema's properties.
const KEY_SEPARATORS: [char; 2] = ['_', '-'];

/// A JSON Schema a component declares for its settings. Remote references are not resolved.
pub(crate) struct Schema {
    document: Value,
    validator: Validator,
    properties: BTreeSet<String>,
    secrets: BTreeSet<String>,
}

impl Schema {
    pub(crate) fn parse(text: &str) -> WasmResult<Self> {
        let invalid = |error: &dyn std::fmt::Display| {
            WasmError::new(
                WasmErrorKind::Invalid,
                format!("the component declares an unusable settings schema: {error}"),
            )
        };
        let schema: Value = serde_json::from_str(text).map_err(|error| invalid(&error))?;
        let validator = jsonschema::validator_for(&schema).map_err(|error| invalid(&error))?;
        let properties = schema.get(PROPERTIES).and_then(Value::as_object);
        let named = |secret: bool| -> BTreeSet<String> {
            properties
                .into_iter()
                .flatten()
                .filter(|(_, property)| {
                    !secret || property.get(WRITE_ONLY) == Some(&Value::Bool(true))
                })
                .map(|(name, _)| name.clone())
                .collect()
        };
        Ok(Self {
            properties: named(false),
            secrets: named(true),
            validator,
            document: schema,
        })
    }

    /// `settings` with each top-level key spelt as the property it names, matched ignoring
    /// case, `_` and `-`: environment variables are read in lower case, so `API_KEY` sets
    /// `apiKey`. Keys matching no property, or several, stay as they are.
    pub(crate) fn named(&self, settings: Value) -> Value {
        let Value::Object(entries) = settings else {
            return settings;
        };
        Value::Object(
            entries
                .into_iter()
                .map(|(key, value)| (self.spelling(&key).unwrap_or(key), value))
                .collect(),
        )
    }

    fn spelling(&self, key: &str) -> Option<String> {
        if self.properties.contains(key) {
            return None;
        }
        let wanted = loose(key);
        let mut matching = self
            .properties
            .iter()
            .filter(|property| loose(property) == wanted);
        match (matching.next(), matching.next()) {
            (Some(property), None) => Some(property.clone()),
            _ => None,
        }
    }

    /// The schema as the component declared it.
    pub(crate) fn document(&self) -> &Value {
        &self.document
    }

    /// The top-level properties marked `"writeOnly": true`.
    pub(crate) fn secrets(&self) -> &BTreeSet<String> {
        &self.secrets
    }

    /// Whether `settings` match; errors name each failing path, never a value.
    pub(crate) fn check(&self, settings: &Value) -> WasmResult<()> {
        let problems: Vec<String> = self
            .validator
            .iter_errors(settings)
            .map(|error| format!("{}: {}", error.instance_path(), error.masked()))
            .collect();
        if problems.is_empty() {
            Ok(())
        } else {
            Err(WasmError::new(WasmErrorKind::Settings, problems.join("; ")))
        }
    }
}

fn loose(key: &str) -> String {
    key.chars()
        .filter(|character| !KEY_SEPARATORS.contains(character))
        .flat_map(char::to_lowercase)
        .collect()
}

/// Settings checked by the schema a component declares, or required empty without one.
pub(crate) fn check(schema: Option<&Schema>, settings: &Value) -> WasmResult<()> {
    match schema {
        Some(schema) => schema.check(settings),
        None if settings.as_object().is_none_or(serde_json::Map::is_empty) => Ok(()),
        None => Err(WasmError::new(
            WasmErrorKind::Settings,
            "the component takes no settings",
        )),
    }
}
