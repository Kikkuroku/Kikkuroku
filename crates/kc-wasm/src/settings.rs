use std::collections::BTreeSet;
use std::fmt;

use jsonschema::{PatternOptions, Validator};
use serde_json::Value;

use crate::error::{WasmError, WasmErrorKind, WasmResult};

const PROPERTIES: &str = "properties";
const WRITE_ONLY: &str = "writeOnly";
const PATTERN: &str = "pattern";
const PATTERN_PROPERTIES: &str = "patternProperties";
/// Left out when keys are matched to the schema's properties.
const KEY_SEPARATORS: [char; 2] = ['_', '-'];
/// The largest schema a component may declare, in bytes.
const SCHEMA_BYTES: usize = 64 << 10;
/// Regular expressions a schema may hold, and what each may take compiled and while matching.
const PATTERNS: usize = 32;
const PATTERN_BYTES: usize = 64 << 10;

/// A JSON Schema a component declares for its settings. References outside it are not
/// resolved, and its regular expressions run in linear time.
pub struct SettingsSchema {
    document: Value,
    validator: Validator,
    properties: BTreeSet<String>,
    secrets: BTreeSet<String>,
}

impl SettingsSchema {
    pub fn parse(text: &str) -> WasmResult<Self> {
        let invalid = |error: &dyn fmt::Display| {
            WasmError::new(
                WasmErrorKind::Invalid,
                format!("the component declares an unusable settings schema: {error}"),
            )
        };
        if text.len() > SCHEMA_BYTES {
            return Err(invalid(&format_args!(
                "it is larger than {SCHEMA_BYTES} bytes"
            )));
        }
        let schema: Value = serde_json::from_str(text).map_err(|error| invalid(&error))?;
        if patterns(&schema) > PATTERNS {
            return Err(invalid(&format_args!(
                "it holds more than {PATTERNS} regular expressions"
            )));
        }
        let validator = jsonschema::options()
            .offline()
            .with_pattern_options(
                PatternOptions::regex()
                    .size_limit(PATTERN_BYTES)
                    .dfa_size_limit(PATTERN_BYTES),
            )
            .build(&schema)
            .map_err(|error| invalid(&error))?;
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
    /// `apiKey`. Keys matching no property, or several, stay as they are, and so do keys whose
    /// property another key names or matches too: no setting is lost.
    pub fn named(&self, settings: Value) -> Value {
        let Value::Object(entries) = settings else {
            return settings;
        };
        let spellings: Vec<Option<String>> = entries.keys().map(|key| self.spelling(key)).collect();
        let contested = |property: &String| {
            entries.contains_key(property)
                || spellings
                    .iter()
                    .flatten()
                    .filter(|spelt| *spelt == property)
                    .count()
                    > 1
        };
        let renamed: Vec<Option<String>> = spellings
            .iter()
            .map(|spelling| spelling.clone().filter(|property| !contested(property)))
            .collect();
        Value::Object(
            entries
                .into_iter()
                .zip(renamed)
                .map(|((key, value), spelling)| (spelling.unwrap_or(key), value))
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
    pub fn document(&self) -> &Value {
        &self.document
    }

    /// The top-level properties.
    pub fn properties(&self) -> &BTreeSet<String> {
        &self.properties
    }

    /// The top-level properties marked `"writeOnly": true`.
    pub fn secrets(&self) -> &BTreeSet<String> {
        &self.secrets
    }

    /// The schema of the settings of each use. They are stored and answered as they are, so a
    /// property marked secret is refused: secrets belong to the installation settings, which
    /// are sealed.
    pub fn parse_usage(text: &str) -> WasmResult<Self> {
        let schema = Self::parse(text)?;
        match schema.secrets.first() {
            Some(secret) => Err(WasmError::new(
                WasmErrorKind::Invalid,
                format!(
                    "the component marks the setting per use {secret} secret: secrets belong to \
                     its installation settings"
                ),
            )),
            None => Ok(schema),
        }
    }

    /// Whether `settings` match; errors name each failing path, never a value.
    pub fn check(&self, settings: &Value) -> WasmResult<()> {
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

/// The regular expressions in `schema`: values of `pattern` and keys of `patternProperties`.
fn patterns(schema: &Value) -> usize {
    match schema {
        Value::Object(members) => members
            .iter()
            .map(|(keyword, value)| {
                let own = match (keyword.as_str(), value) {
                    (PATTERN, Value::String(_)) => 1,
                    (PATTERN_PROPERTIES, Value::Object(patterns)) => patterns.len(),
                    _ => 0,
                };
                own.saturating_add(patterns(value))
            })
            .fold(0, usize::saturating_add),
        Value::Array(items) => items.iter().map(patterns).fold(0, usize::saturating_add),
        _ => 0,
    }
}

impl fmt::Debug for SettingsSchema {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SettingsSchema")
            .field("document", &self.document)
            .finish_non_exhaustive()
    }
}

fn loose(key: &str) -> String {
    key.chars()
        .filter(|character| !KEY_SEPARATORS.contains(character))
        .flat_map(char::to_lowercase)
        .collect()
}

/// Settings checked by the schema a component declares, or required empty without one.
pub(crate) fn check(schema: Option<&SettingsSchema>, settings: &Value) -> WasmResult<()> {
    match schema {
        Some(schema) => schema.check(settings),
        None if settings.as_object().is_none_or(serde_json::Map::is_empty) => Ok(()),
        None => Err(WasmError::new(
            WasmErrorKind::Settings,
            "the component takes no settings",
        )),
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{Map, json};

    use super::*;

    fn parsed(schema: &Value) -> WasmResult<SettingsSchema> {
        SettingsSchema::parse(&schema.to_string())
    }

    #[test]
    fn references_outside_the_schema_are_not_resolved() {
        for reference in [
            "https://example.com/settings.json",
            "file:///etc/passwd",
            "settings.json",
        ] {
            assert!(parsed(&json!({"$ref": reference})).is_err(), "{reference}");
        }
        assert!(parsed(&json!({"$schema": "https://example.com/meta.json"})).is_err());
        let local = json!({"$defs": {"url": {"type": "string"}}, "$ref": "#/$defs/url"});
        assert!(parsed(&local).unwrap().check(&json!("https://a")).is_ok());
    }

    #[test]
    fn regular_expressions_run_in_linear_time_and_are_bounded() {
        let backtracking = parsed(&json!({"type": "string", "pattern": "^(a+)+$"})).unwrap();
        let input = Value::String(format!("{}b", "a".repeat(100_000)));
        assert!(backtracking.check(&input).is_err());
        assert!(
            parsed(&json!({"pattern": "(?=a)a"})).is_err(),
            "lookarounds need backtracking"
        );
        assert!(parsed(&json!({"pattern": "\\w{1000}"})).is_err());
        let many = |count: usize| {
            let properties: Map<String, Value> = (0..count)
                .map(|index| (format!("p{index}"), json!({"pattern": "^a"})))
                .collect();
            json!({"properties": properties})
        };
        assert!(parsed(&many(PATTERNS)).is_ok());
        assert!(parsed(&many(PATTERNS + 1)).is_err());
        let keyed: Map<String, Value> = (0..=PATTERNS)
            .map(|index| (format!("^p{index}"), json!({})))
            .collect();
        assert!(parsed(&json!({"patternProperties": keyed})).is_err());
    }

    #[test]
    fn keys_named_loosely_never_take_the_place_of_another_setting() {
        let schema =
            parsed(&json!({"properties": {"url": {}, "prefix": {}, "apiKey": {}}})).unwrap();
        assert_eq!(
            schema.named(json!({"url": 1, "URL": 2, "PREFIX": 3, "api_key": 4, "API-KEY": 5})),
            json!({"url": 1, "URL": 2, "prefix": 3, "api_key": 4, "API-KEY": 5})
        );
        assert_eq!(
            schema.named(json!({"URL": 2, "api_key": 4})),
            json!({"url": 2, "apiKey": 4})
        );
    }

    #[test]
    fn settings_per_use_hold_no_secrets() {
        let secret = json!({"properties": {"token": {"type": "string", "writeOnly": true}}});
        assert!(parsed(&secret).is_ok(), "installation settings may");
        let refused = SettingsSchema::parse_usage(&secret.to_string())
            .err()
            .map(|error| error.to_string());
        assert!(refused.is_some_and(|error| error.contains("token")));
        let plain = json!({"properties": {"claim": {"type": "string"}}});
        assert!(SettingsSchema::parse_usage(&plain.to_string()).is_ok());
    }

    #[test]
    fn large_schemas_are_refused() {
        let description = "d".repeat(SCHEMA_BYTES);
        assert!(parsed(&json!({"description": description})).is_err());
    }

    #[test]
    fn failures_name_paths_never_values() {
        let schema = parsed(&json!({
            "type": "object",
            "properties": {"url": {"type": "string", "pattern": "^https://"}},
            "additionalProperties": false
        }))
        .unwrap();
        let error = schema
            .check(&json!({"url": "http://secret-value", "other": "secret-other"}))
            .unwrap_err()
            .to_string();
        assert!(error.contains("/url"), "{error}");
        assert!(!error.contains("secret"), "{error}");
    }
}
