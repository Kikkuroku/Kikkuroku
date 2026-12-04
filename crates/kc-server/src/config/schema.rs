//! The JSON Schema of the configuration, every setting with the value it has when left out:
//! `kc-server config-schema` prints it, editors validate configuration files with it, and the
//! documentation's configuration reference is generated from it.

use schemars::generate::SchemaSettings;
use serde_json::{Map, Value};

use super::ServerConfig;

/// The JSON Schema keywords the defaults go along.
mod keyword {
    pub(super) const PROPERTIES: &str = "properties";
    pub(super) const ANY_OF: &str = "anyOf";
    pub(super) const ONE_OF: &str = "oneOf";
    pub(super) const DEFAULT: &str = "default";
    pub(super) const CONST: &str = "const";
}

/// The schema of [`ServerConfig`], each subschema written where it is used, so that a setting
/// carries its own default even where two settings share a type.
pub fn schema() -> Result<Value, serde_json::Error> {
    let defaults = serde_json::to_value(ServerConfig::default())?;
    Ok(with_defaults(settings(), &defaults))
}

/// [`schema`] before the defaults are written into it.
pub(super) fn settings() -> Value {
    SchemaSettings::draft2020_12()
        .with(|settings| settings.inline_subschemas = true)
        .into_generator()
        .into_root_schema_for::<ServerConfig>()
        .to_value()
}

/// `schema` with the values of `defaults` as the defaults of its settings.
fn with_defaults(schema: Value, defaults: &Value) -> Value {
    match schema {
        Value::Object(object) => Value::Object(
            object
                .into_iter()
                .map(|(name, value)| {
                    let value = match name.as_str() {
                        keyword::PROPERTIES => properties_with_defaults(value, defaults),
                        keyword::ANY_OF | keyword::ONE_OF => {
                            branches_with_defaults(value, defaults)
                        }
                        _ => value,
                    };
                    (name, value)
                })
                .collect(),
        ),
        other => other,
    }
}

fn properties_with_defaults(properties: Value, defaults: &Value) -> Value {
    match properties {
        Value::Object(properties) => Value::Object(
            properties
                .into_iter()
                .map(|(name, property)| {
                    let property = match defaults.get(&name) {
                        Some(default) => with_default(with_defaults(property, default), default),
                        None => property,
                    };
                    (name, property)
                })
                .collect(),
        ),
        other => other,
    }
}

/// The choices of a setting, the defaults applied to the one they are: a choice that fixes a
/// tag (`kind`, `mode`, `method`) to another value is another choice.
fn branches_with_defaults(branches: Value, defaults: &Value) -> Value {
    match branches {
        Value::Array(branches) => Value::Array(
            branches
                .into_iter()
                .map(|branch| {
                    if chosen_by(&branch, defaults) {
                        with_defaults(branch, defaults)
                    } else {
                        branch
                    }
                })
                .collect(),
        ),
        other => other,
    }
}

fn chosen_by(branch: &Value, defaults: &Value) -> bool {
    branch
        .get(keyword::PROPERTIES)
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
        .filter_map(|(name, property)| property.get(keyword::CONST).map(|tag| (name, tag)))
        .all(|(name, tag)| defaults.get(name) == Some(tag))
}

/// `property` with `default` as its default, unless it is a section: a section's settings carry
/// their own.
fn with_default(property: Value, default: &Value) -> Value {
    match property {
        Value::Object(property) => {
            let own =
                (!default.is_object()).then(|| (keyword::DEFAULT.to_owned(), default.clone()));
            Value::Object(
                property
                    .into_iter()
                    .filter(|(name, _)| name != keyword::DEFAULT)
                    .chain(own)
                    .collect::<Map<String, Value>>(),
            )
        }
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    /// The schema the documentation's configuration reference is generated from.
    const REFERENCE: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../docs/reference/configuration.schema.json"
    );

    /// Where a setting or one of its choices says nothing about itself.
    fn undescribed(schema: &Value, path: &str) -> Vec<String> {
        let described = |schema: &Value| schema.get("description").is_some();
        let properties = schema
            .get(keyword::PROPERTIES)
            .and_then(Value::as_object)
            .into_iter()
            .flatten()
            .flat_map(|(name, property)| {
                let at = if path.is_empty() {
                    name.clone()
                } else {
                    format!("{path}.{name}")
                };
                let tag = property.get(keyword::CONST).is_some();
                let own = (!described(property) && !tag).then(|| at.clone());
                own.into_iter().chain(undescribed(property, &at))
            });
        let choices = [keyword::ONE_OF, keyword::ANY_OF]
            .into_iter()
            .filter_map(|keyword| {
                schema
                    .get(keyword)
                    .and_then(Value::as_array)
                    .map(|b| (keyword, b))
            })
            .flat_map(|(keyword, branches)| {
                branches
                    .iter()
                    .enumerate()
                    .flat_map(move |(index, branch)| {
                        let at = format!("{path}[{keyword} {index}]");
                        let variant =
                            keyword == keyword::ONE_OF || branch.get(keyword::PROPERTIES).is_some();
                        let own = (variant && !described(branch)).then(|| at.clone());
                        own.into_iter().chain(undescribed(branch, &at))
                    })
            });
        let nested = ["items", "additionalProperties"]
            .into_iter()
            .filter_map(|keyword| schema.get(keyword))
            .flat_map(|inner| undescribed(inner, &format!("{path}[]")));
        properties.chain(choices).chain(nested).collect()
    }

    #[test]
    fn every_setting_and_choice_is_described() {
        assert_eq!(undescribed(&schema().unwrap(), ""), Vec::<String>::new());
    }

    #[test]
    fn settings_carry_their_defaults() {
        let schema = schema().unwrap();
        let http = &schema["properties"]["http"]["properties"];
        assert_eq!(http["bind"]["default"], json!("0.0.0.0:8080"));
        let jobs = &schema["properties"]["jobs"]["properties"];
        assert!(jobs["outbox"]["properties"]["interval_secs"]["default"].is_number());
        assert_eq!(
            schema["properties"]["event_webhook"].get("default"),
            Some(&Value::Null)
        );
        let storage = schema["properties"]["storage"]["oneOf"].as_array().unwrap();
        let kinds: Vec<&Value> = storage
            .iter()
            .map(|choice| &choice["properties"]["kind"]["default"])
            .collect();
        assert_eq!(kinds, [&json!("memory"), &Value::Null]);
        assert!(schema["properties"]["http"].get("default").is_none());
    }

    #[test]
    fn the_documented_reference_is_the_current_schema() {
        let current = format!(
            "{}\n",
            serde_json::to_string_pretty(&schema().unwrap()).unwrap()
        );
        let documented = std::fs::read_to_string(REFERENCE).unwrap_or_default();
        assert!(
            documented == current,
            "docs/reference/configuration.schema.json is out of date: \
             cargo run -p kc-server -- config-schema > docs/reference/configuration.schema.json"
        );
    }
}
