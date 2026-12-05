//! Secret settings in environment variables are text as written. The environment's values are
//! otherwise read as typed ones (`12345678` a number, `true` a boolean, quotes dropped), which
//! would change a secret or refuse it with an error showing it.

use figment::providers::Env;
use serde_json::Value;

use super::schema;

/// The JSON Schema keywords the secret settings are found along.
mod keyword {
    pub(super) const PROPERTIES: &str = "properties";
    pub(super) const ADDITIONAL_PROPERTIES: &str = "additionalProperties";
    pub(super) const CHOICES: [&str; 3] = ["anyOf", "oneOf", "allOf"];
    /// Marks a secret setting.
    pub(super) const SECRET: &str = "x-secret";
}

/// Between the sections of a setting's key, as the environment provider writes them.
const KEY_SEPARATOR: char = '.';

/// One section of the path to a setting.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Section {
    Named(String),
    /// A name of the operator's choosing, as in `components.registries.<name>`.
    Chosen,
}

impl Section {
    fn matches(&self, section: &str) -> bool {
        match self {
            Self::Named(name) => name.eq_ignore_ascii_case(section),
            Self::Chosen => true,
        }
    }
}

/// The secret settings `environment` gives, by key, with their values as written.
pub(super) fn verbatim(environment: &Env) -> Vec<(String, String)> {
    let secrets = paths(&schema::settings(), &[]);
    environment
        .iter()
        .map(|(key, value)| (key.into_string(), value))
        .filter(|(key, _)| secrets.iter().any(|path| names(path, key)))
        .collect()
}

fn names(path: &[Section], key: &str) -> bool {
    let sections: Vec<&str> = key.split(KEY_SEPARATOR).collect();
    sections.len() == path.len()
        && path
            .iter()
            .zip(sections)
            .all(|(expected, section)| expected.matches(section))
}

/// The paths of the settings `schema` marks as secret, `at` being the path of `schema` itself.
fn paths(schema: &Value, at: &[Section]) -> Vec<Vec<Section>> {
    let Some(schema) = schema.as_object() else {
        return Vec::new();
    };
    let below =
        |section: Section| -> Vec<Section> { at.iter().cloned().chain([section]).collect() };
    let own = (schema.get(keyword::SECRET) == Some(&Value::Bool(true))).then(|| at.to_vec());
    let named = schema
        .get(keyword::PROPERTIES)
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
        .flat_map(|(name, setting)| paths(setting, &below(Section::Named(name.clone()))));
    let chosen = schema
        .get(keyword::ADDITIONAL_PROPERTIES)
        .into_iter()
        .flat_map(|setting| paths(setting, &below(Section::Chosen)));
    let choices = keyword::CHOICES
        .iter()
        .filter_map(|choice| schema.get(*choice).and_then(Value::as_array))
        .flatten()
        .flat_map(|choice| paths(choice, at));
    own.into_iter()
        .chain(named)
        .chain(chosen)
        .chain(choices)
        .collect()
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn named(name: &str) -> Section {
        Section::Named(name.to_owned())
    }

    #[test]
    fn secret_settings_are_found_through_sections_choices_and_chosen_names() {
        let schema = json!({
            "properties": {
                "plain": { "type": "string" },
                "bootstrap": {
                    "properties": { "admin_password": { "x-secret": true } }
                },
                "storage": {
                    "oneOf": [
                        { "properties": { "kind": { "const": "memory" } } },
                        { "properties": { "url": { "x-secret": true } } }
                    ]
                },
                "registries": {
                    "additionalProperties": {
                        "properties": { "password": { "x-secret": true } }
                    }
                }
            }
        });
        let mut found = paths(&schema, &[]);
        found.sort_by_key(|path| format!("{path:?}"));
        assert_eq!(
            found,
            [
                vec![named("bootstrap"), named("admin_password")],
                vec![named("registries"), Section::Chosen, named("password")],
                vec![named("storage"), named("url")],
            ]
        );
    }

    #[test]
    fn keys_name_a_secret_setting_section_by_section() {
        let path = [named("registries"), Section::Chosen, named("password")];
        assert!(names(&path, "registries.internal.password"));
        assert!(names(&path, "REGISTRIES.internal.PASSWORD"));
        assert!(!names(&path, "registries.internal.username"));
        assert!(!names(&path, "registries.password"));
        assert!(!names(&path, "registries.internal.password.more"));
    }

    #[test]
    fn the_configuration_marks_its_secret_settings() {
        let secrets = paths(&schema::settings(), &[]);
        for key in [
            "bootstrap.admin_password",
            "bootstrap.admin_client.secret",
            "management.metrics_token",
            "event_webhook.secret",
            "storage.url",
            "components.registries.internal.password",
        ] {
            assert!(secrets.iter().any(|path| names(path, key)), "{key}");
        }
        assert!(
            !secrets
                .iter()
                .any(|path| names(path, "bootstrap.admin_username"))
        );
    }
}
