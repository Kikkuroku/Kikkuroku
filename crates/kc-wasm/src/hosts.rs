use std::sync::Arc;

use serde_json::Value;
use url::Url;

use crate::error::{WasmError, WasmErrorKind, WasmResult};
use crate::settings::SettingsSchema;

const OPEN: char = '{';
const CLOSE: char = '}';
const IPV6_OPEN: char = '[';
const IPV6_CLOSE: char = ']';

/// The installation setting a declared host `{setting}` names.
pub(crate) fn setting(declared: &str) -> Option<&str> {
    declared.strip_prefix(OPEN)?.strip_suffix(CLOSE)
}

/// Whether every `{setting}` among `declared` names a property of the installation schema that
/// is not secret.
pub(crate) fn checked(
    declared: &[String],
    installation: Option<&SettingsSchema>,
) -> WasmResult<()> {
    let invalid = |name: &str| {
        Err(WasmError::new(
            WasmErrorKind::Invalid,
            format!("the host {{{name}}} names no installation setting that is not secret"),
        ))
    };
    declared
        .iter()
        .filter_map(|host| setting(host))
        .try_for_each(|name| match installation {
            Some(schema)
                if schema.properties().contains(name) && !schema.secrets().contains(name) =>
            {
                Ok(())
            }
            _ => invalid(name),
        })
}

/// The hosts `declared` grants with `installation`: each `{setting}` the host of the URL that
/// setting holds, none while it is not set.
pub(crate) fn granted(declared: &[String], installation: &Value) -> WasmResult<Arc<[String]>> {
    declared
        .iter()
        .filter_map(|host| match setting(host) {
            None => Some(Ok(host.clone())),
            Some(name) => installation.get(name).map(|value| host_of(name, value)),
        })
        .collect()
}

fn host_of(name: &str, value: &Value) -> WasmResult<String> {
    value
        .as_str()
        .and_then(|text| Url::parse(text).ok())
        .and_then(|url| {
            url.host_str().map(|host| {
                host.trim_start_matches(IPV6_OPEN)
                    .trim_end_matches(IPV6_CLOSE)
                    .to_owned()
            })
        })
        .ok_or_else(|| {
            WasmError::new(
                WasmErrorKind::Settings,
                format!(
                    "/{name}: the component sends HTTP requests to it, but it is no URL with a host"
                ),
            )
        })
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn hosts(declared: &[&str]) -> Vec<String> {
        declared.iter().map(|host| (*host).to_owned()).collect()
    }

    #[test]
    fn settings_grant_the_hosts_of_their_urls() {
        let declared = hosts(&["api.example.com", "{url}", "{backup}"]);
        let granted = |installation: Value| granted(&declared, &installation).map(|h| h.to_vec());
        assert_eq!(
            granted(json!({"url": "https://Kafka-Bridge.internal:8443/topics"})).unwrap(),
            ["api.example.com", "kafka-bridge.internal"]
        );
        assert_eq!(
            granted(json!({"url": "https://[2001:db8::1]/", "backup": "https://b.example.org"}))
                .unwrap(),
            ["api.example.com", "2001:db8::1", "b.example.org"]
        );
        let error = granted(json!({"url": "not a url with a secret"})).unwrap_err();
        assert_eq!(error.kind(), WasmErrorKind::Settings);
        assert!(error.to_string().starts_with("/url:"), "{error}");
        assert!(!error.to_string().contains("secret"), "{error}");
        assert!(granted(json!({"url": "mailto:a@example.com"})).is_err());
        assert!(granted(json!({"url": 42})).is_err());
    }

    #[test]
    fn declared_settings_are_properties_that_are_not_secret() {
        let schema = SettingsSchema::parse(
            &json!({"properties": {"url": {"type": "string"}, "token": {"writeOnly": true}}})
                .to_string(),
        )
        .unwrap();
        assert!(checked(&hosts(&["{url}", "*.example.com"]), Some(&schema)).is_ok());
        assert!(checked(&hosts(&["{token}"]), Some(&schema)).is_err());
        assert!(checked(&hosts(&["{other}"]), Some(&schema)).is_err());
        assert!(checked(&hosts(&["{url}"]), None).is_err());
        assert!(checked(&hosts(&["example.com"]), None).is_ok());
    }
}
