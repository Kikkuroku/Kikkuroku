//! The JSON documents the server passes: installation settings, subjects, identities, events and
//! claims.

use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Map, Value};

use crate::types::Failure;

/// `document` read as `T`, e.g. the installation settings as the component's own type.
pub fn parse<T: DeserializeOwned>(document: &str) -> Result<T, Failure> {
    Ok(serde_json::from_str(document)?)
}

/// `document` as a JSON object, e.g. a token's claims.
pub fn object(document: &str) -> Result<Map<String, Value>, Failure> {
    parse(document)
}

/// `value` as the JSON document the server reads.
pub fn write(value: &impl Serialize) -> Result<String, Failure> {
    Ok(serde_json::to_string(value)?)
}

/// The value of the setting `name` among a use's `settings`.
pub fn setting<'a>(settings: &'a [(String, String)], name: &str) -> Option<&'a str> {
    settings
        .iter()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.as_str())
}

#[cfg(test)]
mod tests {
    use serde::Deserialize;

    use super::*;

    #[derive(Debug, Deserialize, PartialEq)]
    #[serde(rename_all = "camelCase")]
    struct Installation {
        claim_prefix: String,
    }

    #[test]
    fn documents_read_as_types_and_objects() {
        let installation: Installation = parse(r#"{"claimPrefix": "acme-"}"#).unwrap();
        assert_eq!(installation.claim_prefix, "acme-");
        assert!(matches!(
            parse::<Installation>("{}"),
            Err(Failure::Invalid(_))
        ));
        let claims = object(r#"{"sub": "jane"}"#).unwrap();
        assert_eq!(write(&claims).unwrap(), r#"{"sub":"jane"}"#);
        assert!(matches!(object("[]"), Err(Failure::Invalid(_))));
    }

    #[test]
    fn settings_are_found_by_name() {
        let settings = vec![("claim".to_owned(), "department".to_owned())];
        assert_eq!(setting(&settings, "claim"), Some("department"));
        assert_eq!(setting(&settings, "other"), None);
    }
}
