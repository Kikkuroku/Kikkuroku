//! A profile validator taking e-mail addresses of the domains the installation lists.

kikkuroku_extension::bindings!(profile_validator);

use kikkuroku_extension::json;
use kikkuroku_extension::types::Failure;
use plugin::{ExtensionPoint, Metadata};
use profile_validator::{ValueCheck, Violation};
use serde::Deserialize;
use serde_json::json;

/// The message key of the refusal, which the realm's texts translate; its argument is the
/// domain.
const FOREIGN_DOMAIN: &str = "error-email-domain";
const AT: char = '@';

#[derive(Deserialize)]
struct Installation {
    domains: Vec<String>,
}

struct EmailDomain;

impl plugin::Guest for EmailDomain {
    fn describe() -> Metadata {
        Metadata {
            name: "email-domain".to_owned(),
            version: "1.0.0".to_owned(),
            points: vec![ExtensionPoint::ProfileValidator],
            installation_schema: Some(
                json!({
                    "type": "object",
                    "properties": {
                        "domains": {"type": "array", "items": {"type": "string"}, "minItems": 1}
                    },
                    "required": ["domains"],
                    "additionalProperties": false
                })
                .to_string(),
            ),
            usage_schema: None,
            hosts: Vec::new(),
        }
    }
}

impl profile_validator::Guest for EmailDomain {
    fn check_value(check: ValueCheck) -> Result<Option<Violation>, Failure> {
        let installation: Installation = json::parse(&check.installation)?;
        let domain = check
            .value
            .rsplit_once(AT)
            .map(|(_, domain)| domain.to_lowercase())
            .unwrap_or_default();
        let allowed = installation
            .domains
            .iter()
            .any(|allowed| allowed.eq_ignore_ascii_case(&domain));
        Ok((!allowed).then(|| Violation {
            message: FOREIGN_DOMAIN.to_owned(),
            parameters: vec![domain],
        }))
    }
}

export!(EmailDomain);
