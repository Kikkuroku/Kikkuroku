//! An identity provider mapper copying what the provider claimed into the account's attributes:
//! each use names the `claim` and the `attribute`; a list claim gives every text value.

kikkuroku_extension::bindings!(idp_mapper);

use idp_mapper::{Account, Mapping};
use kikkuroku_extension::json::{self, setting};
use kikkuroku_extension::payload::Identity;
use kikkuroku_extension::types::Failure;
use plugin::{ExtensionPoint, Metadata};
use serde_json::{Value, json};

const CLAIM: &str = "claim";
const ATTRIBUTE: &str = "attribute";

struct ClaimAttributes;

impl plugin::Guest for ClaimAttributes {
    fn describe() -> Metadata {
        Metadata {
            name: "claim-attributes".to_owned(),
            version: "1.0.0".to_owned(),
            points: vec![ExtensionPoint::IdpMapper],
            installation_schema: None,
            usage_schema: Some(
                json!({
                    "type": "object",
                    "properties": {
                        CLAIM: {"type": "string"},
                        ATTRIBUTE: {"type": "string"}
                    },
                    "required": [CLAIM, ATTRIBUTE],
                    "additionalProperties": false
                })
                .to_string(),
            ),
            hosts: Vec::new(),
        }
    }
}

impl idp_mapper::Guest for ClaimAttributes {
    fn map_identity(mapping: Mapping) -> Result<Account, Failure> {
        let identity: Identity = json::parse(&mapping.identity)?;
        let (Some(claim), Some(attribute)) = (
            setting(&mapping.settings, CLAIM),
            setting(&mapping.settings, ATTRIBUTE),
        ) else {
            return Err(Failure::Invalid(
                "the mapper names no claim or attribute".to_owned(),
            ));
        };
        let values: Vec<String> = match identity.claims.get(claim) {
            Some(Value::String(value)) => vec![value.clone()],
            Some(Value::Array(items)) => items
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect(),
            _ => return Ok(mapping.account),
        };
        let attributes = mapping
            .account
            .attributes
            .into_iter()
            .filter(|(name, _)| name != attribute)
            .chain([(attribute.to_owned(), values)])
            .collect();
        Ok(Account {
            attributes,
            ..mapping.account
        })
    }
}

export!(ClaimAttributes);
