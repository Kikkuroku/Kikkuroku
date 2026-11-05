//! A protocol mapper copying a user attribute into a claim: each use names the `attribute` and
//! the `claim`, and the installation's `prefix` starts every value.

kikkuroku_extension::bindings!(protocol_mapper);

use kikkuroku_extension::json::{self, setting};
use kikkuroku_extension::payload::Subject;
use kikkuroku_extension::types::Failure;
use plugin::{ExtensionPoint, Metadata};
use protocol_mapper::{Mapping, Token};
use serde::Deserialize;
use serde_json::{Map, Value, json};

const ATTRIBUTE: &str = "attribute";
const CLAIM: &str = "claim";

#[derive(Default, Deserialize)]
#[serde(default)]
struct Installation {
    prefix: String,
}

struct AttributeClaim;

impl plugin::Guest for AttributeClaim {
    fn describe() -> Metadata {
        Metadata {
            name: "attribute-claim".to_owned(),
            version: "1.0.0".to_owned(),
            points: vec![ExtensionPoint::ProtocolMapper],
            installation_schema: Some(
                json!({
                    "type": "object",
                    "properties": {"prefix": {"type": "string"}},
                    "additionalProperties": false
                })
                .to_string(),
            ),
            usage_schema: Some(
                json!({
                    "type": "object",
                    "properties": {
                        ATTRIBUTE: {"type": "string"},
                        CLAIM: {"type": "string"}
                    },
                    "required": [ATTRIBUTE, CLAIM],
                    "additionalProperties": false
                })
                .to_string(),
            ),
            hosts: Vec::new(),
        }
    }
}

impl protocol_mapper::Guest for AttributeClaim {
    fn map_claims(mapping: Mapping) -> Result<Token, Failure> {
        let installation: Installation = json::parse(&mapping.installation)?;
        let subject: Subject = json::parse(&mapping.subject)?;
        let (Some(attribute), Some(claim)) = (
            setting(&mapping.settings, ATTRIBUTE),
            setting(&mapping.settings, CLAIM),
        ) else {
            return Err(Failure::Invalid(
                "the mapper names no attribute or claim".to_owned(),
            ));
        };
        let Some(value) = subject.user.attribute(attribute) else {
            return Ok(mapping.token);
        };
        let claims: Map<String, Value> = json::object(&mapping.token.claims)?
            .into_iter()
            .chain([(
                claim.to_owned(),
                Value::String(format!("{}{value}", installation.prefix)),
            )])
            .collect();
        Ok(Token {
            claims: json::write(&claims)?,
            ..mapping.token
        })
    }
}

export!(AttributeClaim);
