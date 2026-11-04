//! A protocol mapper for the host's tests; its `behaviour` setting picks what it does.

use serde_json::{Map, Value, json};

wit_bindgen::generate!({
    path: "../../../../../wit",
    world: "protocol-mapper-component",
});

use exports::kikkuroku::extension::plugin::{self, Metadata};
use exports::kikkuroku::extension::protocol_mapper::{self, Failure, Mapping, Token};
use kikkuroku::extension::log::{Level, log};

struct TestMapper;

impl plugin::Guest for TestMapper {
    fn describe() -> Metadata {
        Metadata {
            name: "test-mapper".to_owned(),
            version: "0.1.0".to_owned(),
            installation_schema: Some(
                json!({
                    "type": "object",
                    "properties": {
                        "prefix": {"type": "string"},
                        "apiKey": {"type": "string", "writeOnly": true}
                    },
                    "required": ["prefix"],
                    "additionalProperties": false
                })
                .to_string(),
            ),
            usage_schema: Some(
                json!({
                    "type": "object",
                    "properties": {
                        "behaviour": {
                            "enum": ["claim", "loop", "allocate", "panic", "garbage", "fail"]
                        },
                        "claim": {"type": "string"}
                    },
                    "additionalProperties": false
                })
                .to_string(),
            ),
        }
    }
}

impl protocol_mapper::Guest for TestMapper {
    fn map_claims(mapping: Mapping) -> Result<Token, Failure> {
        let setting = |name: &str| {
            mapping
                .settings
                .iter()
                .find(|(key, _)| key == name)
                .map(|(_, value)| value.as_str())
        };
        match setting("behaviour").unwrap_or("claim") {
            "loop" => loop {
                std::hint::spin_loop();
            },
            "allocate" => {
                let mut held = Vec::new();
                loop {
                    held.push(vec![1_u8; 1 << 20]);
                    std::hint::black_box(&held);
                }
            }
            "panic" => panic!("the test mapper panics"),
            "garbage" => Ok(Token {
                claims: "not json".to_owned(),
                audiences: Vec::new(),
            }),
            "fail" => Err(Failure::Unavailable("the test mapper is down".to_owned())),
            _ => claim(&mapping, setting("claim").unwrap_or("team")),
        }
    }
}

fn claim(mapping: &Mapping, name: &str) -> Result<Token, Failure> {
    let parse = |text: &str| {
        serde_json::from_str::<Value>(text).map_err(|error| Failure::Invalid(error.to_string()))
    };
    let installation = parse(&mapping.installation)?;
    let subject = parse(&mapping.subject)?;
    let mut claims: Map<String, Value> = serde_json::from_str(&mapping.token.claims)
        .map_err(|error| Failure::Invalid(error.to_string()))?;
    let prefix = installation["prefix"].as_str().unwrap_or_default();
    let team = subject["user"]["attributes"]["team"][0]
        .as_str()
        .unwrap_or("none");
    claims.insert(name.to_owned(), Value::String(format!("{prefix}{team}")));
    if installation.get("apiKey").is_some() {
        claims.insert("keyed".to_owned(), Value::Bool(true));
    }
    log(
        Level::Info,
        &format!("mapped {} in {}", name, mapping.context.realm),
    );
    Ok(Token {
        claims: Value::Object(claims).to_string(),
        audiences: mapping
            .token
            .audiences
            .iter()
            .cloned()
            .chain(["test-audience".to_owned()])
            .collect(),
    })
}

export!(TestMapper);
