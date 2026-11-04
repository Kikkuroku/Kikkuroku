//! A component whose declared extension points do not match its exports: it exports a protocol
//! mapper but declares an event sink.

wit_bindgen::generate!({
    path: "../../../../../wit",
    world: "protocol-mapper-component",
});

use exports::kikkuroku::extension::plugin::{self, ExtensionPoint, Metadata};
use exports::kikkuroku::extension::protocol_mapper::{self, Failure, Mapping, Token};

struct Mismatched;

impl plugin::Guest for Mismatched {
    fn describe() -> Metadata {
        Metadata {
            name: "mismatched".to_owned(),
            version: "0.1.0".to_owned(),
            points: vec![ExtensionPoint::EventSink],
            installation_schema: None,
            usage_schema: None,
            hosts: Vec::new(),
        }
    }
}

impl protocol_mapper::Guest for Mismatched {
    fn map_claims(mapping: Mapping) -> Result<Token, Failure> {
        Ok(mapping.token)
    }
}

export!(Mismatched);
