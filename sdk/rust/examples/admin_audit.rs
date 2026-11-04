//! An event sink sending the realm's admin events to the audit service at the installation's
//! `url`, with its secret `token` as bearer; login events are not sent.

kikkuroku_extension::bindings!(event_sink);

use event_sink::Delivery;
use kikkuroku_extension::json;
use kikkuroku_extension::outbound;
use kikkuroku_extension::payload::{Event, EventKind};
use kikkuroku_extension::types::Failure;
use plugin::{ExtensionPoint, Metadata};
use serde::Deserialize;
use serde_json::json;

const AUTHORIZATION: &str = "authorization";
const BEARER: &str = "Bearer ";
const TOO_MANY_REQUESTS: u16 = 429;

#[derive(Deserialize)]
struct Installation {
    url: String,
    token: String,
}

struct AdminAudit;

impl plugin::Guest for AdminAudit {
    fn describe() -> Metadata {
        Metadata {
            name: "admin-audit".to_owned(),
            version: "1.0.0".to_owned(),
            points: vec![ExtensionPoint::EventSink],
            installation_schema: Some(
                json!({
                    "type": "object",
                    "properties": {
                        "url": {"type": "string", "pattern": "^https://"},
                        "token": {"type": "string", "writeOnly": true}
                    },
                    "required": ["url", "token"],
                    "additionalProperties": false
                })
                .to_string(),
            ),
            usage_schema: None,
            hosts: vec!["{url}".to_owned()],
        }
    }
}

impl event_sink::Guest for AdminAudit {
    fn deliver(delivery: Delivery) -> Result<(), Failure> {
        let event: Event = json::parse(&delivery.event)?;
        if event.kind != EventKind::Admin {
            return Ok(());
        }
        let installation: Installation = json::parse(&delivery.installation)?;
        let bearer = [BEARER, &installation.token].concat();
        let response = outbound::post_json(&installation.url, &[(AUTHORIZATION, &bearer)], &event)?;
        match response.status {
            200..=299 => Ok(()),
            TOO_MANY_REQUESTS | 500..=599 => Err(Failure::Unavailable(format!(
                "the audit service answered {}",
                response.status
            ))),
            status => Err(Failure::Refused(format!(
                "the audit service answered {status}"
            ))),
        }
    }
}

export!(AdminAudit);
