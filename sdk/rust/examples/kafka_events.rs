//! An event sink producing the realm's events to Kafka through the Kafka REST API v2 (Strimzi
//! Kafka Bridge, Confluent REST Proxy, Redpanda's HTTP proxy) at the installation's `url`: one
//! record per event, the event document as its value, keyed `tenant/realm` so that a realm's
//! events keep their order in one partition.

kikkuroku_extension::bindings!(event_sink);

use event_sink::Delivery;
use kikkuroku_extension::http::{Request, send};
use kikkuroku_extension::json;
use kikkuroku_extension::payload::Event;
use kikkuroku_extension::types::Failure;
use plugin::{ExtensionPoint, Metadata};
use serde::Deserialize;
use serde_json::{Value, json};

const POST: &str = "POST";
const TOPICS: &str = "/topics/";
const TOPIC_SEPARATOR: &str = ".";
const KEY_SEPARATOR: &str = "/";
const CONTENT_TYPE: &str = "content-type";
const ACCEPT: &str = "accept";
const AUTHORIZATION: &str = "authorization";
/// Records whose keys and values are JSON.
const RECORDS: &str = "application/vnd.kafka.json.v2+json";
const ANSWER: &str = "application/vnd.kafka.v2+json";
const NOT_FOUND: u16 = 404;
const TOO_MANY_REQUESTS: u16 = 429;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Installation {
    url: String,
    topic: String,
    #[serde(default)]
    topic_per_tenant: bool,
    authorization: Option<String>,
}

/// What the REST API answers: the offset of each record, or why it was not written.
#[derive(Deserialize)]
struct Produced {
    #[serde(default)]
    offsets: Vec<Offset>,
}

/// Confluent and Redpanda name the reason `error`, the Strimzi bridge `message`.
#[derive(Deserialize)]
struct Offset {
    error_code: Option<i64>,
    error: Option<String>,
    message: Option<String>,
}

struct KafkaEvents;

impl plugin::Guest for KafkaEvents {
    fn describe() -> Metadata {
        Metadata {
            name: "kafka-events".to_owned(),
            version: "1.0.0".to_owned(),
            points: vec![ExtensionPoint::EventSink],
            installation_schema: Some(
                json!({
                    "type": "object",
                    "properties": {
                        "url": {
                            "description": "The Kafka REST API, e.g. https://kafka-bridge:8443",
                            "type": "string",
                            "pattern": "^https?://"
                        },
                        "topic": {"type": "string", "pattern": "^[A-Za-z0-9._-]{1,200}$"},
                        "topicPerTenant": {
                            "description": "Produce to `<topic>.<tenant id>`",
                            "type": "boolean"
                        },
                        "authorization": {
                            "description": "The Authorization header the API takes, e.g. `Basic …`",
                            "type": "string",
                            "writeOnly": true
                        }
                    },
                    "required": ["url", "topic"],
                    "additionalProperties": false
                })
                .to_string(),
            ),
            usage_schema: None,
            hosts: vec!["{url}".to_owned()],
        }
    }
}

impl event_sink::Guest for KafkaEvents {
    fn deliver(delivery: Delivery) -> Result<(), Failure> {
        let installation: Installation = json::parse(&delivery.installation)?;
        let event: Event = json::parse(&delivery.event)?;
        let document: Value = json::parse(&delivery.event)?;
        let topic = if installation.topic_per_tenant {
            [
                installation.topic.as_str(),
                TOPIC_SEPARATOR,
                &event.tenant_id,
            ]
            .concat()
        } else {
            installation.topic.clone()
        };
        let key = [event.tenant_id.as_str(), KEY_SEPARATOR, &event.realm_id].concat();
        let records = json!({"records": [{"key": key, "value": document}]});
        let headers = [(CONTENT_TYPE, RECORDS), (ACCEPT, ANSWER)]
            .into_iter()
            .map(|(name, value)| (name.to_owned(), value.to_owned()))
            .chain(
                installation
                    .authorization
                    .map(|authorization| (AUTHORIZATION.to_owned(), authorization)),
            )
            .collect();
        let response = send(&Request {
            method: POST.to_owned(),
            url: [installation.url.trim_end_matches('/'), TOPICS, &topic].concat(),
            headers,
            body: json::write(&records)?.into_bytes(),
        })?;
        match response.status {
            200..=299 => produced(&response.body),
            NOT_FOUND => Err(Failure::Refused(format!("Kafka has no topic {topic}"))),
            TOO_MANY_REQUESTS | 500..=599 => Err(Failure::Unavailable(format!(
                "the Kafka REST API answered {}",
                response.status
            ))),
            status => Err(Failure::Refused(format!(
                "the Kafka REST API answered {status}"
            ))),
        }
    }
}

/// Whether every record was written; one that was not may be on a later attempt.
fn produced(body: &[u8]) -> Result<(), Failure> {
    let produced: Produced = serde_json::from_slice(body)?;
    match produced
        .offsets
        .iter()
        .find(|offset| offset.error_code.is_some() || offset.error.is_some())
    {
        Some(failed) => Err(Failure::Unavailable(format!(
            "Kafka did not write the record: {}",
            failed
                .error
                .as_deref()
                .or(failed.message.as_deref())
                .unwrap_or("no reason given")
        ))),
        None => Ok(()),
    }
}

export!(KafkaEvents);
