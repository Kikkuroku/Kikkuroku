//! A protocol mapper, identity provider mapper, profile validator, event sink and routes for
//! the host's tests; its `behaviour` setting, or the route's path, picks what it does.

use serde_json::{Map, Value, json};

wit_bindgen::generate!({
    inline: "
        package test:mapper;

        world test-mapper {
            include kikkuroku:extension/protocol-mapper-component@0.1.0;
            include kikkuroku:extension/idp-mapper-component@0.1.0;
            include kikkuroku:extension/profile-validator-component@0.1.0;
            include kikkuroku:extension/event-sink-component@0.1.0;
            include kikkuroku:extension/route-component@0.1.0;
        }
    ",
    path: "../../../../../wit",
    world: "test:mapper/test-mapper",
    generate_all,
});

use exports::kikkuroku::extension::event_sink::{self, Delivery};
use exports::kikkuroku::extension::idp_mapper::{self, Account, Mapping as IdentityMapping};
use exports::kikkuroku::extension::plugin::{self, ExtensionPoint, Metadata};
use exports::kikkuroku::extension::profile_validator::{self, ValueCheck, Violation};
use exports::kikkuroku::extension::protocol_mapper::{self, Failure, Mapping, Token};
use exports::kikkuroku::extension::route::{
    self, Request as RouteRequest, Response as RouteResponse,
};
use kikkuroku::extension::http::{HttpError, Request, send};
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
                        "apiKey": {"type": "string", "writeOnly": true},
                        "url": {"type": "string"}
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
                            "enum": ["claim", "loop", "allocate", "panic", "garbage", "fail", "http"]
                        },
                        "claim": {"type": "string"},
                        "forbidden": {"type": "string"}
                    },
                    "additionalProperties": false
                })
                .to_string(),
            ),
            hosts: vec!["127.0.0.1".to_owned(), "*.example.com".to_owned()],
            points: vec![
                ExtensionPoint::ProtocolMapper,
                ExtensionPoint::IdpMapper,
                ExtensionPoint::ProfileValidator,
                ExtensionPoint::EventSink,
                ExtensionPoint::Route,
            ],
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
            "http" => match send(&Request {
                method: "GET".to_owned(),
                url: "https://api.example.com/".to_owned(),
                headers: Vec::new(),
                body: Vec::new(),
            }) {
                Err(HttpError::Refused(reason)) => Err(Failure::Refused(reason)),
                other => Err(Failure::Invalid(format!("unexpected: {other:?}"))),
            },
            _ => claim(&mapping, setting("claim").unwrap_or("team")),
        }
    }
}

impl idp_mapper::Guest for TestMapper {
    fn map_identity(mapping: IdentityMapping) -> Result<Account, Failure> {
        let behaviour = mapping
            .settings
            .iter()
            .find(|(key, _)| key == "behaviour")
            .map_or("claim", |(_, value)| value.as_str());
        match behaviour {
            "panic" => panic!("the test mapper panics"),
            "garbage" => Ok(Account {
                email: Some("not an e-mail address".to_owned()),
                ..mapping.account
            }),
            "fail" => Err(Failure::Unavailable("the test mapper is down".to_owned())),
            _ => team(mapping),
        }
    }
}

impl profile_validator::Guest for TestMapper {
    /// Refuses values containing the word of the `forbidden` setting.
    fn check_value(check: ValueCheck) -> Result<Option<Violation>, Failure> {
        let setting = |name: &str| {
            check
                .settings
                .iter()
                .find(|(key, _)| key == name)
                .map(|(_, value)| value.clone())
        };
        match setting("behaviour").as_deref() {
            Some("panic") => panic!("the test validator panics"),
            Some("fail") => Err(Failure::Unavailable("the test validator is down".to_owned())),
            _ => {
                let forbidden = setting("forbidden").unwrap_or_else(|| "forbidden".to_owned());
                Ok(check.value.contains(&forbidden).then(|| Violation {
                    message: "error-forbidden-word".to_owned(),
                    parameters: vec![forbidden],
                }))
            }
        }
    }
}

impl event_sink::Guest for TestMapper {
    /// Posts the event to the installation's `url`; without one, takes it and sends nothing.
    fn deliver(delivery: Delivery) -> Result<(), Failure> {
        let installation = parse(&delivery.installation)?;
        let Some(url) = installation["url"].as_str() else {
            log(Level::Info, "took an event");
            return Ok(());
        };
        let response = send(&Request {
            method: "POST".to_owned(),
            url: url.to_owned(),
            headers: vec![("content-type".to_owned(), "application/json".to_owned())],
            body: delivery.event.into_bytes(),
        })
        .map_err(|error| match error {
            HttpError::Refused(reason) => Failure::Refused(reason),
            HttpError::Unavailable(reason) => Failure::Unavailable(reason),
            HttpError::TooLarge => Failure::Invalid("the answer is too large".to_owned()),
        })?;
        match response.status {
            200..300 => Ok(()),
            500.. | 429 => Err(Failure::Unavailable(format!("answered {}", response.status))),
            status => Err(Failure::Refused(format!("answered {status}"))),
        }
    }
}

impl route::Guest for TestMapper {
    fn handle(request: RouteRequest) -> Result<RouteResponse, Failure> {
        let installation = parse(&request.installation)?;
        match request.path.as_str() {
            "/hello" => {
                let subject = request.subject.as_deref().map(parse).transpose()?;
                Ok(json_response(
                    200,
                    &json!({
                        "prefix": installation["prefix"],
                        "realm": request.context.realm,
                        "user": subject.map(|subject| subject["username"].clone()),
                        "query": request.query,
                    }),
                ))
            }
            "/echo" => Ok(json_response(
                201,
                &json!({
                    "method": request.method,
                    "body": String::from_utf8_lossy(&request.body),
                    "headers": request
                        .headers
                        .iter()
                        .map(|(name, _)| name.as_str())
                        .collect::<Vec<_>>(),
                }),
            )),
            "/cookie" => Ok(RouteResponse {
                status: 200,
                headers: vec![
                    ("set-cookie".to_owned(), "KC_SESSION=taken; Path=/".to_owned()),
                    ("content-security-policy".to_owned(), "default-src *".to_owned()),
                    ("x-component".to_owned(), "kept".to_owned()),
                    ("x-accel-redirect".to_owned(), "/internal".to_owned()),
                    ("content-type".to_owned(), "text/html".to_owned()),
                ],
                body: b"<script>document.cookie</script>".to_vec(),
            }),
            "/http" => {
                let url = installation["url"].as_str().unwrap_or("https://api.example.com/");
                let sent = send(&Request {
                    method: "GET".to_owned(),
                    url: url.to_owned(),
                    headers: Vec::new(),
                    body: Vec::new(),
                });
                Ok(json_response(
                    200,
                    &json!({"sent": format!("{sent:?}")}),
                ))
            }
            "/big" => Ok(RouteResponse {
                status: 200,
                headers: Vec::new(),
                body: vec![b'x'; 2 << 20],
            }),
            "/status" => Ok(RouteResponse {
                status: 42,
                headers: Vec::new(),
                body: Vec::new(),
            }),
            "/fail" => Err(Failure::Unavailable("the route is down".to_owned())),
            "/panic" => panic!("the route panics"),
            _ => Ok(json_response(404, &json!({"error": "no such route"}))),
        }
    }
}

fn json_response(status: u16, body: &Value) -> RouteResponse {
    RouteResponse {
        status,
        headers: vec![("content-type".to_owned(), "application/json".to_owned())],
        body: body.to_string().into_bytes(),
    }
}

fn parse(text: &str) -> Result<Value, Failure> {
    serde_json::from_str(text).map_err(|error| Failure::Invalid(error.to_string()))
}

/// The account with the attribute `team`: the installation's prefix and the provider's `team`
/// claim; the username in lower case.
fn team(mapping: IdentityMapping) -> Result<Account, Failure> {
    let installation = parse(&mapping.installation)?;
    let identity = parse(&mapping.identity)?;
    let prefix = installation["prefix"].as_str().unwrap_or_default();
    let team = identity["claims"]["team"].as_str().unwrap_or("none");
    let attributes = mapping
        .account
        .attributes
        .into_iter()
        .filter(|(name, _)| name != "team")
        .chain([("team".to_owned(), vec![format!("{prefix}{team}")])])
        .collect();
    Ok(Account {
        username: mapping.account.username.map(|name| name.to_lowercase()),
        attributes,
        ..mapping.account
    })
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
