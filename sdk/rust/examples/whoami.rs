//! A route answering `GET …/ext/whoami/` with who calls: the user and client of the request's
//! access token.

kikkuroku_extension::bindings!(route);

use kikkuroku_extension::json;
use kikkuroku_extension::payload::Caller;
use kikkuroku_extension::types::Failure;
use plugin::{ExtensionPoint, Metadata};
use route::{Request, Response};
use serde_json::{Value, json};

const ROOT: &str = "/";
const GET: &str = "GET";
const CONTENT_TYPE: &str = "content-type";
const JSON: &str = "application/json";
const OK: u16 = 200;
const UNAUTHORIZED: u16 = 401;
const NOT_FOUND: u16 = 404;
const METHOD_NOT_ALLOWED: u16 = 405;

struct Whoami;

impl plugin::Guest for Whoami {
    fn describe() -> Metadata {
        Metadata {
            name: "whoami".to_owned(),
            version: "1.0.0".to_owned(),
            points: vec![ExtensionPoint::Route],
            installation_schema: None,
            usage_schema: None,
            hosts: Vec::new(),
        }
    }
}

impl route::Guest for Whoami {
    fn handle(request: Request) -> Result<Response, Failure> {
        if request.path != ROOT {
            return answer(NOT_FOUND, &json!({"error": "not_found"}));
        }
        if request.method != GET {
            return answer(METHOD_NOT_ALLOWED, &json!({"error": "method_not_allowed"}));
        }
        let Some(subject) = request.subject else {
            return answer(UNAUTHORIZED, &json!({"error": "unauthorized"}));
        };
        let caller: Caller = json::parse(&subject)?;
        answer(
            OK,
            &json!({
                "username": caller.username,
                "clientId": caller.client_id,
                "realm": request.context.realm,
            }),
        )
    }
}

fn answer(status: u16, body: &Value) -> Result<Response, Failure> {
    Ok(Response {
        status,
        headers: vec![(CONTENT_TYPE.to_owned(), JSON.to_owned())],
        body: json::write(body)?.into_bytes(),
    })
}

export!(Whoami);
