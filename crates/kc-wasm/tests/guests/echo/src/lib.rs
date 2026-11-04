//! A component for the host's fuzz targets: every extension point answers what its call carries,
//! so the fuzzer chooses the answers the host reads. It declares only addresses the server does
//! not reach, so none of its requests leaves the host.

wit_bindgen::generate!({
    inline: "
        package test:echo;

        world echo {
            include kikkuroku:extension/protocol-mapper-component@0.1.0;
            include kikkuroku:extension/idp-mapper-component@0.1.0;
            include kikkuroku:extension/profile-validator-component@0.1.0;
            include kikkuroku:extension/event-sink-component@0.1.0;
            include kikkuroku:extension/route-component@0.1.0;
        }
    ",
    path: "../../../../../wit",
    world: "test:echo/echo",
    generate_all,
});

use exports::kikkuroku::extension::event_sink::{self, Delivery};
use exports::kikkuroku::extension::idp_mapper::{self, Account, Mapping as IdentityMapping};
use exports::kikkuroku::extension::plugin::{self, ExtensionPoint, Metadata};
use exports::kikkuroku::extension::profile_validator::{self, ValueCheck, Violation};
use exports::kikkuroku::extension::protocol_mapper::{self, Failure, Mapping, Token};
use exports::kikkuroku::extension::route::{self, Request as RouteRequest, Response};
use kikkuroku::extension::http::{HttpError, Request, send};
use kikkuroku::extension::log::{Level, log};

const CLAIMS: &str = "claims";
const AUDIENCE: &str = "audience";
const USERNAME: &str = "username";
const EMAIL: &str = "email";
const LOG: &str = "log";
const OK: u16 = 200;

struct Echo;

impl plugin::Guest for Echo {
    fn describe() -> Metadata {
        Metadata {
            name: "echo".to_owned(),
            version: "0.1.0".to_owned(),
            installation_schema: None,
            usage_schema: Some("{}".to_owned()),
            hosts: vec![
                "10.0.0.1".to_owned(),
                "192.0.2.1".to_owned(),
                "::1".to_owned(),
                "64:ff9b::a00:1".to_owned(),
                "2002:a00:1::1".to_owned(),
            ],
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

fn setting<'a>(settings: &'a [(String, String)], name: &str) -> Option<&'a str> {
    settings
        .iter()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.as_str())
}

/// Writes the settings named `log` to the log.
fn logged(settings: &[(String, String)]) {
    settings
        .iter()
        .filter(|(key, _)| key == LOG)
        .for_each(|(_, line)| log(Level::Warn, line));
}

impl protocol_mapper::Guest for Echo {
    /// The claims of the setting `claims`, as written, and the audiences of every `audience`.
    fn map_claims(mapping: Mapping) -> Result<Token, Failure> {
        logged(&mapping.settings);
        Ok(Token {
            claims: setting(&mapping.settings, CLAIMS)
                .map_or(mapping.token.claims.clone(), str::to_owned),
            audiences: mapping
                .settings
                .iter()
                .filter(|(key, _)| key == AUDIENCE)
                .map(|(_, value)| value.clone())
                .collect(),
        })
    }
}

impl idp_mapper::Guest for Echo {
    /// The account with the username and e-mail address of the settings, and every other
    /// setting as an attribute.
    fn map_identity(mapping: IdentityMapping) -> Result<Account, Failure> {
        Ok(Account {
            username: setting(&mapping.settings, USERNAME).map(str::to_owned),
            email: setting(&mapping.settings, EMAIL).map(str::to_owned),
            attributes: mapping
                .settings
                .iter()
                .filter(|(key, _)| key != USERNAME && key != EMAIL)
                .map(|(key, value)| (key.clone(), vec![value.clone()]))
                .collect(),
            ..mapping.account
        })
    }
}

impl profile_validator::Guest for Echo {
    /// Refuses every value but the empty one, with the value as the message and the settings'
    /// values as parameters.
    fn check_value(check: ValueCheck) -> Result<Option<Violation>, Failure> {
        Ok((!check.value.is_empty()).then(|| Violation {
            message: check.value,
            parameters: check.settings.into_iter().map(|(_, value)| value).collect(),
        }))
    }
}

impl event_sink::Guest for Echo {
    /// Sends the event's first line, `METHOD URL`, with the event as the body.
    fn deliver(delivery: Delivery) -> Result<(), Failure> {
        let Some((method, url)) = delivery
            .event
            .lines()
            .next()
            .and_then(|line| line.split_once(' '))
        else {
            return Ok(());
        };
        send(&Request {
            method: method.to_owned(),
            url: url.to_owned(),
            headers: Vec::new(),
            body: delivery.event.clone().into_bytes(),
        })
        .map(|_| ())
        .map_err(|error| match error {
            HttpError::Refused(reason) => Failure::Refused(reason),
            HttpError::Unavailable(reason) => Failure::Unavailable(reason),
            HttpError::TooLarge => Failure::Invalid("too large".to_owned()),
        })
    }
}

impl route::Guest for Echo {
    /// Answers the request's headers and body, with the status its query names.
    fn handle(request: RouteRequest) -> Result<Response, Failure> {
        Ok(Response {
            status: request
                .query
                .and_then(|query| query.parse().ok())
                .unwrap_or(OK),
            headers: request.headers,
            body: request.body,
        })
    }
}

export!(Echo);
