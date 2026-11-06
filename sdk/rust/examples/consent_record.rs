//! A required action asking users to accept the current version of the terms, kept by a consent
//! service at the installation's `url`: it is due while the service holds an older consent of
//! the user, and records the new one once the user accepts.
//!
//! The service answers `GET {url}/consents/{user}` with `{"version"}` (or `404` before the
//! first consent) and takes `PUT {url}/consents/{user}` with `{"version"}`.

kikkuroku_extension::bindings!(required_action);

use kikkuroku_extension::http::{Request, Response, send};
use kikkuroku_extension::json;
use kikkuroku_extension::outbound::get;
use kikkuroku_extension::payload::User;
use kikkuroku_extension::types::Failure;
use pages::{Challenge, Field, Input, Page};
use plugin::{ExtensionPoint, Metadata};
use required_action::{Action, Decision};
use serde::{Deserialize, Serialize};
use serde_json::json;

const CONSENTS: &str = "consents";
const PATH_SEPARATOR: char = '/';
const AUTHORIZATION: &str = "authorization";
const BEARER: &str = "Bearer";
const CONTENT_TYPE: &str = "content-type";
const JSON: &str = "application/json";
const PUT: &str = "PUT";
const NOT_FOUND: u16 = 404;
const SUCCESS: std::ops::Range<u16> = 200..300;
/// The checkbox accepting the terms, and what a checked one submits.
const ACCEPT: &str = "accept";
const CHECKED: &str = "on";
const POLISH: &str = "pl";

#[derive(Deserialize)]
struct Installation {
    url: String,
    token: String,
    /// The version of the terms users accept now.
    version: String,
    /// What the page says about the terms, e.g. where to read them.
    notice: String,
}

impl Installation {
    fn consent(&self, user: &str) -> String {
        format!(
            "{}{PATH_SEPARATOR}{CONSENTS}{PATH_SEPARATOR}{user}",
            self.url.trim_end_matches(PATH_SEPARATOR)
        )
    }

    fn authorization(&self) -> String {
        format!("{BEARER} {}", self.token)
    }
}

#[derive(Serialize, Deserialize)]
struct Consent {
    version: String,
}

struct ConsentRecord;

impl plugin::Guest for ConsentRecord {
    fn describe() -> Metadata {
        Metadata {
            name: "consent-record".to_owned(),
            version: "1.0.0".to_owned(),
            points: vec![ExtensionPoint::RequiredAction],
            installation_schema: Some(
                json!({
                    "type": "object",
                    "properties": {
                        "url": {
                            "description": "The consent service, e.g. https://consents.example",
                            "type": "string",
                            "pattern": "^https?://"
                        },
                        "token": {"type": "string", "writeOnly": true},
                        "version": {"type": "string", "minLength": 1},
                        "notice": {"type": "string", "minLength": 1, "maxLength": 1024}
                    },
                    "required": ["url", "token", "version", "notice"],
                    "additionalProperties": false
                })
                .to_string(),
            ),
            usage_schema: None,
            hosts: vec!["{url}".to_owned()],
        }
    }
}

fn user(action: &Action) -> Result<User, Failure> {
    json::parse(&action.user)
}

fn failed(response: &Response) -> Failure {
    Failure::Unavailable(format!("the consent service answered {}", response.status))
}

/// The version of the terms the user accepted last, if any.
fn accepted(installation: &Installation, user: &User) -> Result<Option<String>, Failure> {
    let authorization = installation.authorization();
    let response = get(
        &installation.consent(&user.id),
        &[(AUTHORIZATION, &authorization)],
    )?;
    if response.status == NOT_FOUND {
        Ok(None)
    } else if SUCCESS.contains(&response.status) {
        let consent: Consent = serde_json::from_slice(&response.body)?;
        Ok(Some(consent.version))
    } else {
        Err(failed(&response))
    }
}

fn record(installation: &Installation, user: &User) -> Result<(), Failure> {
    let request = Request {
        method: PUT.to_owned(),
        url: installation.consent(&user.id),
        headers: vec![
            (AUTHORIZATION.to_owned(), installation.authorization()),
            (CONTENT_TYPE.to_owned(), JSON.to_owned()),
        ],
        body: serde_json::to_vec(&Consent {
            version: installation.version.clone(),
        })?,
    };
    let response = send(&request)?;
    if SUCCESS.contains(&response.status) {
        Ok(())
    } else {
        Err(failed(&response))
    }
}

/// The page asking to accept the terms, in the first locale it has texts in.
fn terms(action: &Action, installation: &Installation) -> Challenge {
    let polish = action
        .locales
        .first()
        .is_some_and(|locale| locale == POLISH);
    let (title, label, submit) = if polish {
        (
            "Zaktualizowany regulamin",
            "Akceptuję regulamin",
            "Kontynuuj",
        )
    } else {
        ("Updated terms", "I accept the terms", "Continue")
    };
    Challenge {
        page: Page {
            title: title.to_owned(),
            message: Some(installation.notice.clone()),
            error: false,
            fields: vec![Field {
                name: ACCEPT.to_owned(),
                label: label.to_owned(),
                input: Input::Checkbox,
                required: true,
                value: None,
            }],
            submit: submit.to_owned(),
        },
        state: Vec::new(),
    }
}

impl required_action::Guest for ConsentRecord {
    fn initiated_by_applications() -> bool {
        true
    }

    fn triggered(action: Action) -> Result<bool, Failure> {
        let installation: Installation = json::parse(&action.installation)?;
        let accepted = accepted(&installation, &user(&action)?)?;
        Ok(accepted.as_deref() != Some(installation.version.as_str()))
    }

    fn ask(action: Action) -> Result<Decision, Failure> {
        let installation: Installation = json::parse(&action.installation)?;
        Ok(Decision::Challenge(terms(&action, &installation)))
    }

    fn process(action: Action, form: Vec<(String, String)>) -> Result<Decision, Failure> {
        let installation: Installation = json::parse(&action.installation)?;
        if json::setting(&form, ACCEPT) != Some(CHECKED) {
            return Ok(Decision::Refused);
        }
        record(&installation, &user(&action)?)?;
        Ok(Decision::Completed)
    }
}

export!(ConsentRecord);
