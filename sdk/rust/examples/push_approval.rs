//! A login step the user approves on their phone, through an approval service at the
//! installation's `url`: it asks the service to send the user a request, shows a page while the
//! user answers it, and lets the user through once the service says it was approved.
//!
//! The service takes `POST {url}/approvals` with `{"user", "username", "client"}` and answers
//! `{"id"}`; `GET {url}/approvals/{id}` answers `{"status": "pending" | "approved" | "denied"}`.

kikkuroku_extension::bindings!(authenticator);

use authenticator::{Decision, Step};
use kikkuroku_extension::http::Response;
use kikkuroku_extension::json;
use kikkuroku_extension::outbound::{get, post_json};
use kikkuroku_extension::payload::User;
use kikkuroku_extension::types::Failure;
use pages::{Challenge, Page};
use plugin::{ExtensionPoint, Metadata};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::json;

const APPROVALS: &str = "approvals";
const PATH_SEPARATOR: char = '/';
const AUTHORIZATION: &str = "authorization";
const BEARER: &str = "Bearer";
/// The state entry holding the id of the approval the user was asked for.
const APPROVAL: &str = "approval";
const SUCCESS: std::ops::Range<u16> = 200..300;
const POLISH: &str = "pl";

#[derive(Deserialize)]
struct Installation {
    url: String,
    token: String,
}

impl Installation {
    fn approvals(&self) -> String {
        format!(
            "{}{PATH_SEPARATOR}{APPROVALS}",
            self.url.trim_end_matches(PATH_SEPARATOR)
        )
    }

    fn authorization(&self) -> String {
        format!("{BEARER} {}", self.token)
    }
}

#[derive(Serialize)]
struct Asked<'a> {
    user: &'a str,
    username: &'a str,
    client: &'a str,
}

#[derive(Deserialize)]
struct Created {
    id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum Status {
    Pending,
    Approved,
    Denied,
}

#[derive(Deserialize)]
struct Approval {
    status: Status,
}

struct PushApproval;

impl plugin::Guest for PushApproval {
    fn describe() -> Metadata {
        Metadata {
            name: "push-approval".to_owned(),
            version: "1.0.0".to_owned(),
            points: vec![ExtensionPoint::Authenticator],
            installation_schema: Some(
                json!({
                    "type": "object",
                    "properties": {
                        "url": {
                            "description": "The approval service, e.g. https://approvals.example",
                            "type": "string",
                            "pattern": "^https?://"
                        },
                        "token": {
                            "description": "The bearer token the service takes",
                            "type": "string",
                            "writeOnly": true
                        }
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

/// `response`'s body as `T`, when the service answered with success.
fn answered<T: DeserializeOwned>(response: &Response) -> Result<T, Failure> {
    if SUCCESS.contains(&response.status) {
        Ok(serde_json::from_slice(&response.body)?)
    } else {
        Err(Failure::Unavailable(format!(
            "the approval service answered {}",
            response.status
        )))
    }
}

/// The page waiting for the user's approval, in the first locale it has texts in.
fn waiting(step: &Step, approval: String, pending: bool) -> Challenge {
    let polish = step.locales.first().is_some_and(|locale| locale == POLISH);
    let (title, asked, not_yet, submit) = if polish {
        (
            "Zatwierdź logowanie",
            "Wysłaliśmy prośbę na Twój telefon. Zatwierdź ją i kontynuuj.",
            "Logowanie nie jest jeszcze zatwierdzone.",
            "Kontynuuj",
        )
    } else {
        (
            "Approve the login",
            "We sent a request to your phone. Approve it, then continue.",
            "The login is not approved yet.",
            "Continue",
        )
    };
    Challenge {
        page: Page {
            title: title.to_owned(),
            message: Some(if pending { not_yet } else { asked }.to_owned()),
            error: pending,
            fields: Vec::new(),
            submit: submit.to_owned(),
        },
        state: vec![(APPROVAL.to_owned(), approval)],
    }
}

/// Ids name a path segment of the service's URLs.
fn checked(id: String) -> Result<String, Failure> {
    let plain = !id.is_empty()
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_');
    if plain {
        Ok(id)
    } else {
        Err(Failure::Invalid(
            "the approval service answered an id that is not plain".to_owned(),
        ))
    }
}

impl authenticator::Guest for PushApproval {
    fn requires_user() -> bool {
        true
    }

    fn authenticate(step: Step) -> Result<Decision, Failure> {
        let installation: Installation = json::parse(&step.installation)?;
        let user: User = step
            .user
            .as_deref()
            .map(json::parse)
            .transpose()?
            .ok_or_else(|| Failure::Invalid("no user to ask".to_owned()))?;
        let asked = Asked {
            user: &user.id,
            username: &user.username,
            client: &step.client,
        };
        let authorization = installation.authorization();
        let response = post_json(
            &installation.approvals(),
            &[(AUTHORIZATION, &authorization)],
            &asked,
        )?;
        let created: Created = answered(&response)?;
        Ok(Decision::Challenge(waiting(
            &step,
            checked(created.id)?,
            false,
        )))
    }

    fn action(step: Step, _form: Vec<(String, String)>) -> Result<Decision, Failure> {
        let installation: Installation = json::parse(&step.installation)?;
        let id = json::setting(&step.state, APPROVAL)
            .ok_or_else(|| Failure::Invalid("no approval was asked for".to_owned()))?
            .to_owned();
        let authorization = installation.authorization();
        let url = format!("{}{PATH_SEPARATOR}{id}", installation.approvals());
        let approval: Approval = answered(&get(&url, &[(AUTHORIZATION, &authorization)])?)?;
        Ok(match approval.status {
            Status::Approved => Decision::Success,
            Status::Pending => Decision::Challenge(waiting(&step, id, true)),
            Status::Denied => Decision::Denied,
        })
    }
}

export!(PushApproval);
