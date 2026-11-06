//! A flow step for the host's tests: it asks the identified user for the answer its `answer`
//! setting names, three tries at most, in English or Polish. Its `mode` setting makes it skip
//! the step, deny the user or fail; it fails when a form carries the page's form token, which
//! the server keeps from steps.

use serde_json::Value;

wit_bindgen::generate!({
    inline: "
        package test:authenticator;

        world test-authenticator {
            include kikkuroku:extension/authenticator-component@0.1.0;
        }
    ",
    path: "../../../../../wit",
    world: "test:authenticator/test-authenticator",
    generate_all,
});

use exports::kikkuroku::extension::authenticator::{
    self, Challenge, Decision, Field, Input, Page, Step,
};
use exports::kikkuroku::extension::plugin::{self, ExtensionPoint, Metadata};
use kikkuroku::extension::log::{Level, log};
use kikkuroku::extension::types::Failure;

const ANSWER: &str = "answer";
const MODE: &str = "mode";
const SKIP: &str = "skip";
const DENY: &str = "deny";
const FAIL: &str = "fail";
/// State: how many wrong answers were given, and to whom the page was shown.
const TRIES: &str = "tries";
const ASKED: &str = "asked";
const MAX_TRIES: u32 = 3;
const POLISH: &str = "pl";
const FORM_TOKEN: &str = "form_token";

struct TestAuthenticator;

impl plugin::Guest for TestAuthenticator {
    fn describe() -> Metadata {
        Metadata {
            name: "test-authenticator".to_owned(),
            version: "0.1.0".to_owned(),
            installation_schema: None,
            usage_schema: Some(
                r#"{"type": "object",
                    "properties": {
                        "answer": {"type": "string", "minLength": 1},
                        "mode": {"enum": ["ask", "skip", "deny", "fail"]}
                    },
                    "required": ["answer"],
                    "additionalProperties": false}"#
                    .to_owned(),
            ),
            hosts: Vec::new(),
            points: vec![ExtensionPoint::Authenticator],
        }
    }
}

fn find<'a>(pairs: &'a [(String, String)], name: &str) -> Option<&'a str> {
    pairs
        .iter()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.as_str())
}

fn user_id(step: &Step) -> Result<String, Failure> {
    let user: Value = step
        .user
        .as_deref()
        .map(serde_json::from_str)
        .transpose()
        .map_err(|error| Failure::Invalid(error.to_string()))?
        .ok_or_else(|| Failure::Invalid("no user".to_owned()))?;
    user.get("id")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| Failure::Invalid("a user without an id".to_owned()))
}

fn polish(step: &Step) -> bool {
    step.locales.first().is_some_and(|locale| locale == POLISH)
}

fn page(step: &Step, wrong: bool) -> Page {
    let (title, message, submit) = if polish(step) {
        ("Potwierdź, że to ty", "Zła odpowiedź", "Potwierdź")
    } else {
        ("Confirm it is you", "Wrong answer", "Confirm")
    };
    Page {
        title: title.to_owned(),
        message: wrong.then(|| message.to_owned()),
        error: wrong,
        fields: vec![Field {
            name: ANSWER.to_owned(),
            label: "Answer".to_owned(),
            input: Input::Code,
            required: true,
            value: None,
        }],
        submit: submit.to_owned(),
    }
}

fn challenge(step: &Step, user: String, tries: u32, wrong: bool) -> Challenge {
    Challenge {
        page: page(step, wrong),
        state: vec![
            (TRIES.to_owned(), tries.to_string()),
            (ASKED.to_owned(), user),
        ],
    }
}

impl authenticator::Guest for TestAuthenticator {
    fn requires_user() -> bool {
        true
    }

    fn authenticate(step: Step) -> Result<Decision, Failure> {
        match find(&step.settings, MODE) {
            Some(SKIP) => Ok(Decision::Attempted),
            Some(DENY) => Ok(Decision::Denied),
            Some(FAIL) => Err(Failure::Unavailable("the answers are gone".to_owned())),
            _ => {
                let user = user_id(&step)?;
                Ok(Decision::Challenge(challenge(&step, user, 0, false)))
            }
        }
    }

    fn action(step: Step, form: Vec<(String, String)>) -> Result<Decision, Failure> {
        if find(&form, FORM_TOKEN).is_some() {
            return Err(Failure::Invalid(
                "the form token reached the step".to_owned(),
            ));
        }
        let user = user_id(&step)?;
        if find(&step.state, ASKED) != Some(user.as_str()) {
            return Err(Failure::Invalid("the state was lost".to_owned()));
        }
        log(Level::Info, "checked an answer");
        if find(&form, ANSWER).is_some() && find(&form, ANSWER) == find(&step.settings, ANSWER) {
            return Ok(Decision::Success);
        }
        let tries = find(&step.state, TRIES)
            .and_then(|tries| tries.parse::<u32>().ok())
            .unwrap_or_default()
            .saturating_add(1);
        Ok(if tries >= MAX_TRIES {
            Decision::Denied
        } else {
            Decision::Failed(challenge(&step, user, tries, true))
        })
    }
}

export!(TestAuthenticator);
