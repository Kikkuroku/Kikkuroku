use kc_authn::component::{ComponentField, ComponentInput, ComponentPage, StepCall, StepDecision};
use kc_model::StringMap;

use crate::bindings::authenticator::exports::kikkuroku::extension::authenticator::{
    Challenge, Decision, Field, Input, Page, Step,
};
use crate::bindings::plugin::kikkuroku::extension::types::CallContext;
use crate::subject;

/// What the component reads of `call`.
pub(super) fn step(call: &StepCall<'_>, installation: &str) -> Step {
    Step {
        context: CallContext {
            tenant: call.realm.tenant_id().to_string(),
            realm: call.realm.realm_id().to_string(),
        },
        installation: installation.to_owned(),
        settings: pairs(call.settings),
        client: call.client.as_str().to_owned(),
        user: call.user.map(subject::user),
        locales: call
            .locales
            .iter()
            .map(|locale| locale.as_str().to_owned())
            .collect(),
        state: pairs(call.state),
    }
}

fn pairs(map: &StringMap) -> Vec<(String, String)> {
    map.iter()
        .map(|(key, value)| (key.clone(), value.clone()))
        .collect()
}

pub(super) fn decision(decision: Decision) -> StepDecision {
    match decision {
        Decision::Success => StepDecision::Success,
        Decision::Identified(username) => StepDecision::Identified(username),
        Decision::Challenge(Challenge { page, state }) => StepDecision::Challenge {
            page: shown(page),
            state: state.into_iter().collect(),
        },
        Decision::Attempted => StepDecision::Attempted,
        Decision::Failed(Challenge { page, state }) => StepDecision::Failed {
            page: shown(page),
            state: state.into_iter().collect(),
        },
        Decision::Denied => StepDecision::Denied,
    }
}

fn shown(page: Page) -> ComponentPage {
    ComponentPage {
        title: page.title,
        message: page.message,
        error: page.error,
        fields: page.fields.into_iter().map(field).collect(),
        submit: page.submit,
    }
}

fn field(field: Field) -> ComponentField {
    ComponentField {
        name: field.name,
        label: field.label,
        input: match field.input {
            Input::Text => ComponentInput::Text,
            Input::Password => ComponentInput::Password,
            Input::Code => ComponentInput::Code,
            Input::Email => ComponentInput::Email,
            Input::Number => ComponentInput::Number,
            Input::Checkbox => ComponentInput::Checkbox,
            Input::Select(options) => ComponentInput::Select(options),
        },
        required: field.required,
        value: field.value,
    }
}

#[cfg(test)]
mod tests {
    use kc_model::{ClientIdentifier, Locale, RealmId, TenantContext, TenantId, User, UserId};
    use serde_json::Value;

    use super::*;

    fn page() -> Page {
        Page {
            title: "Confirm".to_owned(),
            message: Some("Wrong code".to_owned()),
            error: true,
            fields: vec![Field {
                name: "channel".to_owned(),
                label: "Channel".to_owned(),
                input: Input::Select(vec![("sms".to_owned(), "Text".to_owned())]),
                required: true,
                value: None,
            }],
            submit: "Check".to_owned(),
        }
    }

    #[test]
    fn failed_answers_keep_their_page_and_state() {
        let state = vec![("sent".to_owned(), "1".to_owned())];
        let decided = decision(Decision::Failed(Challenge {
            page: page(),
            state: state.clone(),
        }));
        let expected = StepDecision::Failed {
            page: ComponentPage {
                title: "Confirm".to_owned(),
                message: Some("Wrong code".to_owned()),
                error: true,
                fields: vec![ComponentField {
                    name: "channel".to_owned(),
                    label: "Channel".to_owned(),
                    input: ComponentInput::Select(vec![("sms".to_owned(), "Text".to_owned())]),
                    required: true,
                    value: None,
                }],
                submit: "Check".to_owned(),
            },
            state: state.into_iter().collect(),
        };
        assert_eq!(decided, expected);
    }

    #[test]
    fn steps_carry_the_user_without_credentials() {
        let realm = TenantContext::new(TenantId::generate()).realm(RealmId::generate());
        let user = User::new(
            UserId::generate(),
            realm,
            "alice".parse().unwrap(),
            chrono::Utc::now(),
        );
        let client: ClientIdentifier = "app".parse().unwrap();
        let locales = [Locale::parse("pl").unwrap()];
        let settings = StringMap::from([("channel".to_owned(), "sms".to_owned())]);
        let state = StringMap::new();
        let call = StepCall {
            realm,
            settings: &settings,
            client: &client,
            user: Some(&user),
            locales: &locales,
            state: &state,
        };
        let step = step(&call, "{}");
        let user: Value = serde_json::from_str(step.user.as_deref().unwrap()).unwrap();
        assert_eq!(user["username"], "alice");
        assert!(user.get("credentials").is_none());
        assert_eq!(step.locales, ["pl"]);
        assert_eq!(step.client, "app");
        assert_eq!(step.settings, [("channel".to_owned(), "sms".to_owned())]);
    }
}
