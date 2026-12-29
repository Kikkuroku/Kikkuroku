use kc_authn::component::{StepCall, StepDecision};

use crate::bindings::authenticator::exports::kikkuroku::extension::authenticator::{
    Decision, Step,
};
use crate::bindings::authenticator::kikkuroku::extension::pages::Challenge;
use crate::pages::{context, locales, pairs, shown};
use crate::subject;

/// What the component reads of `call`.
pub(super) fn step(call: &StepCall<'_>, installation: &str) -> Step {
    Step {
        context: context(call.realm),
        installation: installation.to_owned(),
        settings: pairs(call.settings),
        client: call.client.as_str().to_owned(),
        user: call.user.map(subject::user),
        locales: locales(call.locales),
        state: pairs(call.state),
    }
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

#[cfg(test)]
mod tests {
    use kc_authn::component::{ComponentField, ComponentInput, ComponentPage};
    use kc_model::{
        ClientIdentifier, Locale, RealmId, StringMap, TenantContext, TenantId, User, UserId,
    };
    use serde_json::Value;

    use super::*;
    use crate::bindings::authenticator::kikkuroku::extension::pages::{Field, Input, Page};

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
            kc_model::Timestamp::now(),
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
