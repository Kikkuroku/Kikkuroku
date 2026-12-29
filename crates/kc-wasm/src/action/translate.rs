use kc_authn::component::{ActionCall, ActionDecision};

use crate::bindings::authenticator::kikkuroku::extension::pages::Challenge;
use crate::bindings::required_action::exports::kikkuroku::extension::required_action::{
    Action, Decision,
};
use crate::pages::{context, locales, pairs, shown};
use crate::subject;

/// What the component reads of `call`.
pub(super) fn action(call: &ActionCall<'_>, installation: &str) -> Action {
    Action {
        context: context(call.realm),
        installation: installation.to_owned(),
        settings: pairs(call.settings),
        client: call.client.as_str().to_owned(),
        user: subject::user(call.user),
        locales: locales(call.locales),
        state: pairs(call.state),
        parameter: call.parameter.map(str::to_owned),
    }
}

pub(super) fn decision(decision: Decision) -> ActionDecision {
    match decision {
        Decision::Completed => ActionDecision::Completed,
        Decision::Challenge(Challenge { page, state }) => ActionDecision::Challenge {
            page: shown(page),
            state: state.into_iter().collect(),
        },
        Decision::Skipped => ActionDecision::Skipped,
        Decision::Refused => ActionDecision::Refused,
    }
}

#[cfg(test)]
mod tests {
    use kc_authn::component::ComponentPage;
    use kc_model::{ClientIdentifier, RealmId, StringMap, TenantContext, TenantId, User, UserId};
    use serde_json::Value;

    use super::*;
    use crate::bindings::authenticator::kikkuroku::extension::pages::Page;

    #[test]
    fn challenges_keep_their_page_and_state() {
        let page = Page {
            title: "Updated terms".to_owned(),
            message: None,
            error: false,
            fields: Vec::new(),
            submit: "Accept".to_owned(),
        };
        let state = vec![("version".to_owned(), "3".to_owned())];
        let decided = decision(Decision::Challenge(Challenge {
            page,
            state: state.clone(),
        }));
        let expected = ActionDecision::Challenge {
            page: ComponentPage {
                title: "Updated terms".to_owned(),
                message: None,
                error: false,
                fields: Vec::new(),
                submit: "Accept".to_owned(),
            },
            state: state.into_iter().collect(),
        };
        assert_eq!(decided, expected);
        assert_eq!(decision(Decision::Refused), ActionDecision::Refused);
    }

    #[test]
    fn actions_carry_the_user_and_the_application_s_parameter() {
        let realm = TenantContext::new(TenantId::generate()).realm(RealmId::generate());
        let user = User::new(
            UserId::generate(),
            realm,
            "jane".parse().unwrap(),
            kc_model::Timestamp::now(),
        );
        let client: ClientIdentifier = "app".parse().unwrap();
        let empty = StringMap::new();
        let call = ActionCall {
            realm,
            settings: &empty,
            client: &client,
            user: &user,
            locales: &[],
            state: &empty,
            parameter: Some("v3"),
        };
        let action = action(&call, "{}");
        let read: Value = serde_json::from_str(&action.user).unwrap();
        assert_eq!(read["username"], "jane");
        assert_eq!(action.parameter.as_deref(), Some("v3"));
        assert_eq!(action.context.realm, realm.realm_id().to_string());
    }
}
