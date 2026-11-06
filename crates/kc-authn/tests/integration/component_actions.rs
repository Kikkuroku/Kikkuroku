use std::sync::Arc;

use async_trait::async_trait;
use kc_authn::component::{
    ActionCall, ActionComponent, ActionDecision, ComponentError, ComponentField, ComponentInput,
    ComponentPage, RealmActions,
};
use kc_authn::{ActionsResult, AuthResult, Failure, Form, Page, RequiredActions};
use kc_model::{
    Alias, AuthenticationSession, ProviderId, RealmContext, RequiredAction, RequiredActionId,
    StringMap, User,
};
use kc_storage::{Store, TenantTransaction};

use crate::common::{Fixture, provider};

const NOTICE: &str = "acme-notice";
const ANSWER: &str = "answer";
const RIGHT: &str = "42";
const MODE: &str = "mode";
const TRIGGER: &str = "trigger";
const SKIP: &str = "skip";
/// What the notice keeps between its pages: the id of the user it asked.
const ASKED: &str = "asked";

/// Asks for the answer; `mode` makes it due unasked or skip wrong answers.
struct Notice;

fn page() -> ComponentPage {
    ComponentPage {
        title: "Notice".to_owned(),
        message: None,
        error: false,
        fields: vec![ComponentField {
            name: ANSWER.to_owned(),
            label: "Answer".to_owned(),
            input: ComponentInput::Code,
            required: true,
            value: None,
        }],
        submit: "Confirm".to_owned(),
    }
}

#[async_trait]
impl ActionComponent for Notice {
    fn initiated_by_applications(&self) -> bool {
        true
    }

    fn check_settings(&self, _: &StringMap) -> Result<(), ComponentError> {
        Ok(())
    }

    async fn triggered(&self, call: ActionCall<'_>) -> Result<bool, ComponentError> {
        Ok(call.settings.get(MODE).map(String::as_str) == Some(TRIGGER))
    }

    async fn challenge(&self, call: ActionCall<'_>) -> Result<ActionDecision, ComponentError> {
        Ok(ActionDecision::Challenge {
            page: page(),
            state: StringMap::from([(ASKED.to_owned(), call.user.id.to_string())]),
        })
    }

    async fn process(
        &self,
        call: ActionCall<'_>,
        form: &[(String, String)],
    ) -> Result<ActionDecision, ComponentError> {
        if call.state.get(ASKED) != Some(&call.user.id.to_string()) {
            return Err(ComponentError::new("the state was lost"));
        }
        let right = form
            .iter()
            .any(|(name, value)| name == ANSWER && value == RIGHT);
        Ok(match call.settings.get(MODE).map(String::as_str) {
            _ if right => ActionDecision::Completed,
            Some(SKIP) => ActionDecision::Skipped,
            _ => ActionDecision::Refused,
        })
    }
}

/// A realm that installed the notice under every name.
struct Installed;

#[async_trait]
impl RealmActions for Installed {
    async fn action(
        &self,
        _: &dyn TenantTransaction,
        _: RealmContext,
        _: &ProviderId,
    ) -> AuthResult<Option<Arc<dyn ActionComponent>>> {
        Ok(Some(Arc::new(Notice)))
    }
}

fn answer(value: &str) -> Form {
    Form::new([(ANSWER.to_owned(), value.to_owned())])
}

/// The realm's action [`NOTICE`] with `config`, run by `actions`, and a user it is assigned to
/// unless `mode` makes it due unasked.
async fn notice(f: Fixture, actions: RequiredActions, config: &[(&str, &str)]) -> (Fixture, User) {
    let f = Fixture { actions, ..f };
    let tx = f.store.begin(f.tenant.context()).await.unwrap();
    let config: StringMap = config
        .iter()
        .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
        .collect();
    let assigned = config.get(MODE).map(String::as_str) != Some(TRIGGER);
    tx.required_actions()
        .create(RequiredAction {
            config,
            ..RequiredAction::new(
                RequiredActionId::generate(),
                f.realm.context(),
                Alias::parse(NOTICE).unwrap(),
                "Notice",
                provider(NOTICE),
            )
        })
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let user = f.user(false).await;
    let user = User {
        required_actions: [Alias::parse(NOTICE).unwrap()]
            .into_iter()
            .filter(|_| assigned)
            .collect(),
        ..user
    };
    let user = f.save(user).await;
    (f, user)
}

fn operator_s() -> RequiredActions {
    RequiredActions::built_in().with_components([(
        provider(NOTICE),
        Arc::new(Notice) as Arc<dyn ActionComponent>,
    )])
}

fn shown(result: &ActionsResult) -> Option<&Page> {
    match result {
        ActionsResult::Challenge { page, .. } => Some(page),
        _ => None,
    }
}

/// The session of the page `result` shows.
fn waiting(result: ActionsResult) -> AuthenticationSession {
    match result {
        ActionsResult::Challenge { session, .. } => Some(session),
        _ => None,
    }
    .unwrap()
}

#[tokio::test]
async fn component_actions_show_their_page_and_complete_on_the_right_answer() {
    let realm_s = RequiredActions::built_in().with_realm_actions(Arc::new(Installed));
    for actions in [operator_s(), realm_s] {
        let (f, user) = notice(Fixture::new(|realm| realm).await, actions, &[]).await;
        let asked = f.actions(f.session(&[]), user.clone(), None).await;
        assert_eq!(shown(&asked), Some(&Page::Component(page())));
        let done = f.actions(waiting(asked), user, Some(answer(RIGHT))).await;
        assert!(
            matches!(&done, ActionsResult::Done { user, .. } if user.required_actions.is_empty()),
            "completed and no longer pending: {done:?}"
        );
    }
}

#[tokio::test]
async fn actions_still_triggered_once_completed_are_not_asked_again_in_the_same_run() {
    let f = Fixture::new(|realm| realm).await;
    let (f, user) = notice(f, operator_s(), &[(MODE, TRIGGER)]).await;
    let asked = f.actions(f.session(&[]), user.clone(), None).await;
    let done = f.actions(waiting(asked), user, Some(answer(RIGHT))).await;
    assert!(matches!(done, ActionsResult::Done { .. }), "{done:?}");
}

#[tokio::test]
async fn component_actions_may_be_due_unasked_refused_or_skipped() {
    let f = Fixture::new(|realm| realm).await;
    let (f, user) = notice(f, operator_s(), &[(MODE, TRIGGER)]).await;
    let asked = f.actions(f.session(&[]), user.clone(), None).await;
    assert_eq!(shown(&asked), Some(&Page::Component(page())), "triggered");
    let refused = f.actions(waiting(asked), user, Some(answer("41"))).await;
    assert!(
        matches!(
            refused,
            ActionsResult::Failed {
                failure: Failure::AccessDenied(None),
                ..
            }
        ),
        "{refused:?}"
    );

    let f = Fixture::new(|realm| realm).await;
    let (f, user) = notice(f, operator_s(), &[(MODE, SKIP)]).await;
    let asked = f.actions(f.session(&[]), user.clone(), None).await;
    let skipped = f.actions(waiting(asked), user, Some(answer("41"))).await;
    assert!(matches!(skipped, ActionsResult::Done { .. }), "{skipped:?}");
}
