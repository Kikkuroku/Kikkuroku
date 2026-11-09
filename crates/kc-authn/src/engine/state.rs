use kc_model::{
    Assurance, AuthenticationSession, FlowProgress, FlowStep, StepStatus, StringMap, User, UserId,
    UserSessionId,
};

use crate::form::Form;
use crate::notification::Notification;
use crate::required_action::ActionEvent;

#[derive(Debug, Clone)]
pub(super) struct State {
    pub(super) session: AuthenticationSession,
    pub(super) user: Option<User>,
    /// The answer to the page of the step the session waits at, until that step takes it.
    pub(super) answer: Option<Form>,
    pub(super) notifications: Vec<Notification>,
    pub(super) events: Vec<ActionEvent>,
    pub(super) ending: Vec<UserSessionId>,
    pub(super) rejected: Option<UserId>,
}

impl State {
    pub(super) fn status(&self, step: &FlowStep) -> Option<StepStatus> {
        self.session.progress.status(step.id)
    }

    pub(super) fn satisfied(&self, step: &FlowStep) -> bool {
        self.status(step).is_some_and(StepStatus::is_satisfied)
    }

    pub(super) fn with_status(self, step: &FlowStep, status: StepStatus) -> Self {
        Self {
            session: AuthenticationSession {
                progress: self.session.progress.with_status(step.id, status),
                ..self.session
            },
            ..self
        }
    }

    pub(super) fn waiting_at(self, step: Option<&FlowStep>) -> Self {
        Self {
            session: AuthenticationSession {
                progress: self.session.progress.waiting_at(step.map(|step| step.id)),
                ..self.session
            },
            ..self
        }
    }

    pub(super) fn with_user(self, user: Option<User>) -> Self {
        match user {
            Some(user) => Self {
                session: AuthenticationSession {
                    user_id: Some(user.id),
                    ..self.session
                },
                user: Some(user),
                ..self
            },
            None => self,
        }
    }

    /// Starting the flow over: no progress, no user, nothing proved, no answer.
    pub(super) fn restarted(self) -> Self {
        Self {
            session: AuthenticationSession {
                progress: FlowProgress::default(),
                assurance: Assurance::default(),
                user_id: None,
                ..self.session
            },
            user: None,
            answer: None,
            ..self
        }
    }

    pub(super) fn with_note(self, key: &str, value: String) -> Self {
        self.with_notes(StringMap::from([(key.to_owned(), value)]))
    }

    pub(super) fn with_notes(self, notes: StringMap) -> Self {
        Self {
            session: AuthenticationSession {
                notes: self.session.notes.into_iter().chain(notes).collect(),
                ..self.session
            },
            ..self
        }
    }
}
