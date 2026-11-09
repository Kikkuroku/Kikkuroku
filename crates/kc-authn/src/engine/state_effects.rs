use kc_model::{
    Alias, AuthenticationLevel, AuthenticationSession, CredentialKind, FlowStep, Timestamp, UserId,
    UserSessionId,
};

use crate::form::Form;
use crate::notification::Notification;
use crate::required_action::ActionEvent;

use super::state::State;

impl State {
    /// Records the kind of credential verified and its authentication method.
    pub(super) fn with_verified(self, kind: CredentialKind) -> Self {
        Self {
            session: AuthenticationSession {
                progress: self.session.progress.with_verified(kind),
                assurance: kind
                    .method()
                    .map_or(self.session.assurance.clone(), |method| {
                        self.session.assurance.clone().with_method(method)
                    }),
                ..self.session
            },
            ..self
        }
    }

    pub(super) fn with_level(self, level: AuthenticationLevel, at: Timestamp) -> Self {
        Self {
            session: AuthenticationSession {
                assurance: self.session.assurance.with_level(level, at),
                ..self.session
            },
            ..self
        }
    }

    pub(super) fn with_required_action(self, action: Alias) -> Self {
        Self {
            session: AuthenticationSession {
                required_actions: self
                    .session
                    .required_actions
                    .into_iter()
                    .chain([action])
                    .collect(),
                ..self.session
            },
            ..self
        }
    }

    pub(super) fn ending(self, sessions: Vec<UserSessionId>) -> Self {
        Self {
            ending: self.ending.into_iter().chain(sessions).collect(),
            ..self
        }
    }

    pub(super) fn rejecting(self, user: UserId) -> Self {
        Self {
            rejected: Some(user),
            ..self
        }
    }

    pub(super) fn with_event(self, event: ActionEvent) -> Self {
        Self {
            events: self.events.into_iter().chain([event]).collect(),
            ..self
        }
    }

    pub(super) fn with_notification(self, notification: Notification) -> Self {
        Self {
            notifications: self
                .notifications
                .into_iter()
                .chain([notification])
                .collect(),
            ..self
        }
    }

    /// The answer, when the session waits at `step`.
    pub(super) fn take_answer(self, step: &FlowStep) -> (Self, Option<Form>) {
        if self.session.progress.current == Some(step.id) {
            let answer = self.answer.clone();
            (
                Self {
                    answer: None,
                    ..self
                },
                answer,
            )
        } else {
            (self, None)
        }
    }
}
