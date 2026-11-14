use kc_model::{User, UserId};

use crate::outcome::{Message, Outcome};
use crate::required_action::ActionEvent;

/// Why a credential did not sign the user in: the message to show, and the lockout the
/// failure caused, if any.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Refusal {
    pub(crate) message: Message,
    pub(crate) lockout: Option<ActionEvent>,
    /// The user the refused answer was given for, when the name was theirs.
    pub(crate) user: Option<UserId>,
}

impl Refusal {
    /// The outcome showing `page`, recording the lockout and naming the user.
    pub(crate) fn then(self, page: Outcome) -> Outcome {
        page.recording(self.lockout).rejecting(self.user)
    }

    pub(super) fn for_user(self, user: &User) -> Self {
        Self {
            user: Some(user.id),
            ..self
        }
    }
}

impl From<Message> for Refusal {
    fn from(message: Message) -> Self {
        Self {
            message,
            lockout: None,
            user: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use kc_model::EventKind;

    use super::*;

    #[test]
    fn refusals_record_their_lockout_and_name_their_user() {
        let user = UserId::generate();
        let lockout = ActionEvent::new(EventKind::UserDisabledByPermanentLockout);
        let refusal = Refusal {
            message: Message::InvalidCredentials,
            lockout: Some(lockout.clone()),
            user: Some(user),
        };
        assert_eq!(
            refusal.then(Outcome::Success(None)),
            Outcome::Rejected {
                user,
                then: Box::new(Outcome::Recording {
                    event: lockout,
                    then: Box::new(Outcome::Success(None)),
                }),
            }
        );
        assert_eq!(
            Refusal::from(Message::AccountDisabled).then(Outcome::Success(None)),
            Outcome::Success(None)
        );
    }
}
