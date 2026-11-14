use kc_federation::PasswordHandling;
use kc_model::vocabulary::event_error;
use kc_model::{AuthenticationMethod, CredentialKind, EventKind};

use super::{ActionContext, ActionEvent};
use crate::builtin::{Refusal, password_credential, verify_password};
use crate::error::AuthResult;
use crate::form::Form;
use crate::outcome::{CurrentPassword, Message};
use crate::vocabulary::{event_detail, field};

/// Whether changing the password of `ctx`'s user asks for the current one: a change the client
/// asked for, of a password the user has, which this login did not verify.
pub(super) async fn asked(
    ctx: &ActionContext<'_>,
    handling: PasswordHandling,
) -> AuthResult<CurrentPassword> {
    let verified_now = ctx
        .session
        .assurance
        .methods
        .contains(&AuthenticationMethod::Password);
    if ctx.requested.is_none() || verified_now {
        return Ok(CurrentPassword::NotAsked);
    }
    let has_password = match handling {
        PasswordHandling::Provider => true,
        PasswordHandling::Realm => password_credential(&ctx.flow, ctx.user).await?.is_some(),
        PasswordHandling::Locked => false,
    };
    Ok(if has_password {
        CurrentPassword::Asked
    } else {
        CurrentPassword::NotAsked
    })
}

/// Why the current password in `form` does not let the user change it, if it does not: a
/// wrong one counts towards the realm's brute-force protection, like a wrong one at login.
pub(super) async fn refusal(ctx: &ActionContext<'_>, form: &Form) -> AuthResult<Option<Refused>> {
    let Some(password) = form
        .raw(field::PASSWORD)
        .filter(|password| !password.is_empty())
    else {
        return Ok(Some(Refused {
            message: Message::MissingPassword,
            events: Vec::new(),
        }));
    };
    Ok(verify_password(&ctx.flow, ctx.user.clone(), password)
        .await?
        .err()
        .map(Refused::from))
}

/// A current password not taken: the message to show and the events to record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Refused {
    pub(super) message: Message,
    pub(super) events: Vec<ActionEvent>,
}

impl From<Refusal> for Refused {
    fn from(refusal: Refusal) -> Self {
        let message = match refusal.message {
            Message::InvalidCredentials => Message::InvalidCurrentPassword,
            other => other,
        };
        let failed = (message == Message::InvalidCurrentPassword).then(|| {
            ActionEvent::new(EventKind::UpdatePassword)
                .with_detail(
                    event_detail::CREDENTIAL_TYPE,
                    CredentialKind::Password.as_str(),
                )
                .failed(event_error::INVALID_CREDENTIALS)
        });
        Self {
            message,
            events: failed.into_iter().chain(refusal.lockout).collect(),
        }
    }
}

#[cfg(test)]
mod tests {
    use kc_model::UserId;

    use super::*;

    #[test]
    fn wrong_current_passwords_are_recorded_as_failed_changes_with_their_lockout() {
        let lockout = ActionEvent::new(EventKind::UserDisabledByTemporaryLockout);
        let refused = Refused::from(Refusal {
            message: Message::InvalidCredentials,
            lockout: Some(lockout.clone()),
            user: Some(UserId::generate()),
        });
        assert_eq!(refused.message, Message::InvalidCurrentPassword);
        let failed = ActionEvent::new(EventKind::UpdatePassword)
            .with_detail(
                event_detail::CREDENTIAL_TYPE,
                CredentialKind::Password.as_str(),
            )
            .failed(event_error::INVALID_CREDENTIALS);
        assert_eq!(refused.events, vec![failed, lockout]);

        let disabled = Refused::from(Refusal::from(Message::AccountDisabled));
        assert_eq!(disabled.message, Message::AccountDisabled);
        assert_eq!(disabled.events, Vec::new());
    }
}
