use std::collections::BTreeSet;
use std::time::Duration;

use async_trait::async_trait;
use kc_authn::Message;
use kc_authn::required_action::changed_email;
use kc_authn::vocabulary::note;
use kc_model::vocabulary::required_action;
use kc_model::{Alias, Email, EventKind, Realm, StringMap, User, UserEmail};
use serde::{Deserialize, Serialize};
use url::Url;

use super::kind::{ActionKind, Applied, Continuation, LinkContext};
use crate::error::LoginResult;
use crate::vocabulary::action_token;

/// Confirms that the user owns `eml`, the address the link was sent to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifyEmailLink {
    pub eml: Email,
}

#[async_trait]
impl ActionKind for VerifyEmailLink {
    const TYPE: &'static str = action_token::VERIFY_EMAIL_TYPE;

    fn address(&self) -> Option<&Email> {
        Some(&self.eml)
    }

    fn lifespan(realm: &Realm) -> Duration {
        lifespan(realm, action_token::VERIFY_EMAIL)
    }

    /// The login goes on when it runs in this browser; otherwise the user is told that the
    /// address is verified.
    async fn apply(&self, ctx: LinkContext<'_>) -> LoginResult<Applied> {
        if !verify(ctx, &self.eml).await? {
            return Ok(stale());
        }
        Ok(Applied {
            then: if ctx.resumable {
                Continuation::Resume {
                    notes: StringMap::new(),
                }
            } else {
                Continuation::Done(Message::EmailVerified)
            },
            event: Some(EventKind::VerifyEmail),
        })
    }
}

/// Lets the user who owns `eml` choose new credentials in the login the link was sent from.
/// Opening the link also verifies the address.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResetCredentialsLink {
    pub eml: Email,
}

#[async_trait]
impl ActionKind for ResetCredentialsLink {
    const TYPE: &'static str = action_token::RESET_CREDENTIALS_TYPE;

    fn address(&self) -> Option<&Email> {
        Some(&self.eml)
    }

    fn lifespan(realm: &Realm) -> Duration {
        lifespan(realm, action_token::RESET_CREDENTIALS)
    }

    fn needs_login(&self) -> bool {
        true
    }

    async fn apply(&self, ctx: LinkContext<'_>) -> LoginResult<Applied> {
        if !verify(ctx, &self.eml).await? {
            return Ok(stale());
        }
        Ok(Applied {
            then: Continuation::Resume {
                notes: StringMap::from([(note::LINK_USER.to_owned(), ctx.user.id.to_string())]),
            },
            event: None,
        })
    }
}

/// Proves that the user who owns `eml` wants the identity of the first broker login the link
/// was sent from linked to their account, which must have verified the address before.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifyAccountLink {
    pub eml: Email,
}

#[async_trait]
impl ActionKind for VerifyAccountLink {
    const TYPE: &'static str = action_token::VERIFY_ACCOUNT_TYPE;

    fn address(&self) -> Option<&Email> {
        Some(&self.eml)
    }

    fn lifespan(realm: &Realm) -> Duration {
        lifespan(realm, action_token::VERIFY_ACCOUNT)
    }

    fn needs_login(&self) -> bool {
        true
    }

    async fn apply(&self, ctx: LinkContext<'_>) -> LoginResult<Applied> {
        let verified = ctx
            .user
            .email
            .as_ref()
            .is_some_and(|email| email.verified && email.address == self.eml);
        if !verified {
            return Ok(stale());
        }
        Ok(Applied {
            then: Continuation::Resume {
                notes: StringMap::from([(note::LINK_USER.to_owned(), ctx.user.id.to_string())]),
            },
            event: None,
        })
    }
}

/// Changes the user's e-mail address from `old` to `eml`, the address the link was sent to,
/// which is verified then. The link no longer works once the address changed otherwise.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateEmailLink {
    pub old: Option<Email>,
    pub eml: Email,
}

#[async_trait]
impl ActionKind for UpdateEmailLink {
    const TYPE: &'static str = action_token::UPDATE_EMAIL_TYPE;

    fn address(&self) -> Option<&Email> {
        Some(&self.eml)
    }

    fn lifespan(realm: &Realm) -> Duration {
        lifespan(realm, action_token::UPDATE_EMAIL)
    }

    /// The login goes on when it runs in this browser; otherwise the user is told that the
    /// address changed.
    async fn apply(&self, ctx: LinkContext<'_>) -> LoginResult<Applied> {
        let current = ctx.user.email.as_ref().map(|email| &email.address);
        if current != self.old.as_ref() {
            return Ok(stale());
        }
        let locked = ctx
            .federations
            .locked(ctx.tx, ctx.realm, ctx.user)
            .await
            .map_err(kc_authn::AuthError::from)?
            .attributes;
        let Ok(user) = changed_email(
            ctx.tx,
            ctx.realm,
            (ctx.validators, &locked),
            ctx.user,
            self.eml.as_str(),
        )
        .await?
        else {
            return Ok(stale());
        };
        let confirmed = User {
            email: Some(UserEmail {
                address: self.eml.clone(),
                verified: true,
            }),
            required_actions: user
                .required_actions
                .iter()
                .filter(|action| {
                    ![required_action::UPDATE_EMAIL, required_action::VERIFY_EMAIL]
                        .contains(&action.as_str())
                })
                .cloned()
                .collect(),
            ..user
        };
        ctx.federations
            .write_profile(ctx.tx, ctx.realm, &confirmed)
            .await
            .map_err(kc_authn::AuthError::from)?;
        ctx.tx.users().update(confirmed).await?;
        Ok(Applied {
            then: if ctx.resumable {
                Continuation::Resume {
                    notes: StringMap::new(),
                }
            } else {
                Continuation::Done(Message::EmailUpdated)
            },
            event: Some(EventKind::UpdateEmail),
        })
    }
}

/// Lets the user complete the required actions `rqac` an administrator chose, then links back
/// to `reduri`. The link no longer works once the user's address is another than `eml`, the
/// one it was sent to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecuteActionsLink {
    pub rqac: BTreeSet<Alias>,
    pub reduri: Url,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub eml: Option<Email>,
}

#[async_trait]
impl ActionKind for ExecuteActionsLink {
    const TYPE: &'static str = action_token::EXECUTE_ACTIONS_TYPE;

    fn address(&self) -> Option<&Email> {
        self.eml.as_ref()
    }

    fn lifespan(realm: &Realm) -> Duration {
        realm.tokens.action_tokens.admin_issued
    }

    async fn apply(&self, ctx: LinkContext<'_>) -> LoginResult<Applied> {
        if ctx.user.email_address() != self.eml.as_ref() {
            return Ok(stale());
        }
        Ok(Applied {
            then: Continuation::RunActions {
                actions: self.rqac.clone(),
                back: self.reduri.clone(),
            },
            event: None,
        })
    }
}

fn lifespan(realm: &Realm, alias: &str) -> Duration {
    let tokens = &realm.tokens.action_tokens;
    Alias::parse(alias).map_or(tokens.user_issued, |alias| tokens.user_issued_for(&alias))
}

/// The link no longer fits the user, e.g. because their address changed since it was sent.
fn stale() -> Applied {
    Applied {
        then: Continuation::Done(Message::ExpiredLink),
        event: None,
    }
}

/// Marks `address` verified when it is still the user's; drops their pending `verify-email`.
async fn verify(ctx: LinkContext<'_>, address: &Email) -> LoginResult<bool> {
    let Some(email) = ctx
        .user
        .email
        .as_ref()
        .filter(|email| &email.address == address)
    else {
        return Ok(false);
    };
    ctx.tx
        .users()
        .update(User {
            email: Some(UserEmail {
                verified: true,
                ..email.clone()
            }),
            required_actions: ctx
                .user
                .required_actions
                .iter()
                .filter(|action| action.as_str() != required_action::VERIFY_EMAIL)
                .cloned()
                .collect(),
            ..ctx.user.clone()
        })
        .await?;
    Ok(true)
}
