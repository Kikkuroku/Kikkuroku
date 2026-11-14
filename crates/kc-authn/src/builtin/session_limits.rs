use std::num::NonZeroU32;

use async_trait::async_trait;
use kc_model::vocabulary::authenticator::{config, session_limit};
use kc_model::{ClientId, MessageKey, SessionKind, StringMap};
use kc_storage::{GuardKey, Page, SessionQuery};

use crate::config::{ConfigEntries, ConfigError, StepConfig, check_config};
use crate::error::AuthResult;
use crate::form::Form;
use crate::outcome::{Failure, Outcome};
use crate::provider::{Authenticator, StepContext};
use crate::vocabulary::message;

/// Limits the user's online sessions: in the realm, and those the login's client takes part
/// in. A login that would open one too many is denied, or the oldest sessions end, as
/// configured. A login that reuses the browser's session of the user opens no new one.
#[derive(Debug, Clone, Copy, Default)]
pub struct UserSessionLimits;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum Behavior {
    #[default]
    DenyNewSession,
    TerminateOldestSession,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SessionLimits {
    realm: Option<NonZeroU32>,
    client: Option<NonZeroU32>,
    behavior: Behavior,
    message: Option<MessageKey>,
}

impl StepConfig for SessionLimits {
    fn parse(config: Option<&StringMap>) -> Result<Self, ConfigError> {
        let entries = ConfigEntries::of(config);
        let limit = |key| {
            entries
                .parsed(key, str::parse::<u32>)
                .map(|limit| limit.and_then(NonZeroU32::new))
        };
        Ok(Self {
            realm: limit(config::USER_REALM_LIMIT)?,
            client: limit(config::USER_CLIENT_LIMIT)?,
            behavior: entries
                .parsed(config::BEHAVIOR, |value| match value {
                    session_limit::DENY_NEW_SESSION => Ok(Behavior::DenyNewSession),
                    session_limit::TERMINATE_OLDEST_SESSION => Ok(Behavior::TerminateOldestSession),
                    _ => Err(()),
                })?
                .unwrap_or_default(),
            message: entries.parsed(config::ERROR_MESSAGE, MessageKey::parse)?,
        })
    }
}

#[async_trait]
impl Authenticator for UserSessionLimits {
    fn check_config(&self, config: Option<&StringMap>) -> Result<(), ConfigError> {
        check_config::<SessionLimits>(config)
    }

    fn requires_user(&self) -> bool {
        true
    }

    async fn authenticate(&self, ctx: &StepContext<'_>) -> AuthResult<Outcome> {
        let limits = SessionLimits::parse(ctx.config)?;
        let Some(user) = ctx.user else {
            return Ok(Outcome::Success(None));
        };
        let sso = ctx
            .request
            .sso
            .as_ref()
            .filter(|sso| sso.user_id == user.id);
        let realm = ctx.realm.context();
        let client = ctx.client.id;
        let new_client_session = match sso {
            Some(sso) => ctx
                .tx
                .client_sessions()
                .get(realm, sso.id, client, ctx.request.now)
                .await?
                .is_none(),
            None => true,
        };
        let online = |client: Option<ClientId>| SessionQuery {
            user: Some(user.id),
            client,
            kind: Some(SessionKind::Online),
            ..SessionQuery::default()
        };
        let checks = [
            (sso.is_none(), limits.realm, online(None)),
            (new_client_session, limits.client, online(Some(client))),
        ];
        if checks
            .iter()
            .any(|(opens, limit, _)| *opens && limit.is_some())
        {
            ctx.tx.guard(GuardKey::UserSessions(user.id)).await?;
        }
        for (opens, limit, query) in checks {
            let Some(limit) = limit.filter(|_| opens) else {
                continue;
            };
            let count = ctx
                .tx
                .user_sessions()
                .count(realm, &query, ctx.request.now)
                .await?;
            if count >= u64::from(limit.get()) {
                return exceeded(ctx, &limits, &query, count, limit).await;
            }
        }
        Ok(Outcome::Success(None))
    }

    async fn action(&self, ctx: &StepContext<'_>, _: &Form) -> AuthResult<Outcome> {
        self.authenticate(ctx).await
    }
}

/// `count` sessions `query` matches reach `limit`: the login is denied, or the oldest of them
/// end so that the new one fits.
async fn exceeded(
    ctx: &StepContext<'_>,
    limits: &SessionLimits,
    query: &SessionQuery,
    count: u64,
    limit: NonZeroU32,
) -> AuthResult<Outcome> {
    match limits.behavior {
        Behavior::DenyNewSession => Ok(Outcome::Failure(Failure::AccessDenied(Some(
            limits.message.clone().unwrap_or_else(default_message),
        )))),
        Behavior::TerminateOldestSession => {
            let excess = count.saturating_sub(u64::from(limit.get()).saturating_sub(1));
            let oldest = ctx
                .tx
                .user_sessions()
                .list(ctx.realm.context(), query, Page::ALL, ctx.request.now)
                .await?
                .into_iter()
                .take(usize::try_from(excess).unwrap_or(usize::MAX))
                .map(|session| session.id)
                .collect();
            Ok(Outcome::Ending {
                sessions: oldest,
                then: Box::new(Outcome::Success(None)),
            })
        }
    }
}

fn default_message() -> MessageKey {
    MessageKey::from_builtin(message::SESSION_LIMIT_EXCEEDED)
}
