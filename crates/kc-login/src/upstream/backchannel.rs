use std::collections::BTreeSet;

use futures::{StreamExt, TryStreamExt, stream};
use kc_broker::BrokerContext;
use kc_model::{Alias, UserSessionId};
use kc_oidc::endpoint::EndpointContext;
use kc_oidc::logout::{LoggedOut, log_out_session};
use kc_saml::{AssertedName, LogoutRequest};
use kc_storage::{BrokerMatch, BrokerSessions, Page, SessionQuery};

use crate::error::LoginResult;
use crate::identity::sso_session;
use crate::service::{Browser, LoginService};

use super::{BackchannelLogout, enabled_provider};

/// The sessions of the provider `alias` its logout `request` names, noted with its `NameID`.
pub(super) async fn provider_sessions(
    browser: Browser<'_>,
    alias: &Alias,
    request: &LogoutRequest,
) -> LoginResult<Vec<UserSessionId>> {
    let named_by: Vec<BrokerMatch> = if request.session_indexes.is_empty() {
        vec![BrokerMatch::Subject(request.name_id.clone())]
    } else {
        request
            .session_indexes
            .iter()
            .cloned()
            .map(BrokerMatch::Session)
            .collect()
    };
    let realm = browser.realm.context();
    let found = stream::iter(named_by)
        .then(|of| async move {
            let query = SessionQuery {
                broker: Some(BrokerSessions {
                    provider: alias.clone(),
                    of,
                }),
                ..SessionQuery::default()
            };
            browser
                .tx
                .user_sessions()
                .list(realm, &query, Page::ALL, browser.issuer.now)
                .await
        })
        .try_collect::<Vec<_>>()
        .await?;
    let browsers = if request.session_indexes.is_empty() {
        sso_session(
            browser.tx,
            browser.realm,
            browser.issuer.now,
            browser.identity,
        )
        .await?
        .map(|(session, _)| session)
    } else {
        None
    };
    let named: BTreeSet<UserSessionId> = found
        .into_iter()
        .flatten()
        .chain(browsers)
        .filter(|session| {
            session
                .broker
                .as_ref()
                .is_some_and(|broker| broker.identity_provider == *alias)
                && AssertedName::from_notes(&session.notes)
                    .is_some_and(|name| name.value == request.name_id)
        })
        .map(|session| session.id)
        .collect();
    Ok(named.into_iter().collect())
}

impl LoginService {
    /// Ends the sessions the back-channel logout request `token` of the provider `alias`
    /// names (OpenID Connect Back-Channel Logout 1.0): the provider session it names, else
    /// every session of the provider's user.
    pub async fn backchannel_logout(
        &self,
        ctx: &EndpointContext<'_>,
        alias: &Alias,
        token: &str,
    ) -> LoginResult<BackchannelLogout> {
        let Some(provider) = enabled_provider(ctx.tx, ctx.realm.context(), alias).await? else {
            return Ok(BackchannelLogout::Refused);
        };
        let context = BrokerContext {
            tx: ctx.tx,
            realm: ctx.realm,
            issuer: ctx.issuer,
        };
        let broker = match self.broker.logged_out(context, &provider, token).await {
            Ok(broker) => broker,
            Err(err) if err.is_infrastructure() => return Err(err.into()),
            Err(err) => {
                tracing::debug!(kind = ?err.kind(), error = %err, "back-channel logout refused");
                return Ok(BackchannelLogout::Refused);
            }
        };
        let query = SessionQuery {
            broker: Some(broker),
            ..SessionQuery::default()
        };
        let sessions = ctx
            .tx
            .user_sessions()
            .list(ctx.realm.context(), &query, Page::ALL, ctx.issuer.now)
            .await?;
        let logged_out = stream::iter(sessions)
            .then(|session| log_out_session(ctx, session.id))
            .try_fold(LoggedOut::default(), |all, one| async move {
                Ok(LoggedOut {
                    sessions: all.sessions.into_iter().chain(one.sessions).collect(),
                    backchannel: all.backchannel.into_iter().chain(one.backchannel).collect(),
                    frontchannel: Vec::new(),
                    saml: Vec::new(),
                })
            })
            .await?;
        let events = stream::iter(&logged_out.sessions)
            .then(|session| self.upstream_logout_event(ctx, session))
            .try_collect()
            .await?;
        Ok(BackchannelLogout::Done { logged_out, events })
    }
}
