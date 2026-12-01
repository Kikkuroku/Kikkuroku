use kc_authn::Failure;
use kc_broker::{FirstLogin, without_first_login, without_post_login};
use kc_core::Dispatch;
use kc_model::{Alias, AuthenticationFlow, AuthenticationSession, Client, User};

use crate::error::{LoginError, LoginResult};
use crate::membership::{self, Account};
use crate::service::{Browser, Login, LoginService};

use super::{arrived, context, provider, ready};

impl LoginService {
    /// The post broker login flow of the provider `alias`.
    pub(crate) async fn post_broker_login_flow(
        &self,
        browser: Browser<'_>,
        alias: &Alias,
    ) -> LoginResult<AuthenticationFlow> {
        let bound = provider(browser, alias)
            .await?
            .and_then(|provider| provider.post_broker_login_flow);
        match bound {
            Some(id) => {
                browser
                    .tx
                    .authentication_flows()
                    .get(browser.realm.context(), id)
                    .await?
            }
            None => None,
        }
        .ok_or_else(|| LoginError::internal("the provider lacks its post broker login flow"))
    }

    /// Ends the post broker login flow of `session`, which `user` passed; it must not have
    /// identified anybody else.
    pub(crate) async fn complete_post_login(
        &self,
        browser: Browser<'_>,
        client: &Client,
        session: AuthenticationSession,
        user: User,
    ) -> LoginResult<Result<(AuthenticationSession, User, Vec<Dispatch>), Login>> {
        if session.user_id != Some(user.id) {
            return self
                .fail(browser, client, session, Failure::NotAuthenticated)
                .await
                .map(Err);
        }
        let session = ready(without_post_login(session), browser.issuer.now);
        Ok(Ok((session, user, Vec::new())))
    }

    /// The first broker login flow for identities of the provider `alias`: the provider's,
    /// else the realm's, else the built-in one.
    pub(crate) async fn first_broker_login_flow(
        &self,
        browser: Browser<'_>,
        alias: &Alias,
    ) -> LoginResult<AuthenticationFlow> {
        let context = browser.realm.context();
        let bound = provider(browser, alias)
            .await?
            .and_then(|provider| provider.first_broker_login_flow)
            .or(browser.realm.flows.first_broker_login);
        let stored = match bound {
            Some(id) => browser.tx.authentication_flows().get(context, id).await?,
            None => None,
        };
        Ok(stored.unwrap_or_else(|| kc_core::first_broker_login_flow(context)))
    }

    /// Ends the first broker login of `first` as `user`, whom its flow identified; `Err` is the
    /// page to show instead of going on.
    pub(crate) async fn complete_first_login(
        &self,
        browser: Browser<'_>,
        client: &Client,
        session: AuthenticationSession,
        first: &FirstLogin,
        user: User,
    ) -> LoginResult<Result<(AuthenticationSession, User, Vec<Dispatch>), Login>> {
        let Some(provider) = provider(browser, &first.identity.provider).await? else {
            return self
                .provider_failed(browser, client, &session)
                .await
                .map(Err);
        };
        let linked = browser
            .tx
            .federated_identities()
            .get(browser.realm.context(), user.id, &provider.alias)
            .await?;
        let account = if linked.is_some_and(|link| link.subject == first.identity.subject) {
            Account::Created
        } else {
            Account::Existing
        };
        match self
            .broker
            .complete(context(browser), &provider, first, user)
            .await?
        {
            Ok(user) => {
                let joined = membership::join_through(browser, &provider, &user, account).await?;
                let events = self
                    .joined(browser, &client.client_id, user.id, None, &joined)
                    .await?;
                let session = arrived(
                    without_first_login(session),
                    &provider,
                    &user,
                    &first.identity,
                    browser.issuer.now,
                )?;
                Ok(Ok((session, user, events)))
            }
            Err(refusal) => self
                .refused(browser, client, &session, refusal)
                .await
                .map(Err),
        }
    }
}
