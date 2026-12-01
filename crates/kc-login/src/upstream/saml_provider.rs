use futures::{StreamExt, TryStreamExt, stream};
use kc_authn::Message;
use kc_broker::{Broker, BrokerContext, SamlConnector};
use kc_crypto::random_token;
use kc_model::Alias;
use kc_oidc::MapperRegistry;
use kc_oidc::logout::{LoggedOut, log_out_session};
use kc_saml::Received;

use crate::error::LoginResult;
use crate::logout::{self, Logout};
use crate::saml::RANDOM_BYTES;
use crate::service::{Browser, LoginService};

use super::backchannel::provider_sessions;
use super::enabled_provider;

impl LoginService {
    /// Ends the sessions the logout request `received` of the SAML provider `alias` at its
    /// broker `endpoint` names: those of its `SessionIndex`es, else the browser's and those of
    /// the user its `NameID` names, of the provider and noted with that `NameID`. Their other
    /// clients are told as in any logout; the provider is answered at its logout service.
    pub async fn saml_provider_logout(
        &self,
        browser: Browser<'_>,
        registry: &MapperRegistry,
        alias: &Alias,
        received: &Received,
        endpoint: &str,
    ) -> LoginResult<Logout> {
        let Some(provider) = enabled_provider(browser.tx, browser.realm.context(), alias).await?
        else {
            return Ok(Logout::error(Message::InvalidRequest));
        };
        let context = BrokerContext {
            tx: browser.tx,
            realm: browser.realm,
            issuer: browser.issuer,
        };
        let requested = Broker::saml_logout_requested(context, &provider, received, endpoint).await;
        let request = match requested {
            Ok(request) => request,
            Err(err) if err.is_infrastructure() => return Err(err.into()),
            Err(err) => {
                tracing::debug!(kind = ?err.kind(), error = %err, "SAML provider logout refused");
                return Ok(Logout::error(Message::InvalidRequest));
            }
        };
        let ctx = logout::endpoint(browser, registry);
        let ctx = &ctx;
        let sessions = provider_sessions(browser, alias, &request).await?;
        let logged_out = stream::iter(sessions)
            .then(|session| log_out_session(ctx, session))
            .try_fold(
                LoggedOut::default(),
                |all, one| async move { Ok(all.and(one)) },
            )
            .await?;
        let events = stream::iter(&logged_out.sessions)
            .then(|session| self.upstream_logout_event(ctx, session))
            .try_collect()
            .await?;
        let nonce = random_token(RANDOM_BYTES)?;
        let then = match SamlConnector::logout_answer(
            &provider,
            &request,
            &browser.issuer,
            browser.realm.tokens.signature_algorithm,
            nonce.expose(),
            received.relay_state(),
        ) {
            Ok(then) => then,
            Err(err) if err.is_infrastructure() => return Err(err.into()),
            Err(err) => {
                tracing::warn!(kind = ?err.kind(), error = %err, "SAML logout response not built");
                None
            }
        };
        Ok(Logout::answered(logged_out, then, Vec::new(), events))
    }
}
