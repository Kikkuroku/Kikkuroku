use kc_authn::{Failure, Message};
use kc_broker::{BrokerError, Refusal};
use kc_model::{AuthenticationSession, Client};

use crate::error::LoginResult;
use crate::service::{Browser, Login, LoginService, Outcome, failure_code};
use crate::vocabulary::event_error;

impl LoginService {
    pub(super) async fn refused(
        &self,
        browser: Browser<'_>,
        client: &Client,
        session: &AuthenticationSession,
        refusal: Refusal,
    ) -> LoginResult<Login> {
        let failure = match refusal {
            Refusal::UserDisabled => Failure::UserDisabled,
            _ => Failure::NotAuthenticated,
        };
        let event = self
            .failed(browser, client, session.user_id, failure_code(&failure))
            .await?;
        Ok(Login::shown(Outcome::Failed(failure)).with_event(Some(event)))
    }

    pub(super) async fn provider_failed(
        &self,
        browser: Browser<'_>,
        client: &Client,
        session: &AuthenticationSession,
    ) -> LoginResult<Login> {
        let event = self
            .failed(
                browser,
                client,
                session.user_id,
                event_error::IDENTITY_PROVIDER_ERROR,
            )
            .await?;
        Ok(Login::shown(Outcome::Error(Message::IdentityProviderFailed)).with_event(Some(event)))
    }

    /// Server failures fail the request; anything the provider or the browser did is shown.
    pub(super) async fn broker_failed(
        &self,
        browser: Browser<'_>,
        client: &Client,
        session: &AuthenticationSession,
        err: BrokerError,
    ) -> LoginResult<Login> {
        if err.is_infrastructure() {
            return Err(err.into());
        }
        tracing::warn!(kind = ?err.kind(), error = ?err.to_string(), "brokered login failed");
        self.provider_failed(browser, client, session).await
    }
}
