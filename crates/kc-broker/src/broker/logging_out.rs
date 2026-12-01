use kc_crypto::random_token;
use kc_model::{IdentityProvider, SingleUseEntry, UserSession};
use kc_oidc::authorize::AuthorizationResponse;
use kc_oidc::single_use;
use kc_oidc::vocabulary::single_use::LOGOUT_TOKEN;
use kc_saml::{LogoutRequest, Received};
use kc_storage::BrokerSessions;

use crate::connector::{LogoutNotice, LogoutStart, SamlConnector};
use crate::error::{BrokerError, BrokerResult};
use crate::vocabulary::{NONCE_BYTES, SAML_LOGOUT_REQUEST};

use super::{Broker, BrokerContext, logout_response_url};

impl Broker {
    /// How the browser logs out at `provider`, the user `session` came from, before it comes
    /// back to the realm with `state`; `None` when the provider is not to be told.
    pub async fn logout_request(
        &self,
        ctx: BrokerContext<'_>,
        provider: &IdentityProvider,
        session: &UserSession,
        state: &str,
    ) -> BrokerResult<Option<AuthorizationResponse>> {
        let Some(broker) = &session.broker else {
            return Ok(None);
        };
        let redirect_uri = logout_response_url(ctx.issuer.url, &provider.alias)?;
        let nonce = random_token(NONCE_BYTES)?;
        self.connector(provider)?
            .logout_request(&LogoutStart {
                provider,
                session: broker,
                notes: &session.notes,
                redirect_uri: &redirect_uri,
                state,
                nonce: nonce.expose(),
                realm: ctx.issuer,
                algorithm: ctx.realm.tokens.signature_algorithm,
            })
            .await
    }

    /// The sessions the back-channel logout request `token` of `provider` ends. Each token is
    /// taken once.
    pub async fn logged_out(
        &self,
        ctx: BrokerContext<'_>,
        provider: &IdentityProvider,
        token: &str,
    ) -> BrokerResult<BrokerSessions> {
        let now = ctx.issuer.now;
        let logout = self
            .connector(provider)?
            .logged_out(&LogoutNotice {
                provider,
                token,
                now,
            })
            .await?;
        let once = SingleUseEntry::new(
            ctx.realm.context(),
            single_use::key(LOGOUT_TOKEN, &[&provider.id.to_string(), &logout.token_id]),
            logout.usable_until,
        );
        if !ctx.tx.single_use().put_if_absent(once, now).await? {
            return Err(BrokerError::invalid_request(
                "the logout token was used before".to_owned(),
            ));
        }
        Ok(BrokerSessions {
            provider: provider.alias.clone(),
            of: logout.of,
        })
    }

    /// The logout request `received` of the SAML `provider` at its broker `endpoint`, as
    /// [`SamlConnector::logout_requested`] checks it. Each request is taken once, by its `ID`.
    pub async fn saml_logout_requested(
        ctx: BrokerContext<'_>,
        provider: &IdentityProvider,
        received: &Received,
        endpoint: &str,
    ) -> BrokerResult<LogoutRequest> {
        let now = ctx.issuer.now;
        let logout = SamlConnector::logout_requested(provider, received, endpoint, now)?;
        let once = SingleUseEntry::new(
            ctx.realm.context(),
            single_use::key(
                SAML_LOGOUT_REQUEST,
                &[&provider.id.to_string(), &logout.request.id],
            ),
            logout.usable_until,
        );
        if ctx.tx.single_use().put_if_absent(once, now).await? {
            Ok(logout.request)
        } else {
            Err(BrokerError::invalid_request(
                "the logout request was used before".to_owned(),
            ))
        }
    }
}
