use kc_authn::Message;
use kc_model::{Realm, SamlBinding, StringMap, UserSessionId};
use kc_oidc::{Issuer, MapperRegistry, OAuthResult};
use kc_saml::{LogoutRequest, Received};
use serde::{Deserialize, Serialize};

use crate::error::LoginResult;
use crate::saml;
use crate::service::{Browser, LoginService};

use super::{Logout, sealed};

/// A SAML logout request nothing proves the provider sent, kept while the user is asked
/// whether to log out.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SamlLogoutAsked {
    /// The provider's entity ID.
    pub issuer: String,
    /// The request's `ID`, which the answer names.
    pub request: String,
    pub name_id: String,
    /// How the request came, and the answer goes when the provider takes it so.
    pub binding: SamlBinding,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_state: Option<String>,
}

impl SamlLogoutAsked {
    pub(super) fn of(request: &LogoutRequest, received: &Received) -> Self {
        Self {
            issuer: request.issuer.clone(),
            request: request.id.clone(),
            name_id: request.name_id.clone(),
            binding: received.binding(),
            relay_state: received.relay_state().map(str::to_owned),
        }
    }

    /// The confirmation form's token for ending `session` as this request asks.
    pub(super) fn confirmation(
        self,
        issuer: &Issuer<'_>,
        realm: &Realm,
        session: UserSessionId,
    ) -> OAuthResult<String> {
        sealed(issuer, realm, session, StringMap::new(), Some(self))
    }

    /// The request as it is acted on: it names no session, so only the browser's own counts.
    fn request(&self, browser: Browser<'_>) -> LogoutRequest {
        LogoutRequest {
            id: self.request.clone(),
            issued_at: browser.issuer.now,
            issuer: self.issuer.clone(),
            destination: None,
            not_on_or_after: None,
            name_id: self.name_id.clone(),
            session_indexes: Vec::new(),
        }
    }
}

impl LoginService {
    /// Ends the `session` the user confirmed logging out of as the SAML request `asked` says,
    /// when the browser is still signed in with it and the provider still has its part in it,
    /// and answers the provider; a browser signed in with another session gets an error.
    pub(super) async fn confirm_saml_log_out(
        &self,
        browser: Browser<'_>,
        registry: &MapperRegistry,
        session: UserSessionId,
        asked: &SamlLogoutAsked,
    ) -> LoginResult<Logout> {
        let Some(client) = saml::provider_client(browser, &asked.issuer).await? else {
            return Ok(Logout::error(Message::InvalidRequest));
        };
        let request = asked.request(browser);
        let sessions = saml::logout_sessions(browser, &client, &request).await?;
        if sessions.iter().any(|named| *named != session) {
            return Ok(Logout::error(Message::InvalidRequest));
        }
        let answer = (asked.binding, asked.relay_state.as_deref());
        self.end_saml(browser, registry, &client, &request, answer, sessions)
            .await
    }
}
