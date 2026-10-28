use kc_model::{Client, StringMap, UserSession, UserSessionId};
use url::Url;

use super::session::LoggedOut;
use super::with_query;
use crate::vocabulary::frontchannel;

/// A client to tell through the browser that its part of a session ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrontchannelTarget {
    pub client: Client,
    /// The client's `frontchannel_logout_url`.
    pub url: Url,
    pub session: UserSessionId,
}

impl FrontchannelTarget {
    /// `None` when `client` does not use front-channel logout.
    pub(super) fn of(client: &Client, session: &UserSession) -> Option<Self> {
        client
            .oidc()
            .and_then(|settings| settings.frontchannel_logout_url.clone())
            .map(|url| Self {
                client: client.clone(),
                url,
                session: session.id,
            })
    }

    /// The URL the logout page loads for this target: the client's front-channel logout URL
    /// with `iss` and `sid` added to its query.
    pub fn logout_url(&self, issuer: &str) -> Url {
        with_query(
            &self.url,
            &[
                (frontchannel::ISSUER, issuer),
                (frontchannel::SESSION_ID, &self.session.to_string()),
            ],
        )
    }
}

/// A SAML provider to tell through the browser that a session it had a part in ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SamlParticipant {
    pub client: Client,
    pub session: UserSessionId,
    /// The notes of the provider's client session, the name it knows the user by among them.
    pub notes: StringMap,
}

impl SamlParticipant {
    /// `None` unless `client` is a SAML provider with a logout endpoint.
    pub(super) fn of(client: &Client, session: &UserSession, notes: &StringMap) -> Option<Self> {
        client
            .saml()
            .filter(|settings| !settings.logout.is_empty())
            .map(|_| Self {
                client: client.clone(),
                session: session.id,
                notes: notes.clone(),
            })
    }
}

impl LoggedOut {
    /// The URLs the logout page loads, one per front-channel target.
    pub fn frontchannel_urls(&self, issuer: &str) -> Vec<Url> {
        self.frontchannel
            .iter()
            .map(|target| target.logout_url(issuer))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use kc_model::{ClientId, RealmId, TenantContext, TenantId};

    use super::*;

    #[test]
    fn issuer_and_session_join_the_clients_query() {
        let realm = TenantContext::new(TenantId::generate()).realm(RealmId::generate());
        let session = UserSessionId::generate();
        let target = FrontchannelTarget {
            client: Client::new(ClientId::generate(), realm, "web".parse().unwrap()),
            url: Url::parse("https://web.example/logout?tab=1#top").unwrap(),
            session,
        };
        let url = target.logout_url("https://idp.example/realms/main");
        assert_eq!(
            url.as_str(),
            format!(
                "https://web.example/logout?tab=1&iss=https%3A%2F%2Fidp.example%2Frealms%2Fmain\
                 &sid={session}#top"
            )
        );
    }
}
