use kc_model::{Client, UserSession, UserSessionId};
use url::Url;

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
}
