use kc_model::{BackchannelLogout, Client, UserId, UserSession, UserSessionId};

/// A client to tell over the back channel that its part of a session ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackchannelTarget {
    pub client: Client,
    pub settings: BackchannelLogout,
    pub user: UserId,
    pub session: UserSessionId,
}

impl BackchannelTarget {
    /// `None` when `client` does not use back-channel logout.
    pub(super) fn of(client: &Client, session: &UserSession) -> Option<Self> {
        client
            .oidc()
            .and_then(|settings| settings.backchannel_logout.clone())
            .map(|settings| Self {
                client: client.clone(),
                settings,
                user: session.user_id,
                session: session.id,
            })
    }
}
