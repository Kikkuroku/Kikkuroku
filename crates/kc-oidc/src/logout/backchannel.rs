use std::collections::BTreeSet;

use async_trait::async_trait;
use futures::{StreamExt, stream};
use kc_model::{
    BackchannelLogout, Client, ClientIdentifier, Realm, UserId, UserSession, UserSessionId,
};
use url::Url;

use super::session::LoggedOut;
use crate::error::OAuthResult;
use crate::issue::{Issuer, Signed, new_jti, signed};
use crate::token::{LogoutEvents, LogoutToken};
use crate::vocabulary::{BACKCHANNEL_CONCURRENCY, LOGOUT_TOKEN_LIFESPAN_SECS};

/// Sends logout tokens to clients (OpenID Connect Back-Channel Logout 1.0 section 2.5): a POST
/// of the form parameter `logout_token` to the client's back-channel logout URL. Called after
/// the logout committed; timeouts and retries are the implementation's.
#[async_trait]
pub trait BackchannelNotifier: Send + Sync {
    async fn notify(&self, url: &Url, logout_token: &str) -> BackchannelOutcome;
}

/// For deployments without outbound HTTP: logout tokens are not sent, every client is
/// [`BackchannelOutcome::Unreachable`].
#[derive(Debug, Clone, Copy, Default)]
pub struct NoBackchannel;

#[async_trait]
impl BackchannelNotifier for NoBackchannel {
    async fn notify(&self, _: &Url, _: &str) -> BackchannelOutcome {
        BackchannelOutcome::Unreachable
    }
}

/// How a client took a back-channel notification: a logout token or a CIBA ping.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackchannelOutcome {
    /// The client answered 200 or 204.
    Delivered,
    /// The client answered with another status.
    Rejected { status: u16 },
    /// The client could not be reached or did not answer in time.
    Unreachable,
}

/// A client to tell over the back channel that its part of a session ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackchannelTarget {
    pub client: Client,
    pub settings: BackchannelLogout,
    pub user: UserId,
    pub session: UserSessionId,
}

/// A signed logout token on its way to one client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackchannelDelivery {
    pub client: ClientIdentifier,
    pub session: UserSessionId,
    pub url: Url,
    pub token: Signed<LogoutToken>,
}

/// How one client took its logout token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackchannelReport {
    pub client: ClientIdentifier,
    pub session: UserSessionId,
    pub outcome: BackchannelOutcome,
}

impl BackchannelReport {
    /// Logs undelivered tokens as warnings.
    pub fn log(&self) {
        match self.outcome {
            BackchannelOutcome::Delivered => tracing::debug!(
                client = %self.client,
                session = %self.session,
                "logout token delivered"
            ),
            outcome => tracing::warn!(
                client = %self.client,
                session = %self.session,
                ?outcome,
                "logout token not delivered"
            ),
        }
    }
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

    /// The target's logout token, signed like the client's ID tokens.
    pub fn delivery(&self, issuer: &Issuer<'_>, realm: &Realm) -> OAuthResult<BackchannelDelivery> {
        let now = issuer.now.unix_seconds();
        let claims = LogoutToken {
            iss: issuer.url.to_owned(),
            aud: BTreeSet::from([self.client.client_id.to_string()]),
            iat: now,
            exp: now.saturating_add(LOGOUT_TOKEN_LIFESPAN_SECS),
            jti: new_jti(),
            sub: self.user,
            sid: self.settings.session_required.then_some(self.session),
            events: LogoutEvents {
                revoke_offline_access: self.settings.revoke_offline_sessions,
            },
        };
        signed(claims, issuer.client_signing_key(realm, &self.client)?).map(|token| {
            BackchannelDelivery {
                client: self.client.client_id.clone(),
                session: self.session,
                url: self.settings.url.clone(),
                token,
            }
        })
    }
}

impl LoggedOut {
    /// The logout tokens of every back-channel target.
    pub fn backchannel_deliveries(
        &self,
        issuer: &Issuer<'_>,
        realm: &Realm,
    ) -> OAuthResult<Vec<BackchannelDelivery>> {
        self.backchannel
            .iter()
            .map(|target| target.delivery(issuer, realm))
            .collect()
    }
}

/// Sends every delivery, a few at a time; one client's failure does not affect the others.
/// Reports come in the order of `deliveries`.
pub async fn notify_backchannel(
    notifier: &dyn BackchannelNotifier,
    deliveries: Vec<BackchannelDelivery>,
) -> Vec<BackchannelReport> {
    stream::iter(deliveries)
        .map(|delivery| async move {
            let outcome = notifier.notify(&delivery.url, &delivery.token.token).await;
            BackchannelReport {
                client: delivery.client,
                session: delivery.session,
                outcome,
            }
        })
        .buffered(BACKCHANNEL_CONCURRENCY)
        .collect()
        .await
}

#[cfg(test)]
mod tests {
    use super::*;

    const REJECTED: u16 = 400;

    /// Answers by the URL's host: `ok.example` takes tokens, `bad.example` rejects them.
    struct ByHost;

    #[async_trait]
    impl BackchannelNotifier for ByHost {
        async fn notify(&self, url: &Url, _: &str) -> BackchannelOutcome {
            match url.host_str() {
                Some("ok.example") => BackchannelOutcome::Delivered,
                Some("bad.example") => BackchannelOutcome::Rejected { status: REJECTED },
                _ => BackchannelOutcome::Unreachable,
            }
        }
    }

    fn delivery(client: &str, url: &str) -> BackchannelDelivery {
        let session = UserSessionId::generate();
        BackchannelDelivery {
            client: client.parse().unwrap(),
            session,
            url: Url::parse(url).unwrap(),
            token: Signed {
                token: format!("token-for-{client}"),
                claims: LogoutToken {
                    iss: "https://idp.example/realms/main".to_owned(),
                    aud: BTreeSet::from([client.to_owned()]),
                    iat: 0,
                    exp: LOGOUT_TOKEN_LIFESPAN_SECS,
                    jti: new_jti(),
                    sub: UserId::generate(),
                    sid: Some(session),
                    events: LogoutEvents::default(),
                },
            },
        }
    }

    #[tokio::test]
    async fn every_client_is_reported_in_delivery_order() {
        let deliveries = [
            delivery("a", "https://ok.example/logout"),
            delivery("b", "https://bad.example/logout"),
            delivery("c", "https://down.example/logout"),
        ];
        let reports = notify_backchannel(&ByHost, deliveries.to_vec()).await;
        let outcomes: Vec<(&str, BackchannelOutcome)> = reports
            .iter()
            .map(|report| (report.client.as_str(), report.outcome))
            .collect();
        assert_eq!(
            outcomes,
            [
                ("a", BackchannelOutcome::Delivered),
                ("b", BackchannelOutcome::Rejected { status: REJECTED }),
                ("c", BackchannelOutcome::Unreachable),
            ]
        );
        assert!(
            reports
                .iter()
                .zip(&deliveries)
                .all(|(report, delivery)| report.session == delivery.session)
        );
    }
}
