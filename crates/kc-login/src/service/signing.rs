use kc_authn::level::Achievement;
use kc_broker::{broker_session, provider_authenticated_at};
use kc_model::{
    AcrValue, AuthenticationSession, BrokerSession, Client, SecretHash, SignIn, StringMap,
    Timestamp, User, UserSession,
};
use kc_oidc::authorize::{Completion, establish_session};

use crate::error::LoginResult;
use crate::flows::LoginFlow;
use crate::identity::SsoSecret;
use crate::vocabulary::note;

use super::LoginService;
use super::browser::{Browser, Identity};
use super::identify::identity_of;

/// What signing the browser in at the end of a login records: the levels the login reached,
/// the ACR they map to, the identity provider session it came through, and when it
/// authenticated the user.
pub(super) struct Signing {
    pub(super) achieved: Achievement,
    pub(super) acr: AcrValue,
    pub(super) broker: Option<BrokerSession>,
    pub(super) authenticated_at: Timestamp,
    /// The login's notes its client session keeps.
    pub(super) notes: StringMap,
}

impl Signing {
    pub(super) fn completion<'a>(
        &'a self,
        browser: Browser<'a>,
        client: &'a Client,
        session: &'a AuthenticationSession,
        user: &'a User,
        sso: Option<&'a UserSession>,
        cookie: &'a SecretHash,
    ) -> Completion<'a> {
        Completion {
            tx: browser.tx,
            realm: browser.realm,
            client,
            session,
            user,
            sso,
            ip_address: browser.ip_address,
            user_agent: browser.user_agent,
            remember_me: session.notes.contains_key(note::REMEMBER_ME),
            sign_in: &self.achieved.sign_in,
            acr: Some(self.acr.as_str()),
            broker: self.broker.as_ref(),
            notes: &self.notes,
            user_session_notes: &session.user_session_notes,
            browser: cookie,
            authenticated_at: self.authenticated_at,
            now: browser.issuer.now,
        }
    }
}

impl LoginService {
    pub(super) async fn signing(
        &self,
        browser: Browser<'_>,
        client: &Client,
        session: &AuthenticationSession,
        sso: Option<&UserSession>,
    ) -> LoginResult<Signing> {
        let flow = self.flow(browser, client, LoginFlow::of(session)).await?;
        let achieved = Achievement::of(&self.levels(&flow)?, sso, session, browser.issuer.now);
        let acr = client
            .acr_levels(browser.realm)
            .acr_of(achieved.level, session.request.acr.values());
        let authenticated_at = authenticated_at(
            &achieved.sign_in,
            provider_authenticated_at(session),
            browser.issuer.now,
        );
        Ok(Signing {
            achieved,
            acr,
            broker: broker_session(session),
            authenticated_at,
            notes: session
                .notes
                .iter()
                .filter(|(key, _)| note::FOR_CLIENT_SESSION.contains(&key.as_str()))
                .map(|(key, value)| (key.clone(), value.clone()))
                .collect(),
        })
    }

    /// Signs the browser in as `user` without answering the client and ends the authentication
    /// session: the single sign-on session, refreshed or new, and the cookie naming it.
    pub(crate) async fn sign_in(
        &self,
        browser: Browser<'_>,
        client: &Client,
        session: &AuthenticationSession,
        user: &User,
        sso: Option<&UserSession>,
    ) -> LoginResult<(UserSession, Option<Identity>)> {
        let signing = self.signing(browser, client, session, sso).await?;
        let secret = SsoSecret::generate()?;
        let user_session = establish_session(&signing.completion(
            browser,
            client,
            session,
            user,
            sso,
            secret.hash(),
        ))
        .await?;
        browser
            .tx
            .authentication_sessions()
            .delete(browser.realm.context(), session.id)
            .await?;
        let identity = identity_of(browser, &user_session, &secret);
        Ok((user_session, identity))
    }
}

/// When the login authenticated the user: `now`, or, for a login that verified nothing here,
/// when the identity provider says it did, never later than `now`.
fn authenticated_at(sign_in: &SignIn, provider: Option<Timestamp>, now: Timestamp) -> Timestamp {
    let verified_here = match sign_in {
        SignIn::Fresh(assurance) | SignIn::StepUp(assurance) => !assurance.methods.is_empty(),
        SignIn::SingleSignOn => true,
    };
    provider
        .filter(|_| !verified_here)
        .map_or(now, |at| at.min(now))
}

#[cfg(test)]
mod tests {
    use chrono::{TimeDelta, Utc};
    use kc_model::{Assurance, AuthenticationMethod};

    use super::*;

    #[test]
    fn logins_only_a_provider_authenticated_take_its_time_never_a_later_one() {
        let now = Utc::now();
        let earlier = now - TimeDelta::hours(3);
        let brokered = SignIn::Fresh(Assurance::default());
        assert_eq!(authenticated_at(&brokered, Some(earlier), now), earlier);
        assert_eq!(authenticated_at(&brokered, None, now), now);
        assert_eq!(
            authenticated_at(&brokered, Some(now + TimeDelta::hours(1)), now),
            now
        );
        let verified =
            SignIn::Fresh(Assurance::default().with_method(AuthenticationMethod::Password));
        assert_eq!(authenticated_at(&verified, Some(earlier), now), now);
    }
}
