use kc_authn::requested_action_status;
use kc_model::{AuthenticationSession, Client, EventKind, StringMap, User, UserSession};
use kc_oidc::authorize::{Completion, complete, sign_in};
use kc_oidc::logout::LoggedOut;
use kc_oidc::vocabulary::param;

use crate::error::LoginResult;
use crate::identity::SsoSecret;
use crate::saml;
use crate::vocabulary::note;

use super::LoginService;
use super::authorize::responded;
use super::browser::{Browser, Cookies};
use super::identify::identity_of;
use super::login::Login;

pub(crate) fn with_value(
    session: AuthenticationSession,
    key: &str,
    value: &str,
) -> AuthenticationSession {
    AuthenticationSession {
        notes: session
            .notes
            .into_iter()
            .chain([(key.to_owned(), value.to_owned())])
            .collect(),
        ..session
    }
}

pub(crate) fn with_note(session: AuthenticationSession, key: &str) -> AuthenticationSession {
    with_value(session, key, note::SET)
}

impl LoginService {
    pub(super) async fn finish(
        &self,
        browser: Browser<'_>,
        client: &Client,
        session: &AuthenticationSession,
        user: &User,
        sso: Option<&UserSession>,
    ) -> LoginResult<Login> {
        let signing = self.signing(browser, client, session, sso).await?;
        let secret = SsoSecret::generate()?;
        let completion = signing.completion(browser, client, session, user, sso, secret.hash());
        if let Some(user_code) = session.notes.get(note::DEVICE_USER_CODE) {
            return self
                .approve_device(browser, client, &completion, user_code, &secret)
                .await;
        }
        let (user_session, outcome) = if let Some(request) = session.request.saml() {
            let named = saml::named(browser, client, request, user)?;
            let notes: StringMap = signing
                .notes
                .clone()
                .into_iter()
                .chain(named.as_ref().ok().into_iter().flat_map(saml::noted))
                .collect();
            let completion = Completion {
                notes: &notes,
                ..completion
            };
            let signed = sign_in(&completion, &request.consumer, None).await?;
            browser
                .tx
                .authentication_sessions()
                .delete(browser.realm.context(), session.id)
                .await?;
            let outcome = match named {
                Ok(name_id) => {
                    let signed_user = saml::SignedUser {
                        signed: &signed,
                        user,
                        acr: signing.acr.as_str(),
                        notes: &notes,
                        name_id: &name_id,
                    };
                    saml::answer(browser, client, request, signed_user).await?
                }
                Err(failure) => failure,
            };
            (signed.user_session, outcome)
        } else {
            let completed = complete(completion).await?;
            let action = session
                .request
                .action
                .as_ref()
                .zip(requested_action_status(session));
            let reported = action.map_or_else(Vec::new, |(action, status)| {
                vec![
                    (param::ACTION, action.alias.to_string()),
                    (param::ACTION_STATUS, status.as_str().to_owned()),
                ]
            });
            let outcome = responded(completed.target.success_with(
                &browser.responder(),
                completed.code.expose(),
                reported,
            ));
            (completed.user_session, outcome)
        };
        let identity = identity_of(browser, &user_session, &secret);
        let event = self
            .event(
                browser,
                &client.client_id,
                EventKind::Login,
                Some(user.id),
                Some(user_session.id),
                None,
            )
            .await?;
        Ok(Login {
            outcome,
            cookies: Cookies {
                binding: None,
                identity,
                restart: None,
            },
            events: vec![event],
            mails: Vec::new(),
            cancellable: false,
            restartable: false,
            another_way: false,
            locales: Vec::new(),
            flow: None,
            organization: None,
            logged_out: LoggedOut::default(),
        })
    }
}
