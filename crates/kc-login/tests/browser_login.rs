mod common;

use chrono::Utc;
use common::{Fixture, ISSUER, Jar, PASSWORD, REDIRECT_URI, query_value};
use kc_authn::vocabulary::field;
use kc_authn::{Form, Message, Page};
use kc_crypto::base64url;
use kc_crypto::webauthn::testkit::SoftwareAuthenticator;
use kc_crypto::webauthn::{
    Ceremony, Challenge, CreationOptions, RelyingParty, UserEntity, register, user_handle,
};
use kc_login::{Logout, LogoutOutcome, Outcome};
use kc_model::{
    ClientIdentifier, Credential, CredentialData, CredentialId, EventKind, Realm, Secret,
};
use kc_oidc::vocabulary::{param, prompt, response_type};
use kc_oidc::{MapperRegistry, Params};
use kc_storage::Store;
use url::Url;

const ORIGIN: &str = "https://idp.example";

#[tokio::test]
async fn passwords_lead_to_codes_and_single_sign_on() {
    let f = Fixture::new().await;
    let started = f.authorize(&Jar::default(), "spa", &[]).await;
    let jar = Jar::default().absorb(&started);
    assert!(jar.binding.is_some());
    assert!(matches!(
        started.outcome,
        Outcome::Page {
            page: Page::Login { message: None, .. },
            ..
        }
    ));

    let retried = f.answer(&jar, &started, "nope").await;
    assert!(matches!(
        retried.outcome,
        Outcome::Page {
            page: Page::Login {
                message: Some(Message::InvalidCredentials),
                ..
            },
            ..
        }
    ));
    let done = f.answer(&jar, &retried, PASSWORD).await;
    assert_eq!(query_value(&done, param::STATE).as_deref(), Some("st"));
    assert_eq!(query_value(&done, param::ISSUER).as_deref(), Some(ISSUER));
    let code = query_value(&done, param::CODE).unwrap();
    let token = f.exchange("spa", &code).await;
    assert_eq!(token.claims["acr"], "1");
    let jar = jar.absorb(&done);
    assert!(jar.identity.is_some());

    let sso = f.authorize(&jar, "other", &[]).await;
    let code = query_value(&sso, param::CODE).expect("single sign-on issues a code at once");
    let token = f.exchange("other", &code).await;
    assert_eq!(token.claims["acr"], "0");

    let relogin = f
        .authorize(&jar, "other", &[(param::PROMPT, prompt::LOGIN)])
        .await;
    assert!(matches!(relogin.outcome, Outcome::Page { .. }));
}

#[tokio::test]
async fn prompt_none_without_a_session_reports_login_required() {
    let f = Fixture::new().await;
    let login = f
        .authorize(&Jar::default(), "spa", &[(param::PROMPT, prompt::NONE)])
        .await;
    assert_eq!(
        query_value(&login, param::ERROR).as_deref(),
        Some("login_required")
    );
}

#[tokio::test]
async fn answers_from_another_browser_are_refused() {
    let f = Fixture::new().await;
    let started = f.authorize(&Jar::default(), "spa", &[]).await;
    let stranger = Jar {
        binding: Some(Secret::new("not-the-browser")),
        identity: None,
        restart: None,
    };
    let refused = f.answer(&stranger, &started, PASSWORD).await;
    assert_eq!(refused.outcome, Outcome::Error(Message::SessionExpired));
}

#[tokio::test]
async fn untrusted_redirects_are_never_followed() {
    let f = Fixture::new().await;
    let params = Params::parse(
        [
            (param::CLIENT_ID, "spa"),
            (param::RESPONSE_TYPE, response_type::CODE),
            (param::REDIRECT_URI, "https://evil.example/cb"),
        ]
        .map(|(name, value)| (name.to_owned(), value.to_owned())),
    )
    .unwrap();
    let login = f
        .with_browser(&Jar::default(), async |browser| {
            Box::pin(f.service.authorize(browser, &params))
                .await
                .unwrap()
        })
        .await;
    assert_eq!(login.outcome, Outcome::Error(Message::InvalidRequest));
}

impl Fixture {
    async fn store_login_events(&self) {
        let tx = self.store.begin(self.tenant.context()).await.unwrap();
        let realm = tx
            .realms()
            .get(self.realm.context())
            .await
            .unwrap()
            .unwrap();
        tx.realms()
            .update(Realm {
                events: kc_model::realm::EventSettings {
                    login_events: Some(kc_model::realm::LoginEventStorage::default()),
                    ..realm.events.clone()
                },
                ..realm
            })
            .await
            .unwrap();
        tx.commit().await.unwrap();
    }

    async fn login_events(&self) -> Vec<kc_model::LoginEvent> {
        let tx = self.store.begin(self.tenant.context()).await.unwrap();
        let events = tx
            .events()
            .login_events(
                self.realm.context(),
                &kc_storage::LoginEventQuery::default(),
                kc_storage::Page::ALL,
            )
            .await
            .unwrap();
        tx.rollback().await.unwrap();
        events
    }

    /// A browser signed in to `spa`.
    async fn signed_in(&self) -> Jar {
        let started = self.authorize(&Jar::default(), "spa", &[]).await;
        let jar = Jar::default().absorb(&started);
        let done = self.answer(&jar, &started, PASSWORD).await;
        jar.absorb(&done)
    }

    async fn log_out(&self, jar: &Jar, params: &[(&str, &str)]) -> Logout {
        let params = Params::parse(
            params
                .iter()
                .map(|(name, value)| ((*name).to_owned(), (*value).to_owned())),
        )
        .unwrap();
        let registry = MapperRegistry::default();
        self.with_browser(jar, async |browser| {
            self.service
                .log_out(browser, &registry, &params)
                .await
                .unwrap()
        })
        .await
    }

    async fn confirm_log_out(&self, jar: &Jar, confirmation: &str) -> Logout {
        let registry = MapperRegistry::default();
        self.with_browser(jar, async |browser| {
            self.service
                .confirm_log_out(browser, &registry, confirmation)
                .await
                .unwrap()
        })
        .await
    }
}

#[tokio::test]
async fn failed_and_successful_logins_are_recorded() {
    let f = Fixture::new().await;
    f.store_login_events().await;

    let started = f.authorize(&Jar::default(), "spa", &[]).await;
    let jar = Jar::default().absorb(&started);
    let retried = f.answer(&jar, &started, "nope").await;
    assert_eq!(retried.events.len(), 1);
    let done = f.answer(&jar, &retried, PASSWORD).await;
    assert_eq!(done.events.len(), 1);

    let events = f.login_events().await;
    let errors: Vec<_> = events.iter().map(|event| event.error.as_deref()).collect();
    assert_eq!(errors, [None, Some("invalid_user_credentials")]);
}

#[tokio::test]
async fn logout_without_a_hint_is_confirmed_by_the_signed_in_browser_only() {
    let f = Fixture::new().await;
    f.store_login_events().await;
    let jar = Box::pin(f.signed_in()).await;
    let other = Box::pin(f.signed_in()).await;

    let asked = f.log_out(&jar, &[(param::CLIENT_ID, "spa")]).await;
    let LogoutOutcome::Confirm { confirmation } = &asked.outcome else {
        panic!("a confirmation was expected, got {:?}", asked.outcome)
    };
    assert_eq!(
        f.confirm_log_out(&other, confirmation).await.outcome,
        LogoutOutcome::Error(Message::InvalidRequest)
    );
    assert_eq!(
        f.confirm_log_out(&jar, "forged").await.outcome,
        LogoutOutcome::Error(Message::InvalidRequest)
    );

    let confirmed = f.confirm_log_out(&jar, confirmation).await;
    let LogoutOutcome::LoggedOut {
        logged_out,
        redirect: None,
    } = &confirmed.outcome
    else {
        panic!("a logout was expected, got {:?}", confirmed.outcome)
    };
    assert_eq!(logged_out.sessions.len(), 1);
    assert_eq!(confirmed.events.len(), 1);
    let logout = f
        .login_events()
        .await
        .into_iter()
        .find(|event| event.kind == EventKind::Logout)
        .expect("the logout is recorded");
    assert_eq!(logout.session_id, Some(logged_out.sessions[0].id));
    assert_eq!(
        logout.client_id.as_ref().map(ClientIdentifier::as_str),
        Some("spa")
    );

    let again = f
        .authorize(&jar, "spa", &[(param::PROMPT, prompt::NONE)])
        .await;
    assert_eq!(
        query_value(&again, param::ERROR).as_deref(),
        Some("login_required")
    );
    let signed_out = f.confirm_log_out(&jar, confirmation).await;
    assert!(matches!(
        signed_out.outcome,
        LogoutOutcome::LoggedOut { logged_out, .. } if logged_out.sessions.is_empty()
    ));
    let still_signed_in = f
        .authorize(&other, "spa", &[(param::PROMPT, prompt::NONE)])
        .await;
    assert!(query_value(&still_signed_in, param::CODE).is_some());
}

#[tokio::test]
async fn invalid_logout_requests_are_shown_an_error() {
    let f = Fixture::new().await;
    let jar = Box::pin(f.signed_in()).await;
    for params in [
        [(param::CLIENT_ID, "missing")],
        [(param::ID_TOKEN_HINT, "not-a-token")],
        [(param::POST_LOGOUT_REDIRECT_URI, REDIRECT_URI)],
    ] {
        assert_eq!(
            f.log_out(&jar, &params).await.outcome,
            LogoutOutcome::Error(Message::InvalidRequest)
        );
    }
}

fn consent(answer: &str) -> Form {
    Form::new([(field::CONSENT.to_owned(), answer.to_owned())])
}

#[tokio::test]
async fn clients_requiring_consent_ask_once() {
    let f = Fixture::new().await;
    let scope = [(param::SCOPE, "openid profile")];
    let started = f.authorize(&Jar::default(), "consenting", &scope).await;
    let jar = Jar::default().absorb(&started);
    let asked = f.answer(&jar, &started, PASSWORD).await;
    let Outcome::Page {
        page: Page::Consent { client, scopes },
        ..
    } = &asked.outcome
    else {
        panic!("consent expected, got {:?}", asked.outcome)
    };
    assert_eq!(client, "consenting");
    assert_ne!(scopes.len(), 0);
    let denied = f.submit(&jar, &asked, consent("deny")).await;
    assert_eq!(
        query_value(&denied, param::ERROR).as_deref(),
        Some("access_denied")
    );

    let started = f.authorize(&jar, "consenting", &scope).await;
    let asked = f.answer(&jar, &started, PASSWORD).await;
    let granted = f.submit(&jar, &asked, consent(field::CONSENT_ACCEPT)).await;
    assert!(query_value(&granted, param::CODE).is_some());
    let jar = jar.absorb(&granted);

    let again = f.authorize(&jar, "consenting", &scope).await;
    assert!(query_value(&again, param::CODE).is_some());
}

#[tokio::test]
async fn expired_logins_start_over_from_the_restart_cookie() {
    let f = Fixture::new().await;
    let started = f.authorize(&Jar::default(), "spa", &[]).await;
    let jar = Jar::default().absorb(&started);
    assert!(jar.restart.is_some());
    let Outcome::Page { session, .. } = &started.outcome else {
        panic!("login page expected")
    };
    let tx = f.store.begin(f.tenant.context()).await.unwrap();
    tx.authentication_sessions()
        .delete(f.realm.context(), *session)
        .await
        .unwrap();
    tx.commit().await.unwrap();

    let restarted = f.answer(&jar, &started, PASSWORD).await;
    let Outcome::Page { session: fresh, .. } = &restarted.outcome else {
        panic!("a fresh login page expected, got {:?}", restarted.outcome)
    };
    assert_ne!(fresh, session);
    let without_cookie = Jar {
        restart: None,
        ..jar.clone()
    };
    let expired = f.answer(&without_cookie, &started, PASSWORD).await;
    assert_eq!(expired.outcome, Outcome::Error(Message::SessionExpired));
}

#[tokio::test]
async fn remembered_users_get_a_persistent_identity_cookie() {
    let f = Fixture::new().await;
    let tx = f.store.begin(f.tenant.context()).await.unwrap();
    let realm = tx.realms().get(f.realm.context()).await.unwrap().unwrap();
    tx.realms()
        .update(Realm {
            sessions: kc_model::realm::SessionSettings {
                remember_me: kc_model::realm::RememberMe::Enabled(realm.sessions.sso),
                ..realm.sessions.clone()
            },
            ..realm
        })
        .await
        .unwrap();
    tx.commit().await.unwrap();

    let f = &f;
    let login = |remember: bool| async move {
        let started = f.authorize(&Jar::default(), "spa", &[]).await;
        let jar = Jar::default().absorb(&started);
        let fields = [
            Some((field::USERNAME.to_owned(), "jane".to_owned())),
            Some((field::PASSWORD.to_owned(), PASSWORD.to_owned())),
            remember.then(|| (field::REMEMBER_ME.to_owned(), field::CHECKED.to_owned())),
        ];
        let done = f
            .submit(&jar, &started, Form::new(fields.into_iter().flatten()))
            .await;
        done.cookies.identity.map(|identity| identity.persistent)
    };
    assert_eq!(Box::pin(login(true)).await, Some(true));
    assert_eq!(Box::pin(login(false)).await, Some(false));
}

#[tokio::test]
async fn passkeys_offered_on_the_login_page_lead_to_codes() {
    let f = Fixture::new().await;
    let tx = f.store.begin(f.tenant.context()).await.unwrap();
    let realm = tx.realms().get(f.realm.context()).await.unwrap().unwrap();
    let realm = tx
        .realms()
        .update(Realm {
            credentials: kc_model::realm::CredentialPolicies {
                passkeys_enabled: true,
                ..realm.credentials.clone()
            },
            ..realm
        })
        .await
        .unwrap();
    let user = tx
        .users()
        .get_by_username(realm.context(), &"jane".parse().unwrap())
        .await
        .unwrap()
        .unwrap();
    let authenticator = SoftwareAuthenticator::new();
    let policy = &realm.credentials.passwordless;
    let rp = RelyingParty::new(policy, &Url::parse(ISSUER).unwrap()).unwrap();
    let challenge = Challenge::generate().unwrap();
    let options = CreationOptions::new(
        policy,
        &rp,
        UserEntity::new(&user_handle(user.id), "jane", "jane"),
        &challenge,
        Vec::new(),
    );
    let passkey = register(
        Ceremony {
            policy,
            relying_party: &rp,
            challenge: &challenge,
        },
        &authenticator.register(&options, ORIGIN),
    )
    .unwrap();
    tx.credentials()
        .create(Credential::new(
            CredentialId::generate(),
            realm.context(),
            user.id,
            CredentialData::WebAuthn(kc_model::WebAuthnCredential {
                passkey: true,
                ..passkey
            }),
            Utc::now(),
        ))
        .await
        .unwrap();
    tx.commit().await.unwrap();

    let started = f.authorize(&Jar::default(), "spa", &[]).await;
    let jar = Jar::default().absorb(&started);
    let Outcome::Page {
        page: Page::Login {
            passkey: Some(options),
            ..
        },
        ..
    } = &started.outcome
    else {
        panic!(
            "the login page should offer passkeys, got {:?}",
            started.outcome
        );
    };
    let assertion = authenticator.assert(options, ORIGIN, Some(&user_handle(user.id)));
    let handle = assertion.user_handle.clone().unwrap();
    let form = Form::new(
        [
            (field::CREDENTIAL_ID, assertion.credential_id),
            (field::CLIENT_DATA_JSON, assertion.client_data_json),
            (field::AUTHENTICATOR_DATA, assertion.authenticator_data),
            (field::SIGNATURE, assertion.signature),
            (field::USER_HANDLE, handle),
        ]
        .map(|(name, bytes)| (name.to_owned(), base64url(&bytes))),
    );
    let done = f.submit(&jar, &started, form).await;
    let code = query_value(&done, param::CODE).unwrap();
    let token = f.exchange("spa", &code).await;
    assert_eq!(token.claims["sub"], user.id.to_string());
}
