use crate::common::{Fixture, Jar, PASSWORD, query_value};
use kc_authn::vocabulary::field;
use kc_authn::{Form, Message};
use kc_crypto::s256_challenge;
use kc_login::Posted;
use kc_login::{Login, Outcome};
use kc_model::{AuthenticationSessionId, HeadlessLogin, OidcSettings};
use kc_oidc::Params;
use kc_oidc::vocabulary::{param, pkce, response_type};
use kc_storage::Store;

use crate::common::{REDIRECT_URI, VERIFIER};

const CLIENT: &str = "spa";

fn credentials() -> Form {
    Form::new([
        (field::USERNAME.to_owned(), "jane".to_owned()),
        (field::PASSWORD.to_owned(), PASSWORD.to_owned()),
    ])
}

fn session_of(login: &Login) -> AuthenticationSessionId {
    match &login.outcome {
        Outcome::Page { session, .. } => *session,
        other => panic!("a page was expected, got {other:?}"),
    }
}

/// The step and token of the page or challenge `login` shows.
fn posted_of(login: &Login) -> Posted {
    match &login.outcome {
        Outcome::Page { step, token, .. } => Posted {
            step: *step,
            token: token.clone(),
        },
        other => panic!("a page was expected, got {other:?}"),
    }
}

/// Answers the login's challenge as the headless API does, proving it with `posted`.
async fn answer_with(f: &Fixture, jar: &Jar, login: &Login, posted: &Posted) -> Login {
    let session = session_of(login);
    f.with_browser(jar, async |browser| {
        Box::pin(f.service.answer(browser, session, posted, credentials()))
            .await
            .unwrap()
    })
    .await
}

/// Answers the login's challenge over the headless API with the challenge's own token.
async fn answer_headless(f: &Fixture, jar: &Jar, login: &Login) -> Login {
    answer_with(f, jar, login, &posted_of(login)).await
}

fn refused(login: &Login) -> bool {
    matches!(login.outcome, Outcome::Error(Message::InvalidRequest))
}

#[tokio::test]
async fn logins_started_with_pages_are_not_answered_without_the_page_token() {
    let f = Fixture::new().await;
    let started = f.authorize(&Jar::default(), CLIENT, &[]).await;
    let jar = Jar::default().absorb(&started);
    let answered = answer_headless(&f, &jar, &started).await;
    assert!(refused(&answered), "{:?}", answered.outcome);

    let done = f.answer(&jar, &started, PASSWORD).await;
    assert!(
        query_value(&done, param::CODE).is_some(),
        "the refused answer left the session where it was"
    );
}

/// Turns headless login of the client on or off.
async fn headless(f: &Fixture, setting: HeadlessLogin) {
    let tx = f.store.begin(f.tenant.context()).await.unwrap();
    let client = tx
        .clients()
        .get_by_client_id(f.realm.context(), &CLIENT.parse().unwrap())
        .await
        .unwrap()
        .unwrap();
    let settings = OidcSettings {
        headless_login: setting,
        ..client.oidc().unwrap().clone()
    };
    tx.clients()
        .update(client.with_oidc(settings))
        .await
        .unwrap();
    tx.commit().await.unwrap();
}

/// Starts a login of the client over the headless API.
async fn start_headless(f: &Fixture, jar: &Jar) -> Login {
    let challenge = s256_challenge(VERIFIER);
    let params = Params::parse(
        [
            (param::CLIENT_ID, CLIENT),
            (param::RESPONSE_TYPE, response_type::CODE),
            (param::REDIRECT_URI, REDIRECT_URI),
            (param::SCOPE, "openid"),
            (param::CODE_CHALLENGE, challenge.as_str()),
            (param::CODE_CHALLENGE_METHOD, pkce::S256),
        ]
        .map(|(name, value)| (name.to_owned(), value.to_owned())),
    )
    .unwrap();
    f.with_browser(jar, async |browser| {
        Box::pin(f.service.authorize_headless(browser, &params))
            .await
            .unwrap()
    })
    .await
}

#[tokio::test]
async fn headless_logins_are_answered_over_the_headless_api_only() {
    let f = Fixture::new().await;
    headless(&f, HeadlessLogin::Enabled).await;
    let started = start_headless(&f, &Jar::default()).await;
    let jar = Jar::default().absorb(&started);

    let Outcome::Page {
        session,
        step,
        token,
        ..
    } = &started.outcome
    else {
        panic!("a challenge was expected, got {:?}", started.outcome)
    };
    let posted = Posted {
        step: *step,
        token: token.clone(),
    };
    let as_page = f.post(&jar, *session, &posted, credentials()).await;
    assert!(refused(&as_page), "{:?}", as_page.outcome);

    let done = answer_headless(&f, &jar, &started).await;
    assert!(query_value(&done, param::CODE).is_some());
}

#[tokio::test]
async fn turning_headless_login_off_stops_logins_in_flight() {
    let f = Fixture::new().await;
    headless(&f, HeadlessLogin::Enabled).await;
    let started = start_headless(&f, &Jar::default()).await;
    let jar = Jar::default().absorb(&started);
    headless(&f, HeadlessLogin::Disabled).await;
    let answered = answer_headless(&f, &jar, &started).await;
    assert!(refused(&answered), "{:?}", answered.outcome);
}

#[tokio::test]
async fn browser_logins_of_headless_clients_keep_the_page_token() {
    let f = Fixture::new().await;
    headless(&f, HeadlessLogin::Enabled).await;
    let started = f.authorize(&Jar::default(), CLIENT, &[]).await;
    let jar = Jar::default().absorb(&started);
    let answered = answer_headless(&f, &jar, &started).await;
    assert!(refused(&answered), "{:?}", answered.outcome);
}

const FORGED: &str = "forged";

#[tokio::test]
async fn headless_answers_need_the_token_of_their_challenge() {
    let f = Fixture::new().await;
    headless(&f, HeadlessLogin::Enabled).await;
    let started = start_headless(&f, &Jar::default()).await;
    let jar = Jar::default().absorb(&started);
    let forged = Posted {
        token: kc_login::FormToken::new(FORGED),
        ..posted_of(&started)
    };
    let refused_answer = answer_with(&f, &jar, &started, &forged).await;
    assert!(refused(&refused_answer), "{:?}", refused_answer.outcome);

    let done = answer_headless(&f, &jar, &started).await;
    assert!(query_value(&done, param::CODE).is_some());
}

const PROVIDER: &str = "corp";

#[tokio::test]
async fn headless_logins_are_not_taken_over_by_the_browser_routes_of_brokering() {
    let f = Fixture::new().await;
    headless(&f, HeadlessLogin::Enabled).await;
    let started = start_headless(&f, &Jar::default()).await;
    let jar = Jar::default().absorb(&started);
    let session = session_of(&started);
    let through_provider = f
        .with_browser(&jar, async |browser| {
            Box::pin(
                f.service
                    .broker_login(browser, session, &PROVIDER.parse().unwrap()),
            )
            .await
            .unwrap()
        })
        .await;
    assert!(refused(&through_provider), "{:?}", through_provider.outcome);

    let done = answer_headless(&f, &jar, &started).await;
    assert!(
        query_value(&done, param::CODE).is_some(),
        "the refused request left the login where it was"
    );
}
