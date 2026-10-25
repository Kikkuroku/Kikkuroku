mod common;

use common::{Fixture, Jar, PASSWORD, query_value};
use kc_model::{KeyAlgorithm, UserId};
use kc_oidc::vocabulary::{param, prompt};
use kc_oidc::{IdToken, sign};

const CLIENT: &str = "spa";
const OTHER_CLIENT: &str = "other";
const LOGIN_REQUIRED: &str = "login_required";
const INVALID_REQUEST: &str = "invalid_request";
const NOT_A_TOKEN: &str = "not-a-token";

/// A browser signed in to `client`, and the ID token it got.
async fn signed_in(f: &Fixture, client: &str) -> (Jar, String) {
    let started = f.authorize(&Jar::default(), client, &[]).await;
    let jar = Jar::default().absorb(&started);
    let done = f.answer(&jar, &started, PASSWORD).await;
    let code = query_value(&done, param::CODE).expect("a code");
    let id_token = f.tokens(client, &code).await.id_token.expect("an ID token");
    (jar.absorb(&done), id_token)
}

async fn silently(
    f: &Fixture,
    jar: &Jar,
    client: &str,
    hint: &str,
) -> (Option<String>, Option<String>) {
    let answered = f
        .authorize(
            jar,
            client,
            &[(param::PROMPT, prompt::NONE), (param::ID_TOKEN_HINT, hint)],
        )
        .await;
    (
        query_value(&answered, param::CODE),
        query_value(&answered, param::ERROR),
    )
}

#[tokio::test]
async fn silent_logins_need_the_hinted_user_signed_in() {
    let f = Fixture::new().await;
    let (jar, id_token) = signed_in(&f, CLIENT).await;

    let (code, error) = silently(&f, &jar, CLIENT, &id_token).await;
    assert!(code.is_some(), "{error:?}");

    let keys = f.keys().await;
    let claims: IdToken = kc_oidc::verify(&id_token, &keys).unwrap();
    let someone_else = sign(
        &IdToken {
            sub: UserId::generate(),
            ..claims
        },
        keys.signer(KeyAlgorithm::Rs256).unwrap(),
    )
    .unwrap();
    let (code, error) = silently(&f, &jar, CLIENT, &someone_else).await;
    assert_eq!(code, None);
    assert_eq!(error.as_deref(), Some(LOGIN_REQUIRED));
}

#[tokio::test]
async fn hints_must_be_id_tokens_issued_to_the_client() {
    let f = Fixture::new().await;
    let (jar, id_token) = signed_in(&f, CLIENT).await;
    for (client, hint) in [(CLIENT, NOT_A_TOKEN), (OTHER_CLIENT, id_token.as_str())] {
        let (code, error) = silently(&f, &jar, client, hint).await;
        assert_eq!(code, None);
        assert_eq!(error.as_deref(), Some(INVALID_REQUEST), "{client}");
    }
}
