use crate::application_actions::signed_in;
use crate::common::{Fixture, Jar, PASSWORD, complete_profile, query_value};
use kc_authn::Form;
use kc_authn::vocabulary::field;
use kc_crypto::PasswordHashing;
use kc_login::SsoCookie;
use kc_model::{Credential, CredentialData, CredentialId, Timestamp, User, UserId, UserSession};
use kc_oidc::vocabulary::{param, prompt};
use kc_storage::Store;

const JOE: &str = "joe";
const JOE_EMAIL: &str = "joe@example.com";
const CLIENT: &str = "other";

async fn joe(f: &Fixture) -> User {
    let now = Timestamp::now();
    let tx = f.store.begin(f.tenant.context()).await.unwrap();
    let user = tx
        .users()
        .create(complete_profile(
            User::new(
                UserId::generate(),
                f.realm.context(),
                JOE.parse().unwrap(),
                now,
            )
            .with_email(JOE_EMAIL.parse().unwrap(), true),
        ))
        .await
        .unwrap();
    tx.credentials()
        .create(Credential::new(
            CredentialId::generate(),
            f.realm.context(),
            user.id,
            CredentialData::Password(PasswordHashing::default().hash(PASSWORD).unwrap()),
            now,
        ))
        .await
        .unwrap();
    tx.commit().await.unwrap();
    user
}

/// The live user session the jar's identity cookie names.
async fn session_of(f: &Fixture, jar: &Jar) -> Option<UserSession> {
    let cookie = SsoCookie::parse(jar.identity.as_deref().unwrap()).unwrap();
    let tx = f.store.begin(f.tenant.context()).await.unwrap();
    let session = tx
        .user_sessions()
        .get(f.realm.context(), cookie.session, Timestamp::now())
        .await
        .unwrap();
    tx.rollback().await.unwrap();
    session
}

/// Signs `username` in again in the browser of `jar`, which is asked to authenticate.
async fn sign_in_again(f: &Fixture, jar: &Jar, username: &str) -> Jar {
    let asked = f
        .authorize(jar, CLIENT, &[(param::PROMPT, prompt::LOGIN)])
        .await;
    let jar = jar.clone().absorb(&asked);
    let form = Form::new([
        (field::USERNAME.to_owned(), username.to_owned()),
        (field::PASSWORD.to_owned(), PASSWORD.to_owned()),
    ]);
    let done = f.submit(&jar, &asked, form).await;
    assert!(query_value(&done, param::CODE).is_some());
    jar.absorb(&done)
}

#[tokio::test]
async fn a_login_as_another_user_ends_the_session_the_browser_came_with() {
    let f = Fixture::new().await;
    let joe = joe(&f).await;
    let janes = signed_in(&f).await;
    let before = session_of(&f, &janes).await.expect("jane is signed in");
    assert_eq!(before.user_id, f.user.id);

    let joes = sign_in_again(&f, &janes, JOE).await;
    let now = session_of(&f, &joes).await.expect("joe is signed in");
    assert_eq!(now.user_id, joe.id);
    assert_ne!(now.id, before.id);
    assert!(
        session_of(&f, &janes).await.is_none(),
        "jane's session is left behind alive"
    );
}

#[tokio::test]
async fn a_login_as_the_same_user_keeps_the_session() {
    let f = Fixture::new().await;
    let jar = signed_in(&f).await;
    let before = session_of(&f, &jar).await.expect("jane is signed in");
    let again = sign_in_again(&f, &jar, "jane").await;
    let after = session_of(&f, &again).await.expect("jane is signed in");
    assert_eq!(after.id, before.id);
}
