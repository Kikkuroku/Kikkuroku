//! Tokens of providers that store them, kept on the user's link.

use kc_authn::{Form, Page};
use kc_broker::ProviderTokens;
use kc_broker::vocabulary::note;
use kc_login::Outcome;
use kc_model::IdentityProvider;
use kc_model::vocabulary::attribute;
use kc_storage::Store;
use serde_json::json;

use super::{
    ALIAS, FAMILY_NAME, Fixture, GIVEN_NAME, JANE, JANE_EMAIL, code, complete, upstream_user,
};

/// What the fake provider's access tokens start with, before the subject.
const ACCESS_TOKEN_PREFIX: &str = "at.";

impl Fixture {
    /// The fixture whose provider stores tokens when `store` says so.
    pub(super) async fn storing_tokens(self, store: bool) -> Self {
        let tx = self.store.begin(self.tenant.context()).await.unwrap();
        let provider = tx
            .identity_providers()
            .get_by_alias(self.realm.context(), &ALIAS.parse().unwrap())
            .await
            .unwrap()
            .unwrap();
        tx.identity_providers()
            .update(IdentityProvider {
                store_token: store,
                ..provider
            })
            .await
            .unwrap();
        tx.commit().await.unwrap();
        self
    }

    /// The tokens the link of `subject` keeps.
    pub(super) async fn stored_tokens(&self, subject: &str) -> Option<ProviderTokens> {
        let tx = self.store.begin(self.tenant.context()).await.unwrap();
        let link = tx
            .federated_identities()
            .get_by_subject(self.realm.context(), &ALIAS.parse().unwrap(), subject)
            .await
            .unwrap()
            .unwrap();
        tx.rollback().await.unwrap();
        link.token
            .map(|token| ProviderTokens::from_stored(&token).unwrap())
    }

    /// Signs `subject` in through the provider; the login ends with a code.
    pub(super) async fn signs_in(&self, subject: &str) {
        let (jar, answer) = self.at_provider(subject).await;
        let done = self.callback(&jar, &answer).await;
        assert!(
            code(&done).is_some(),
            "a code expected, got {:?}",
            done.outcome
        );
    }
}

#[tokio::test]
async fn providers_storing_tokens_keep_them_on_the_link() {
    let f = Fixture::new(upstream_user(complete("u-20", JANE, JANE_EMAIL)))
        .await
        .storing_tokens(true)
        .await;
    f.signs_in("u-20").await;
    let tokens = f.stored_tokens("u-20").await.expect("stored tokens");
    assert_eq!(
        tokens.access_token.expose(),
        [ACCESS_TOKEN_PREFIX, "u-20"].concat()
    );
    assert!(tokens.id_token.is_some());
    assert!(tokens.expires_at.is_some());
}

#[tokio::test]
async fn a_reviewed_first_login_keeps_the_tokens_until_the_account_is_created() {
    let f = Fixture::new(upstream_user(json!({ "sub": "u-21", "email": JANE_EMAIL })))
        .await
        .storing_tokens(true)
        .await;
    let (jar, answer) = f.at_provider("u-21").await;
    let asked = f.callback(&jar, &answer).await;
    let Outcome::Page {
        page: Page::ReviewProfile { .. },
        session,
        ..
    } = &asked.outcome
    else {
        panic!("the profile page expected, got {:?}", asked.outcome)
    };
    let tx = f.store.begin(f.tenant.context()).await.unwrap();
    let waiting = tx
        .authentication_sessions()
        .get(f.realm.context(), *session, kc_model::Timestamp::now())
        .await
        .unwrap()
        .unwrap();
    tx.rollback().await.unwrap();
    let access_token = [ACCESS_TOKEN_PREFIX, "u-21"].concat();
    assert!(
        !serde_json::to_string(&waiting.notes)
            .unwrap()
            .contains(&access_token),
        "no token among the plain notes"
    );
    assert!(waiting.secret_notes.contains_key(note::FIRST_LOGIN_TOKENS));
    let profile = Form::new(
        [
            (attribute::USERNAME, JANE),
            (attribute::EMAIL, JANE_EMAIL),
            (attribute::FIRST_NAME, GIVEN_NAME),
            (attribute::LAST_NAME, FAMILY_NAME),
        ]
        .map(|(name, value)| (name.to_owned(), value.to_owned())),
    );
    let done = f.answer(&jar, *session, profile).await;
    assert!(
        code(&done).is_some(),
        "a code expected, got {:?}",
        done.outcome
    );
    assert_eq!(
        f.stored_tokens("u-21")
            .await
            .map(|tokens| tokens.access_token),
        Some(kc_model::Secret::new(
            [ACCESS_TOKEN_PREFIX, "u-21"].concat()
        ))
    );
}

#[tokio::test]
async fn providers_that_stop_storing_tokens_drop_them_at_the_next_login() {
    let f = Fixture::new(upstream_user(complete("u-22", JANE, JANE_EMAIL)))
        .await
        .storing_tokens(true)
        .await;
    f.signs_in("u-22").await;
    assert!(f.stored_tokens("u-22").await.is_some());
    let f = f.storing_tokens(false).await;
    f.signs_in("u-22").await;
    assert_eq!(f.stored_tokens("u-22").await, None);

    let quiet = Fixture::new(upstream_user(complete("u-23", JANE, JANE_EMAIL))).await;
    quiet.signs_in("u-23").await;
    assert_eq!(
        quiet.stored_tokens("u-23").await,
        None,
        "not stored by default"
    );
}
