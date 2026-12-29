//! Refresh tokens of public clients under the realm's default policy, which lets them be used
//! again (RFC 9700 section 4.14.2).

use kc_model::vocabulary::scope;
use kc_model::{GrantType, TimeDelta, Timestamp};
use kc_oidc::Reason;
use kc_oidc::vocabulary::param;

use super::grants::{
    DPOP_KEY, Fixture, VERIFIER, code_params, dpop_key, issue_code, login, reason, store_code,
};
use super::introspection::confidential_login;

#[tokio::test]
async fn a_public_client_s_unbound_refresh_tokens_rotate_and_reuse_ends_their_family() {
    let f = Fixture::new().await;
    let now = Timestamp::now();
    let login = login(&f, now, &[]).await;
    assert!(login.client.is_public());
    let code = issue_code(&f, &login, now).await;
    let first = f
        .token(&login.client, &code_params(&code, VERIFIER), now)
        .await
        .unwrap()
        .refresh_token
        .unwrap();
    let later = now + TimeDelta::seconds(5);
    let second = f
        .refresh(&login.client, &first, later)
        .await
        .unwrap()
        .refresh_token
        .unwrap();

    assert_eq!(
        reason(f.refresh(&login.client, &first, later).await),
        Reason::StaleRefreshToken,
        "a stolen token used after its owner refreshed"
    );
    assert_eq!(
        reason(f.refresh(&login.client, &second, later).await),
        Reason::StaleRefreshToken,
        "the newest token went with its family"
    );
}

#[tokio::test]
async fn each_code_starts_a_family_of_its_own() {
    let f = Fixture::new().await;
    let now = Timestamp::now();
    let login = login(&f, now, &[]).await;
    let exchanged = |code: String| {
        let client = login.client.clone();
        let f = &f;
        async move {
            f.token(&client, &code_params(&code, VERIFIER), now)
                .await
                .unwrap()
                .refresh_token
                .unwrap()
        }
    };
    let tab = exchanged(issue_code(&f, &login, now).await).await;
    let other_tab = exchanged(issue_code(&f, &login, now).await).await;
    let refreshed = f.refresh(&login.client, &tab, now).await.unwrap();
    assert_eq!(
        reason(f.refresh(&login.client, &tab, now).await),
        Reason::StaleRefreshToken
    );
    assert_eq!(
        reason(
            f.refresh(
                &login.client,
                refreshed.refresh_token.as_deref().unwrap(),
                now
            )
            .await
        ),
        Reason::StaleRefreshToken,
        "the reused family is gone"
    );
    f.refresh(&login.client, &other_tab, now)
        .await
        .expect("the other family goes on");
}

#[tokio::test]
async fn refresh_tokens_a_key_binds_keep_the_realm_s_policy() {
    let f = Fixture::new().await;
    let now = Timestamp::now();
    let key = dpop_key(DPOP_KEY);
    let login = login(&f, now, &[]).await;
    let code = issue_code(&f, &login, now).await;
    let bound = f
        .bound_token(
            &login.client,
            &code_params(&code, VERIFIER),
            Some(&key),
            now,
        )
        .await
        .unwrap()
        .refresh_token
        .unwrap();
    let refreshing = [
        (param::GRANT_TYPE, GrantType::RefreshToken.as_str()),
        (param::REFRESH_TOKEN, bound.as_str()),
    ];
    for _ in 0..2 {
        f.bound_token(&login.client, &refreshing, Some(&key), now)
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn a_replayed_code_ends_its_reusable_refresh_tokens_too() {
    let f = Fixture::new().await;
    let now = Timestamp::now();
    let (login, other) = confidential_login(&f, now).await;
    assert!(!login.client.is_public());
    let code = issue_code(&f, &login, now).await;
    let stolen = f
        .token(&login.client, &code_params(&code, VERIFIER), now)
        .await
        .unwrap()
        .refresh_token
        .unwrap();
    for _ in 0..2 {
        f.refresh(&login.client, &stolen, now)
            .await
            .expect("the realm's default policy lets tokens be used again");
    }
    assert_eq!(
        reason(
            f.token(&login.client, &code_params(&code, VERIFIER), now)
                .await
        ),
        Reason::ReplayedCode
    );
    assert_eq!(
        reason(f.refresh(&login.client, &stolen, now).await),
        Reason::StaleRefreshToken
    );
    assert_eq!(
        reason(f.refresh(&login.client, &stolen, now).await),
        Reason::StaleRefreshToken,
        "a refused token does not start its family again"
    );
    f.refresh(&login.client, &other, now)
        .await
        .expect("tokens of other codes stay");
}

#[tokio::test]
async fn offline_tokens_of_one_login_keep_their_families_apart() {
    let f = Fixture::new().await;
    let now = Timestamp::now();
    let login = login(&f, now, &[scope::OFFLINE_ACCESS]).await;
    let exchanged = async || {
        let code = store_code(&f, super::grants::code_for(&login), now).await;
        f.token(&login.client, &code_params(&code, VERIFIER), now)
            .await
            .unwrap()
            .refresh_token
            .unwrap()
    };
    let (tab, other_tab) = (exchanged().await, exchanged().await);
    f.refresh(&login.client, &tab, now)
        .await
        .expect("a second offline token leaves the first its family");
    f.refresh(&login.client, &other_tab, now).await.unwrap();
}
