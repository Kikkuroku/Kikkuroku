//! Codes and refresh tokens keep to the scopes and the `acr` of their own authorization,
//! whatever the client session was authorized for since.

use std::collections::BTreeSet;

use chrono::Utc;
use kc_model::vocabulary::separator::SPACE_DELIMITED;
use kc_model::vocabulary::{claim, scope};
use kc_model::{ClientScopeId, ClientSession, Timestamp};
use kc_oidc::grant::AuthorizationCode;
use kc_oidc::vocabulary::note;
use kc_oidc::{AccessToken, TokenResponse, verify};
use serde_json::json;

use super::grants::{Fixture, Login, VERIFIER, code_for, code_params, login, store_code};

const FIRST_ACR: &str = "1";
const STEPPED_UP_ACR: &str = "2";

/// The ids of the realm's scopes `named`.
async fn scope_ids(f: &Fixture, named: &[&str]) -> BTreeSet<ClientScopeId> {
    f.create(async |tx| {
        tx.client_scopes()
            .list(f.realm.context())
            .await
            .unwrap()
            .into_iter()
            .filter(|scope| named.contains(&scope.name.as_str()))
            .map(|scope| scope.id)
            .collect()
    })
    .await
}

/// A further authorization of the login's client in its session, for `scopes` at `acr`.
async fn authorize_again(
    f: &Fixture,
    login: &Login,
    scopes: BTreeSet<ClientScopeId>,
    acr: &str,
    now: Timestamp,
) {
    f.create(async |tx| {
        let kept = tx
            .client_sessions()
            .get(f.realm.context(), login.session.id, login.client.id, now)
            .await
            .unwrap()
            .unwrap();
        tx.client_sessions()
            .put(ClientSession {
                scopes,
                notes: [(note::ACR.to_owned(), acr.to_owned())].into(),
                ..kept
            })
            .await
            .unwrap();
    })
    .await;
}

/// The code of an authorization for `scopes` at the first `acr`.
async fn code_of(
    f: &Fixture,
    login: &Login,
    scopes: &BTreeSet<ClientScopeId>,
    now: Timestamp,
) -> String {
    let code = AuthorizationCode {
        scopes: Some(scopes.clone()),
        acr: Some(FIRST_ACR.to_owned()),
        ..code_for(login)
    };
    store_code(f, code, now).await
}

/// Whether the `scope` of a response names `profile`, the scope only the wider authorization
/// granted.
fn names_profile(scope: &str) -> bool {
    scope
        .split(SPACE_DELIMITED)
        .any(|name| name == scope::PROFILE)
}

async fn access_token(f: &Fixture, response: &TokenResponse) -> AccessToken {
    verify(&response.access_token, f.keys().await.as_ref()).unwrap()
}

#[tokio::test]
async fn refresh_tokens_keep_to_the_scopes_and_acr_of_their_own_authorization() {
    let f = Fixture::new().await;
    let now = Utc::now();
    let login = login(&f, now, &[]).await;
    let narrow = scope_ids(&f, &[scope::ACR, scope::EMAIL]).await;
    let wide = scope_ids(&f, &[scope::ACR, scope::EMAIL, scope::PROFILE]).await;

    authorize_again(&f, &login, narrow.clone(), FIRST_ACR, now).await;
    let code = code_of(&f, &login, &narrow, now).await;
    let first = f
        .token(&login.client, &code_params(&code, VERIFIER), now)
        .await
        .unwrap();
    assert!(!names_profile(&first.scope));

    authorize_again(&f, &login, wide, STEPPED_UP_ACR, now).await;
    let refreshed = f
        .refresh(&login.client, first.refresh_token.as_deref().unwrap(), now)
        .await
        .unwrap();
    assert!(
        !names_profile(&refreshed.scope),
        "a later, wider authorization widens no earlier grant"
    );
    let token = access_token(&f, &refreshed).await;
    assert!(!token.claims.contains_key(claim::PREFERRED_USERNAME));
    assert_eq!(
        token.claims[claim::ACR],
        json!(FIRST_ACR),
        "the token took no part in the step-up"
    );

    let again = f
        .refresh(
            &login.client,
            refreshed.refresh_token.as_deref().unwrap(),
            now,
        )
        .await
        .unwrap();
    assert!(!names_profile(&again.scope));
    assert_eq!(
        access_token(&f, &again).await.claims[claim::ACR],
        json!(FIRST_ACR)
    );
}

#[tokio::test]
async fn codes_keep_to_the_scopes_of_their_own_authorization() {
    let f = Fixture::new().await;
    let now = Utc::now();
    let login = login(&f, now, &[]).await;
    let narrow = scope_ids(&f, &[scope::ACR, scope::EMAIL]).await;
    let wide = scope_ids(&f, &[scope::ACR, scope::EMAIL, scope::PROFILE]).await;

    authorize_again(&f, &login, narrow.clone(), FIRST_ACR, now).await;
    let narrow_code = code_of(&f, &login, &narrow, now).await;
    authorize_again(&f, &login, wide.clone(), STEPPED_UP_ACR, now).await;
    let wide_code = code_of(&f, &login, &wide, now).await;

    let redeem = async |code: String| {
        f.token(&login.client, &code_params(&code, VERIFIER), now)
            .await
            .unwrap()
            .scope
    };
    assert!(!names_profile(&redeem(narrow_code).await));
    assert!(names_profile(&redeem(wide_code).await));
}
