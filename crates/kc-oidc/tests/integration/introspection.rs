//! What userinfo and introspection say about tokens of a session.

use kc_crypto::hash_secret;
use kc_model::realm::{RefreshTokenPolicy, TokenSettings};
use kc_model::vocabulary::{claim, scope};
use kc_model::{
    Client, ClientAuthentication, ClientSecret, GrantType, Realm, StoredSecret, TimeDelta,
    Timestamp, User,
};
use kc_oidc::endpoint::{EndpointContext, Presented, introspect, userinfo};
use kc_oidc::vocabulary::{param, token_type_hint};
use kc_oidc::{Claims, TokenResponse};
use serde_json::Value;

use super::grants::{Fixture, Login, SECRET, VERIFIER, backend, code_params, issue_code, login};

pub(super) async fn user_claims(
    f: &Fixture,
    client: &Client,
    access_token: &str,
    now: Timestamp,
) -> Claims {
    f.requesting(client, None, now, async |ctx| {
        let endpoint = EndpointContext {
            tx: ctx.tx,
            realm: ctx.realm,
            issuer: ctx.issuer,
            registry: ctx.registry,
        };
        userinfo(&endpoint, Presented::Bearer(access_token), None).await
    })
    .await
    .unwrap()
    .claims
}

pub(super) async fn introspected(
    f: &Fixture,
    caller: &Client,
    token: &str,
    hint: Option<&str>,
    now: Timestamp,
) -> Value {
    f.requesting(caller, None, now, async |ctx| {
        let endpoint = EndpointContext {
            tx: ctx.tx,
            realm: ctx.realm,
            issuer: ctx.issuer,
            registry: ctx.registry,
        };
        introspect(&endpoint, ctx.client, token, hint).await
    })
    .await
    .unwrap()
    .into_json()
}

async fn narrowed(
    f: &Fixture,
    client: &Client,
    refresh_token: &str,
    now: Timestamp,
) -> TokenResponse {
    let params = [
        (param::GRANT_TYPE, GrantType::RefreshToken.as_str()),
        (param::REFRESH_TOKEN, refresh_token),
        (param::SCOPE, scope::OPENID),
    ];
    f.token(client, &params, now).await.unwrap()
}

#[tokio::test]
async fn narrowed_tokens_answer_with_their_own_scopes_only() {
    let f = Fixture::new().await;
    let now = Timestamp::now();
    let (caller, _) = backend(&f, now).await;
    let login = login(&f, now, &[]).await;
    let code = issue_code(&f, &login, now).await;
    let whole = f
        .token(&login.client, &code_params(&code, VERIFIER), now)
        .await
        .unwrap();
    let claims = user_claims(&f, &login.client, &whole.access_token, now).await;
    assert_eq!(claims[claim::EMAIL], "jane@example.com");
    assert!(claims.contains_key(claim::PREFERRED_USERNAME));
    let reported = introspected(&f, &caller, &whole.access_token, None, now).await;
    assert_eq!(reported[claim::EMAIL], "jane@example.com");

    let later = now + TimeDelta::seconds(5);
    let narrow = narrowed(
        &f,
        &login.client,
        whole.refresh_token.as_deref().unwrap(),
        later,
    )
    .await;
    assert_eq!(narrow.scope, scope::OPENID);
    let claims = user_claims(&f, &login.client, &narrow.access_token, later).await;
    assert_eq!(claims[claim::SUBJECT], login.user.id.to_string());
    for shown in [claim::EMAIL, claim::NAME, claim::PREFERRED_USERNAME] {
        assert!(
            !claims.contains_key(shown),
            "a token narrowed to openid says nothing of the scopes it left: {shown}"
        );
    }
    let reported = introspected(&f, &caller, &narrow.access_token, None, later).await;
    assert_eq!(reported["active"], true);
    assert_eq!(reported["scope"], scope::OPENID);
    assert!(reported.get(claim::EMAIL).is_none());
    assert!(reported.get(claim::PREFERRED_USERNAME).is_none());
}

/// Jane signed in at a confidential client, with the refresh token of its code.
pub(super) async fn confidential_login(f: &Fixture, now: Timestamp) -> (Login, String) {
    let login = login(f, now, &[]).await;
    let client = login
        .client
        .clone()
        .with_authentication(ClientAuthentication::ClientSecret(ClientSecret::new(
            StoredSecret {
                hash: hash_secret(SECRET),
                expires_at: None,
            },
        )));
    let client = f
        .create(async |tx| tx.clients().update(client).await.unwrap())
        .await;
    let login = Login { client, ..login };
    let code = issue_code(f, &login, now).await;
    let refresh_token = f
        .token(&login.client, &code_params(&code, VERIFIER), now)
        .await
        .unwrap()
        .refresh_token
        .unwrap();
    (login, refresh_token)
}

async fn refresh_token_active(f: &Fixture, client: &Client, token: &str, now: Timestamp) -> bool {
    let hint = Some(token_type_hint::REFRESH_TOKEN);
    introspected(f, client, token, hint, now).await["active"] == true
}

#[tokio::test]
async fn rotated_out_refresh_tokens_are_inactive() {
    let f = Fixture::new().await;
    f.update_realm(|realm| Realm {
        tokens: TokenSettings {
            refresh_tokens: RefreshTokenPolicy::Rotating { max_reuse: 0 },
            ..realm.tokens
        },
        ..realm
    })
    .await;
    let now = Timestamp::now();
    let (login, first) = confidential_login(&f, now).await;
    assert!(refresh_token_active(&f, &login.client, &first, now).await);

    let later = now + TimeDelta::seconds(5);
    let second = f
        .refresh(&login.client, &first, later)
        .await
        .unwrap()
        .refresh_token
        .unwrap();
    assert!(!refresh_token_active(&f, &login.client, &first, later).await);
    assert!(refresh_token_active(&f, &login.client, &second, later).await);
    f.refresh(&login.client, &second, later)
        .await
        .expect("asking about a rotated token ends no family");
}

#[tokio::test]
async fn refresh_tokens_of_disabled_or_revoked_users_are_inactive() {
    let f = Fixture::new().await;
    let now = Timestamp::now();
    let (login, token) = confidential_login(&f, now).await;
    let change = async |user: User| {
        f.create(async |tx| tx.users().update(user).await.unwrap())
            .await
    };
    let later = now + TimeDelta::seconds(20);

    let disabled = change(User {
        enabled: false,
        ..login.user.clone()
    })
    .await;
    assert!(!refresh_token_active(&f, &login.client, &token, later).await);
    let enabled = change(User {
        enabled: true,
        ..disabled
    })
    .await;
    assert!(refresh_token_active(&f, &login.client, &token, later).await);

    change(User {
        revoked_before: Some(now + TimeDelta::seconds(10)),
        ..enabled
    })
    .await;
    assert!(!refresh_token_active(&f, &login.client, &token, later).await);
}
