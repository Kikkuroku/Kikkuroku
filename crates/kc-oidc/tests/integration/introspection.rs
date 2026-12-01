//! What userinfo and introspection say about tokens of a session.

use chrono::{TimeDelta, Utc};
use kc_model::vocabulary::{claim, scope};
use kc_model::{Client, GrantType, Timestamp};
use kc_oidc::endpoint::{EndpointContext, Presented, introspect, userinfo};
use kc_oidc::vocabulary::param;
use kc_oidc::{Claims, TokenResponse};
use serde_json::Value;

use super::grants::{Fixture, VERIFIER, backend, code_params, issue_code, login};

async fn user_claims(f: &Fixture, client: &Client, access_token: &str, now: Timestamp) -> Claims {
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
    let now = Utc::now();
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
    assert_eq!(
        claims.keys().map(String::as_str).collect::<Vec<_>>(),
        [claim::SUBJECT],
        "a token narrowed to openid tells who the user is and nothing else"
    );
    let reported = introspected(&f, &caller, &narrow.access_token, None, later).await;
    assert_eq!(reported["active"], true);
    assert_eq!(reported["scope"], scope::OPENID);
    assert!(reported.get(claim::EMAIL).is_none());
    assert!(reported.get(claim::PREFERRED_USERNAME).is_none());
}
