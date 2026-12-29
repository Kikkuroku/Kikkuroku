//! Impersonation links, from the admin API to the browser and the client's tokens, for an
//! operator who signed in to another tenant.

use std::collections::BTreeSet;
use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE, COOKIE, LOCATION, SET_COOKIE};
use axum::http::{HeaderMap, Request, StatusCode};
use http_body_util::BodyExt;
use kc_core::{default_keys, provision_tenant};
use kc_crypto::{UnverifiedJws, s256_challenge};
use kc_media::MediaType;
use kc_model::vocabulary::scope;
use kc_model::{
    Client, ClientId, GrantType, ImpersonationExchange, OidcSettings, Realm, RealmId, Tenant,
    TenantId, Timestamp, User, UserId,
};
use kc_oidc::vocabulary::{param, pkce, response_type};
use kc_storage::Store;
use serde_json::{Value, json};
use tower::ServiceExt;
use url::Url;

use crate::admin_ui::{settled_server, sign_in};
use crate::common::complete_profile;
use crate::pages::encoded;

const APP: &str = "app";
const HOME: &str = "https://app.example/home";
const CALLBACK: &str = "https://app.example/cb";
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const PROTOCOL: &str = "/t/acme/realms/main/protocol/openid-connect";
const ADMIN: &str = "/t/acme/admin/v1/realms/main";

struct Scene {
    app: Router,
    store: Arc<dyn Store>,
    realm: Realm,
    client: ClientId,
    bob: UserId,
    operator: String,
}

struct Answer {
    status: StatusCode,
    headers: HeaderMap,
    body: Value,
}

impl Scene {
    async fn new() -> Self {
        let (app, store) = Box::pin(settled_server()).await;
        let now = Timestamp::now();
        let tenant = Tenant::new(TenantId::generate(), "acme".parse().unwrap(), now);
        let realm_id = RealmId::generate();
        let keys = default_keys(tenant.context().realm(realm_id), now)
            .await
            .unwrap();
        let name = "main".parse().unwrap();
        let (tenant, realm) = provision_tenant(store.as_ref(), tenant, realm_id, name, keys)
            .await
            .unwrap();
        let tx = store.begin(tenant.context()).await.unwrap();
        let client = Client::new(ClientId::generate(), realm.context(), APP.parse().unwrap())
            .with_oidc(OidcSettings {
                grant_types: [GrantType::AuthorizationCode, GrantType::RefreshToken].into(),
                redirect_uris: BTreeSet::from([Url::parse(CALLBACK).unwrap()]),
                impersonation: ImpersonationExchange::Enabled,
                ..OidcSettings::default()
            });
        let client = Client {
            home_url: Some(Url::parse(HOME).unwrap()),
            ..client
        };
        let client = realm
            .defaults
            .client_scopes
            .iter()
            .fold(client, |client, (id, binding)| {
                client.with_scope(*id, *binding)
            });
        let client = tx.clients().create(client).await.unwrap();
        let bob = User::new(
            UserId::generate(),
            realm.context(),
            "bob".parse().unwrap(),
            now,
        );
        let bob = tx.users().create(complete_profile(bob)).await.unwrap();
        tx.commit().await.unwrap();
        let operator = sign_in(&app).await;
        Self {
            app,
            store,
            realm,
            client: client.id,
            bob: bob.id,
            operator,
        }
    }

    async fn send(&self, request: Request<Body>) -> Answer {
        let response = self.app.clone().oneshot(request).await.unwrap();
        let (parts, body) = response.into_parts();
        let bytes = body.collect().await.unwrap().to_bytes();
        Answer {
            status: parts.status,
            headers: parts.headers,
            body: serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        }
    }

    async fn link(&self) -> Url {
        let request = Request::post(format!("{ADMIN}/users/{}/impersonation", self.bob))
            .header(AUTHORIZATION, format!("Bearer {}", self.operator))
            .header(CONTENT_TYPE, MediaType::Json.as_str())
            .body(Body::from(json!({ "client": self.client }).to_string()))
            .unwrap();
        let answer = self.send(request).await;
        assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
        answer.body["url"].as_str().unwrap().parse().unwrap()
    }

    /// The cookies of a browser that opened a new link.
    async fn opened(&self) -> String {
        let link = self.link().await;
        let target = format!("{}?{}", link.path(), link.query().unwrap());
        let request = Request::get(target).body(Body::empty()).unwrap();
        let answer = self.send(request).await;
        assert_eq!(answer.headers[LOCATION], HOME, "{}", answer.status);
        answer
            .headers
            .get_all(SET_COOKIE)
            .iter()
            .filter_map(|cookie| cookie.to_str().unwrap().split(';').next())
            .collect::<Vec<_>>()
            .join("; ")
    }

    /// The code `app` gets for a browser with `cookies`, without a page.
    async fn code(&self, cookies: &str) -> String {
        let query = encoded(&[
            (param::CLIENT_ID, APP),
            (param::RESPONSE_TYPE, response_type::CODE),
            (param::REDIRECT_URI, CALLBACK),
            (
                param::SCOPE,
                &[scope::OPENID, scope::OFFLINE_ACCESS].join(" "),
            ),
            (param::CODE_CHALLENGE, &s256_challenge(VERIFIER)),
            (param::CODE_CHALLENGE_METHOD, pkce::S256),
        ]);
        let request = Request::get(format!("{PROTOCOL}/auth?{query}"))
            .header(COOKIE, cookies)
            .body(Body::empty())
            .unwrap();
        let answer = self.send(request).await;
        let location = Url::parse(answer.headers[LOCATION].to_str().unwrap()).unwrap();
        location
            .query_pairs()
            .find(|(name, _)| name == param::CODE)
            .unwrap()
            .1
            .into_owned()
    }

    async fn token(&self, pairs: &[(&str, &str)]) -> Answer {
        let request = Request::post(format!("{PROTOCOL}/token"))
            .header(CONTENT_TYPE, MediaType::FormUrlEncoded.as_str())
            .body(Body::from(encoded(pairs)))
            .unwrap();
        self.send(request).await
    }

    async fn exchanged(&self, code: &str) -> Answer {
        self.token(&[
            (param::GRANT_TYPE, GrantType::AuthorizationCode.as_str()),
            (param::CLIENT_ID, APP),
            (param::CODE, code),
            (param::REDIRECT_URI, CALLBACK),
            (param::CODE_VERIFIER, VERIFIER),
        ])
        .await
    }

    async fn refreshed(&self, tokens: &Value) -> Answer {
        self.token(&[
            (param::GRANT_TYPE, GrantType::RefreshToken.as_str()),
            (param::CLIENT_ID, APP),
            (
                param::REFRESH_TOKEN,
                tokens["refresh_token"].as_str().unwrap(),
            ),
        ])
        .await
    }

    /// Ends every session of the operator, as their logout does.
    async fn log_operator_out(&self) {
        let claims = claims(&self.operator);
        let system = self
            .store
            .begin_system()
            .await
            .unwrap()
            .tenants()
            .get_by_name(&"system".parse().unwrap())
            .await
            .unwrap()
            .unwrap();
        let tx = self.store.begin(system.context()).await.unwrap();
        let master = tx
            .realms()
            .get_by_name(&"master".parse().unwrap())
            .await
            .unwrap()
            .unwrap();
        tx.user_sessions()
            .delete(
                master.context(),
                claims["sid"].as_str().unwrap().parse().unwrap(),
            )
            .await
            .unwrap();
        tx.commit().await.unwrap();
    }
}

fn claims(token: &str) -> Value {
    let jws = UnverifiedJws::parse(token).unwrap();
    serde_json::from_slice(jws.untrusted_payload()).unwrap()
}

#[tokio::test]
async fn an_operator_opens_a_client_as_a_user_until_they_log_out() {
    let s = Scene::new().await;
    let cookies = s.opened().await;
    let tokens = s.exchanged(&s.code(&cookies).await).await;
    assert_eq!(tokens.status, StatusCode::OK, "{}", tokens.body);
    let token = claims(tokens.body["access_token"].as_str().unwrap());
    assert_eq!(token["sub"], s.bob.to_string());
    let operator = claims(&s.operator);
    assert_eq!(token["act"]["iss"], operator["iss"]);

    let path = format!("{ADMIN}/users/{}/sessions", s.bob);
    let request = Request::get(path)
        .header(AUTHORIZATION, format!("Bearer {}", s.operator))
        .body(Body::empty())
        .unwrap();
    let sessions = s.send(request).await.body;
    assert_eq!(sessions.as_array().unwrap().len(), 1, "no offline session");
    assert_eq!(
        sessions[0]["impersonatedBy"],
        json!({
            "id": token["act"]["sub"],
            "username": "admin",
            "tenant": "system",
            "realm": "master",
        })
    );

    let refreshed = s.refreshed(&tokens.body).await;
    assert_eq!(refreshed.status, StatusCode::OK, "{}", refreshed.body);
    let pending = s.code(&cookies).await;
    s.log_operator_out().await;
    let refused = s.refreshed(&refreshed.body).await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{}", refused.body);
    let refused = s.exchanged(&pending).await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{}", refused.body);
}

#[tokio::test]
async fn a_new_link_ends_the_impersonation_before_it() {
    let s = Scene::new().await;
    let cookies = s.opened().await;
    let tokens = s.exchanged(&s.code(&cookies).await).await;
    s.link().await;
    let refused = s.refreshed(&tokens.body).await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{}", refused.body);
    let tx = s.store.begin(s.realm.context().tenant()).await.unwrap();
    let left = tx
        .user_sessions()
        .list_for_user(s.realm.context(), s.bob, Timestamp::now())
        .await
        .unwrap();
    assert_eq!(left, []);
}
