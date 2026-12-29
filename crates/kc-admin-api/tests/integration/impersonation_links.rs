use axum::http::StatusCode;
use kc_model::vocabulary::management::role;
use kc_model::{User, UserId, UserSession};
use serde_json::{Value, json};
use url::Url;

use crate::common::{ADMIN_REALM, Harness, REALM, SYSTEM, TENANT, admin_path, created_id};

const HOME: &str = "https://app.example.com/home";
const CALLBACK: &str = "https://app.example.com/callback";
const FOREIGN: &str = "https://evil.example.com/";
const UNSUPERVISED: &str = "error-unsupervised";

struct Scene {
    harness: Harness,
    admin: String,
    bob: String,
    app: String,
}

impl Scene {
    async fn new() -> Self {
        let harness = Harness::new().await;
        harness.add_realm(TENANT, ADMIN_REALM).await;
        let admin = harness.admin().await;
        let bob = created_id(&harness, &admin, "/users", json!({"username": "bob"})).await;
        let app = client(&harness, &admin, "app", &json!({"homeUrl": HOME}), true).await;
        Self {
            harness,
            admin,
            bob,
            app,
        }
    }

    /// A token of a new user `username` of `tenant/realm` holding the management roles `roles`,
    /// signed in, and the user.
    async fn actor(
        &self,
        (tenant, realm): (&str, &str),
        username: &str,
        roles: &[&str],
    ) -> (String, UserId) {
        let found = self.harness.find_tenant(tenant).await;
        let context = self.harness.realm(tenant, realm).await.context();
        let tx = self.harness.store.begin(found.context()).await.unwrap();
        let user = tx
            .users()
            .create(User::new(
                UserId::generate(),
                context,
                username.parse().unwrap(),
                kc_model::Timestamp::now(),
            ))
            .await
            .unwrap();
        for name in roles {
            let role = kc_core::built_in_client_role(
                context.realm_id(),
                kc_model::vocabulary::management::CLIENT_ID,
                name,
            );
            tx.users().grant_role(context, user.id, role).await.unwrap();
        }
        tx.commit().await.unwrap();
        let token = self.harness.user_token(tenant, realm, user.id, true).await;
        (token, user.id)
    }

    async fn impersonate(&self, token: &str, user: &str, body: Value) -> (StatusCode, Value) {
        let path = admin_path(&format!("/users/{user}/impersonation"));
        let answer = self.harness.post(&path, token, body).await;
        (answer.status, answer.body)
    }

    async fn sessions_of(&self, (tenant, realm): (&str, &str), user: UserId) -> Vec<UserSession> {
        let found = self.harness.find_tenant(tenant).await;
        let context = self.harness.realm(tenant, realm).await.context();
        let tx = self.harness.store.begin(found.context()).await.unwrap();
        tx.user_sessions()
            .list_for_user(context, user, kc_model::Timestamp::now())
            .await
            .unwrap()
    }
}

async fn client(
    harness: &Harness,
    admin: &str,
    client_id: &str,
    extra: &Value,
    impersonation: bool,
) -> String {
    let body = json!({
        "clientId": client_id,
        "oidc": {
            "redirectUris": [CALLBACK],
            "impersonation": if impersonation { "enabled" } else { "disabled" },
        },
    });
    let body: serde_json::Map<String, Value> = body
        .as_object()
        .unwrap()
        .iter()
        .chain(extra.as_object().unwrap())
        .map(|(name, value)| (name.clone(), value.clone()))
        .collect();
    created_id(harness, admin, "/clients", Value::Object(body)).await
}

const OWN: (&str, &str) = (TENANT, REALM);

#[tokio::test]
async fn a_link_names_the_new_session_on_the_actors_own() {
    let s = Scene::new().await;
    let (token, actor) = s.actor(OWN, "support", &[role::IMPERSONATION]).await;

    let (status, link) = s
        .impersonate(&token, &s.bob, json!({"client": s.app}))
        .await;
    assert_eq!(status, StatusCode::OK, "{link}");
    let url = Url::parse(link["url"].as_str().unwrap()).unwrap();
    assert!(url.path().ends_with("/login-actions/action-token"), "{url}");
    assert!(link["expiresAt"].is_string());
    let [first] = s.sessions_of(OWN, actor).await.try_into().unwrap();
    assert!(first.impersonating.is_some());
    assert_eq!(first.impersonating_in, None);

    let landing = json!({"client": s.app, "redirectUri": CALLBACK});
    let (status, _) = s.impersonate(&token, &s.bob, landing).await;
    assert_eq!(status, StatusCode::OK);
    let [second] = s.sessions_of(OWN, actor).await.try_into().unwrap();
    assert_ne!(second.impersonating, first.impersonating);
}

#[tokio::test]
async fn operators_and_tenant_admins_act_from_their_own_realms() {
    let s = Scene::new().await;
    let realm = s.harness.realm(TENANT, REALM).await.context();
    let role = created_id(&s.harness, &s.admin, "/roles", json!({"name": "support"})).await;
    for home in [(SYSTEM, ADMIN_REALM), (TENANT, ADMIN_REALM)] {
        let (limited, _) = s.actor(home, "limited", &[role::IMPERSONATION]).await;
        let (full, actor) = s.actor(home, "full", &[role::REALM_ADMIN]).await;
        let body = json!({"client": s.app});
        let (status, answer) = s.impersonate(&limited, &s.bob, body.clone()).await;
        assert_eq!(status, StatusCode::OK, "{answer}");

        let mapping = admin_path(&format!("/users/{}/role-mappings/{role}", s.bob));
        let granted = s.harness.put(&mapping, &s.admin, Value::Null).await;
        assert_eq!(granted.status, StatusCode::NO_CONTENT, "{}", granted.body);
        let (status, refused) = s.impersonate(&limited, &s.bob, body.clone()).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(refused["code"], UNSUPERVISED, "{refused}");
        let (status, answer) = s.impersonate(&full, &s.bob, body).await;
        assert_eq!(status, StatusCode::OK, "{answer}");
        let [session] = s.sessions_of(home, actor).await.try_into().unwrap();
        assert_eq!(session.impersonating_in, Some(realm));
        s.harness.delete(&mapping, &s.admin).await;
    }
}

#[tokio::test]
async fn refusals_say_why() {
    let s = Scene::new().await;
    let (token, _) = s.actor(OWN, "support", &[role::IMPERSONATION]).await;
    let (manager, _) = s.actor(OWN, "manager", &[role::MANAGE_USERS]).await;
    let closed = client(
        &s.harness,
        &s.admin,
        "closed",
        &json!({"homeUrl": HOME}),
        false,
    )
    .await;
    let homeless = client(&s.harness, &s.admin, "homeless", &json!({}), true).await;
    let disabled = created_id(
        &s.harness,
        &s.admin,
        "/users",
        json!({"username": "carol", "enabled": false}),
    )
    .await;
    let service_account = s.harness.token(TENANT, REALM, &[role::IMPERSONATION]).await;
    let app = || json!({"client": s.app});
    let cases = [
        (&manager, &s.bob, app(), None),
        (
            &service_account,
            &s.bob,
            app(),
            Some("error-no-own-session"),
        ),
        (&token, &disabled, app(), Some("error-not-impersonable")),
        (
            &token,
            &s.bob,
            json!({"client": closed}),
            Some("error-impersonation-disabled"),
        ),
        (
            &token,
            &s.bob,
            json!({"client": homeless}),
            Some("error-no-home-url"),
        ),
    ];
    for (caller, user, body, code) in cases {
        let (status, refused) = s.impersonate(caller, user, body).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{refused}");
        if let Some(code) = code {
            assert_eq!(refused["code"], code, "{refused}");
        }
    }
    for body in [
        json!({"client": s.app, "redirectUri": FOREIGN}),
        json!({"client": UserId::generate()}),
    ] {
        let (status, refused) = s.impersonate(&token, &s.bob, body).await;
        assert!(status.is_client_error() && status != StatusCode::FORBIDDEN);
        assert!(refused["errors"].is_array(), "{refused}");
    }
}
