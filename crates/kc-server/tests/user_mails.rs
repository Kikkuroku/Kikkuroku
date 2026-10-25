//! E-mails administrators send users, over the admin API.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE};
use axum::http::{Request, StatusCode};
use chrono::Utc;
use http_body_util::BodyExt;
use kc_core::{built_in_client_role, built_in_scope, default_keys, provision_tenant};
use kc_crypto::{UnverifiedJws, hash_secret};
use kc_email::Email;
use kc_email::testkit::RecordingSender;
use kc_model::realm::{SmtpEncryption, SmtpSettings};
use kc_model::vocabulary::{management, scope};
use kc_model::{
    Client, ClientAuthentication, ClientId, ClientSecret, GrantType, OidcSettings, Realm,
    RealmContext, RealmId, ScopeBinding, StoredSecret, Tenant, TenantId, User, UserId, UserOrigin,
};
use kc_server::config::StorageConfig;
use kc_server::{AppState, OidcServices, ServerConfig, app, open_store};
use serde_json::{Value, json};
use tower::ServiceExt;
use url::Url;

const REALM: &str = "/t/acme/realms/main";
const ADMIN: &str = "/t/acme/admin/v1/realms/main";
const CALLBACK: &str = "https://app.example/callback";
const AUTOMATION: &str = "automation";
const SECRET: &str = "automation-secret-at-least-32-chars";
const SMTP_HOST: &str = "smtp.example";
const SMTP_PORT: u16 = 587;
const FROM: &str = "noreply@example.com";
const JANE: &str = "jane";
const JANE_EMAIL: &str = "jane@example.com";
const MAX: &str = "max";
const ADMIN_EMAIL: &str = "admin@example.com";
const DELIVERY_ROUNDS: usize = 200;
const DELIVERY_PAUSE: Duration = Duration::from_millis(10);
const EXECUTE_ACTIONS_SUBJECT: &str = "Update your main account";
const UPDATE_PASSWORD_NAME: &str = "Update Password";
const VERIFY_EMAIL_SUBJECT: &str = "Verify your email";
const TEST_SUBJECT: &str = "[main] SMTP test message";
const EXECUTE_ACTIONS_TYPE: &str = "execute-actions+jwt";
const VERIFY_EMAIL_TYPE: &str = "verify-email+jwt";
const KEY: &str = "key";

struct Server {
    app: Router,
    outbox: RecordingSender,
    jane: UserId,
    max: UserId,
}

fn automation_client(ctx: RealmContext) -> Client {
    Client::new(ClientId::generate(), ctx, AUTOMATION.parse().unwrap())
        .with_oidc(OidcSettings {
            grant_types: BTreeSet::from([GrantType::ClientCredentials]),
            ..OidcSettings::default()
        })
        .with_scope(
            built_in_scope(ctx.realm_id(), scope::ADMIN_API),
            ScopeBinding::Default,
        )
        .with_authentication(ClientAuthentication::ClientSecret(ClientSecret::new(
            StoredSecret {
                hash: hash_secret(SECRET),
                expires_at: None,
            },
        )))
}

fn smtp_settings() -> SmtpSettings {
    SmtpSettings {
        host: SMTP_HOST.to_owned(),
        port: SMTP_PORT,
        encryption: SmtpEncryption::StartTls,
        auth: None,
        from: kc_model::Email::parse(FROM).unwrap(),
        from_display_name: None,
        reply_to: None,
        envelope_from: None,
    }
}

/// `acme/main` with mail settings, the client `app`, `jane` with an address and `max` without
/// one, and the confidential client `automation` whose service account is a realm admin.
async fn server(mail: bool) -> Server {
    let store = open_store(&StorageConfig::Memory, None).await.unwrap();
    let now = Utc::now();
    let tenant = Tenant::new(TenantId::generate(), "acme".parse().unwrap(), now);
    let realm_id = RealmId::generate();
    let keys = default_keys(tenant.context().realm(realm_id), now)
        .await
        .unwrap();
    let (tenant, realm) = provision_tenant(
        store.as_ref(),
        tenant,
        realm_id,
        "main".parse().unwrap(),
        keys,
    )
    .await
    .unwrap();
    let tx = store.begin(tenant.context()).await.unwrap();
    let realm = tx
        .realms()
        .update(Realm {
            email: mail.then(smtp_settings),
            ..realm
        })
        .await
        .unwrap();
    let ctx = realm.context();
    tx.clients()
        .create(
            Client::new(ClientId::generate(), ctx, "app".parse().unwrap()).with_oidc(
                OidcSettings {
                    grant_types: BTreeSet::from([GrantType::AuthorizationCode]),
                    redirect_uris: BTreeSet::from([Url::parse(CALLBACK).unwrap()]),
                    ..OidcSettings::default()
                },
            ),
        )
        .await
        .unwrap();
    let jane = tx
        .users()
        .create(
            User::new(UserId::generate(), ctx, JANE.parse().unwrap(), now)
                .with_email(kc_model::Email::parse(JANE_EMAIL).unwrap(), false),
        )
        .await
        .unwrap();
    let max = tx
        .users()
        .create(User::new(
            UserId::generate(),
            ctx,
            MAX.parse().unwrap(),
            now,
        ))
        .await
        .unwrap();
    let automation = tx.clients().create(automation_client(ctx)).await.unwrap();
    let account = tx
        .users()
        .create(
            User::new(
                UserId::generate(),
                ctx,
                format!("service-account-{AUTOMATION}").parse().unwrap(),
                now,
            )
            .with_origin(UserOrigin::ServiceAccount(automation.id)),
        )
        .await
        .unwrap();
    let realm_admin = built_in_client_role(
        realm.id,
        management::CLIENT_ID,
        management::role::REALM_ADMIN,
    );
    tx.users()
        .grant_role(ctx, account.id, realm_admin)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let outbox = RecordingSender::new();
    let state = AppState::new(store, ServerConfig::default()).with_oidc(OidcServices {
        senders: Arc::new(outbox.clone()),
        ..OidcServices::default()
    });
    Server {
        app: app(state),
        outbox,
        jane: jane.id,
        max: max.id,
    }
}

impl Server {
    async fn send(&self, request: Request<Body>) -> (StatusCode, Value) {
        let response = self.app.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
    }

    async fn token(&self) -> String {
        let form =
            format!("grant_type=client_credentials&client_id={AUTOMATION}&client_secret={SECRET}");
        let request = Request::post(format!("{REALM}/protocol/openid-connect/token"))
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(form))
            .unwrap();
        let (status, body) = self.send(request).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body["access_token"].as_str().unwrap().to_owned()
    }

    async fn post(&self, path: &str, body: &Value) -> (StatusCode, Value) {
        let token = self.token().await;
        let request = Request::post(format!("{ADMIN}{path}"))
            .header(AUTHORIZATION, format!("Bearer {token}"))
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .unwrap();
        self.send(request).await
    }

    async fn delivered(&self, count: usize) -> Vec<Email> {
        for _ in 0..DELIVERY_ROUNDS {
            if self.outbox.sent().len() >= count {
                break;
            }
            tokio::time::sleep(DELIVERY_PAUSE).await;
        }
        self.outbox.sent()
    }
}

/// The claims and `typ` of the action token in the link of a text body.
fn link_token(text: &str) -> (Option<String>, Value) {
    let link = text
        .lines()
        .find(|line| line.starts_with("http"))
        .map(|line| Url::parse(line.trim()).unwrap())
        .expect("the e-mail carries a link");
    let key = link
        .query_pairs()
        .find(|(name, _)| name == KEY)
        .unwrap()
        .1
        .into_owned();
    let jws = UnverifiedJws::parse(&key).unwrap();
    let claims = serde_json::from_slice(jws.untrusted_payload()).unwrap();
    (jws.header().typ.clone(), claims)
}

fn fields(problem: &Value) -> Vec<&str> {
    problem["errors"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|error| error["field"].as_str())
        .collect()
}

#[tokio::test]
async fn execute_actions_emails_link_to_the_chosen_actions() {
    let server = server(true).await;
    let path = format!("/users/{}/execute-actions-emails", server.jane);
    let (status, body) = server
        .post(
            &path,
            &json!({"actions": ["update-password"], "clientId": "app", "redirectUri": CALLBACK}),
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    let mails = server.delivered(1).await;
    let [mail] = mails.as_slice() else {
        panic!("one e-mail expected, got {mails:?}")
    };
    assert_eq!(mail.to.address.as_str(), JANE_EMAIL);
    assert_eq!(mail.content.subject.as_str(), EXECUTE_ACTIONS_SUBJECT);
    assert!(mail.content.text.contains(UPDATE_PASSWORD_NAME));
    let (typ, claims) = link_token(&mail.content.text);
    assert_eq!(typ.as_deref(), Some(EXECUTE_ACTIONS_TYPE));
    assert_eq!(claims["rqac"], json!(["update-password"]));
    assert_eq!(claims["reduri"], CALLBACK);
    assert_eq!(claims["azp"], "app");
}

#[tokio::test]
async fn execute_actions_emails_are_checked_before_anything_is_sent() {
    let server = server(true).await;
    let jane = format!("/users/{}/execute-actions-emails", server.jane);
    let (status, body) = server
        .post(
            &jane,
            &json!({"actions": ["update-password", "no-such-action"], "clientId": "app",
                    "redirectUri": "https://elsewhere.example/cb"}),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(fields(&body), ["actions[1]"]);
    let (status, body) = server
        .post(
            &jane,
            &json!({"actions": ["update-password"], "clientId": "app",
                    "redirectUri": "https://elsewhere.example/cb"}),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(fields(&body), ["redirectUri"]);
    let max = format!("/users/{}/execute-actions-emails", server.max);
    let (status, body) = server
        .post(
            &max,
            &json!({"actions": ["update-password"], "clientId": "app", "redirectUri": CALLBACK}),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::CONFLICT,
        "a user without an address: {body}"
    );
    assert_eq!(server.outbox.sent(), Vec::new());
}

#[tokio::test]
async fn verification_emails_link_to_the_address() {
    let server = server(true).await;
    let (status, body) = server
        .post(
            &format!("/users/{}/verification-emails", server.jane),
            &json!({"clientId": "app"}),
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    let mails = server.delivered(1).await;
    let [mail] = mails.as_slice() else {
        panic!("one e-mail expected, got {mails:?}")
    };
    assert_eq!(mail.content.subject.as_str(), VERIFY_EMAIL_SUBJECT);
    let (typ, claims) = link_token(&mail.content.text);
    assert_eq!(typ.as_deref(), Some(VERIFY_EMAIL_TYPE));
    assert_eq!(claims["eml"], JANE_EMAIL);
}

#[tokio::test]
async fn test_emails_go_out_at_once_through_the_realm_settings() {
    let configured = server(true).await;
    let (status, body) = configured
        .post("/email-tests", &json!({"to": ADMIN_EMAIL}))
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    let sent = configured.outbox.sent();
    let [mail] = sent.as_slice() else {
        panic!("one e-mail expected, got {sent:?}")
    };
    assert_eq!(mail.to.address.as_str(), ADMIN_EMAIL);
    assert_eq!(mail.content.subject.as_str(), TEST_SUBJECT);

    let silent = server(false).await;
    let (status, body) = silent
        .post("/email-tests", &json!({"to": ADMIN_EMAIL}))
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "no mail settings: {body}");
}
