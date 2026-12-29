use std::collections::BTreeSet;
use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE};
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use kc_core::{built_in_client_role, built_in_scope, default_keys, provision_tenant};
use kc_crypto::{UnverifiedJws, hash_secret};
use kc_email::Email;
use kc_email::testkit::RecordingSender;
use kc_media::MediaType;
use kc_model::realm::{SmtpEncryption, SmtpSettings};
use kc_model::vocabulary::{management, scope};
use kc_model::{
    Client, ClientAuthentication, ClientId, ClientSecret, GrantType, OidcSettings, Realm,
    RealmContext, RealmId, ScopeBinding, StoredSecret, Tenant, TenantId, TimeDelta, Timestamp,
    User, UserId, UserOrigin,
};
use kc_server::config::StorageConfig;
use kc_server::jobs::OutboxJob;
use kc_server::{AppState, OidcServices, ServerConfig, app, open_store};
use kc_storage::Store;
use serde_json::{Value, json};
use tower::ServiceExt;
use url::Url;

const REALM: &str = "/t/acme/realms/main";
const ADMIN: &str = "/t/acme/admin/v1/realms/main";
const CALLBACK: &str = "https://app.example/callback";
const AUTOMATION: &str = "automation";
const SECRET: &str = "automation-secret-at-least-32-chars";
struct Server {
    app: Router,
    store: Arc<dyn Store>,
    realm: RealmContext,
    outbox: RecordingSender,
    job: OutboxJob,
}

/// `acme/main` with mail settings, organizations, the client `app` and the confidential client
/// `automation` whose service account is a realm admin.
/// A confidential client for the admin API, using the client credentials grant.
fn automation_client(ctx: RealmContext) -> Client {
    Client::new(ClientId::generate(), ctx, AUTOMATION.parse().unwrap())
        .with_oidc(OidcSettings {
            grant_types: BTreeSet::from([GrantType::ClientCredentials]),
            ..OidcSettings::default()
        })
        .with_full_scope()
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

async fn server() -> Server {
    let store = open_store(&StorageConfig::Memory, None).await.unwrap();
    let now = Timestamp::now();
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
            organizations_enabled: true,
            email: Some(SmtpSettings {
                host: "smtp.example".to_owned(),
                port: 587,
                encryption: SmtpEncryption::StartTls,
                auth: None,
                from: kc_model::Email::parse("noreply@example.com").unwrap(),
                from_display_name: None,
                reply_to: None,
                envelope_from: None,
            }),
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
    let state =
        AppState::new(Arc::clone(&store), ServerConfig::default()).with_oidc(OidcServices {
            senders: Arc::new(outbox.clone()),
            ..OidcServices::default()
        });
    Server {
        store,
        realm: realm.context(),
        job: OutboxJob::for_state(&state),
        app: app(state),
        outbox,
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
            .header(CONTENT_TYPE, MediaType::FormUrlEncoded.as_str())
            .body(Body::from(form))
            .unwrap();
        let (status, body) = self.send(request).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body["access_token"].as_str().unwrap().to_owned()
    }

    async fn post(&self, path: &str, token: &str, body: &Value) -> (StatusCode, Value) {
        let request = Request::post(format!("{ADMIN}{path}"))
            .header(AUTHORIZATION, format!("Bearer {token}"))
            .header(CONTENT_TYPE, MediaType::Json.as_str())
            .body(Body::from(body.to_string()))
            .unwrap();
        self.send(request).await
    }

    /// Makes the invitation `id` one that was sent a minute ago, past the resend cooldown.
    async fn sent_a_minute_ago(&self, id: &str) {
        let tx = self.store.begin(self.realm.tenant()).await.unwrap();
        let invitations = tx.organization_invitations();
        let invitation = invitations
            .get(self.realm, id.parse().unwrap())
            .await
            .unwrap()
            .unwrap();
        let expires_at = invitation.expires_at;
        invitations
            .update(invitation.renewed(Timestamp::now() - TimeDelta::minutes(1), expires_at))
            .await
            .unwrap();
        tx.commit().await.unwrap();
    }

    /// The e-mails sent so far, once the outbox job sent what is queued.
    async fn delivered(&self) -> Vec<Email> {
        self.job.round().await.unwrap();
        self.outbox.sent()
    }
}

/// The link in a text body, the line starting with the server's URL.
fn link(text: &str) -> Url {
    text.lines()
        .find(|line| line.starts_with("http"))
        .map(|line| Url::parse(line.trim()).unwrap())
        .unwrap()
}

#[tokio::test]
async fn invitations_are_mailed_with_a_link_into_the_organization() {
    let server = server().await;
    let token = server.token().await;
    let (status, acme) = server
        .post(
            "/organizations",
            &token,
            &json!({"name": "Acme Rockets", "alias": "acme"}),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{acme}");
    let invitations = format!(
        "/organizations/{}/invitations",
        acme["id"].as_str().unwrap()
    );
    let (status, invitation) = server
        .post(
            &invitations,
            &token,
            &json!({"email": "newcomer@example.com", "clientId": "app"}),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{invitation}");

    let mails = server.delivered().await;
    assert_eq!(mails.len(), 1);
    let mail = &mails[0];
    assert_eq!(mail.to.address.as_str(), "newcomer@example.com");
    assert_eq!(
        mail.content.subject.as_str(),
        "Invitation to join Acme Rockets"
    );
    let link = link(&mail.content.text);
    assert!(
        link.as_str().starts_with(&format!(
            "http://localhost:8080{REALM}/login-actions/action-token?key="
        )),
        "{link}"
    );
    let key = link
        .query_pairs()
        .find(|(name, _)| name == "key")
        .unwrap()
        .1
        .into_owned();
    let jws = UnverifiedJws::parse(&key).unwrap();
    assert_eq!(jws.header().typ.as_deref(), Some("org-invite+jwt"));
    let claims: Value = serde_json::from_slice(jws.untrusted_payload()).unwrap();
    assert_eq!(claims["inv"], invitation["id"]);
    assert_eq!(claims["azp"], "app");

    let opened = Request::get(link.path().to_owned() + "?" + link.query().unwrap())
        .body(Body::empty())
        .unwrap();
    let response = server.app.clone().oneshot(opened).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let page = response.into_body().collect().await.unwrap().to_bytes();
    let page = String::from_utf8_lossy(&page);
    assert!(page.contains(r#"name="email""#), "{page}");
    assert!(page.contains(r#"value="newcomer@example.com""#), "{page}");

    server
        .sent_a_minute_ago(invitation["id"].as_str().unwrap())
        .await;
    let (status, _) = server
        .post(
            &format!(
                "{invitations}/{}/resends",
                invitation["id"].as_str().unwrap()
            ),
            &token,
            &Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(server.delivered().await.len(), 2);
}
