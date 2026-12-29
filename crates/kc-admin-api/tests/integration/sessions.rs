use std::collections::BTreeSet;
use std::sync::Arc;

use crate::common::{Harness, REALM, TENANT, admin_path};
use async_trait::async_trait;
use axum::http::StatusCode;
use kc_model::vocabulary::management;
use kc_model::{
    BackchannelLogout, Client, ClientId, ClientSession, OidcSettings, SessionKind, TimeDelta,
    Timestamp, UserConsent, UserId, UserSession, UserSessionId,
};
use kc_oidc::logout::{BackchannelNotifier, BackchannelOutcome};
use serde_json::{Value, json};
use tokio::sync::Mutex;
use url::Url;

const LOGOUT_URL: &str = "https://web.example.com/logout";

/// Takes every logout token and keeps the URLs it was sent to.
#[derive(Debug, Default)]
struct Recorder {
    sent: Mutex<Vec<Url>>,
}

#[async_trait]
impl BackchannelNotifier for Recorder {
    async fn notify(&self, url: &Url, _: &str) -> BackchannelOutcome {
        self.sent.lock().await.push(url.clone());
        BackchannelOutcome::Delivered
    }
}

struct Fixture {
    harness: Harness,
    recorder: Arc<Recorder>,
    admin: String,
    user: UserId,
    web: ClientId,
    app: ClientId,
}

impl Fixture {
    async fn new() -> Self {
        let recorder = Arc::new(Recorder::default());
        let notifier: Arc<dyn BackchannelNotifier> = recorder.clone();
        let harness = Harness::configured(|state| state.with_backchannel(notifier)).await;
        let admin = harness.admin().await;
        let created = harness
            .post(&admin_path("/users"), &admin, json!({"username": "jane"}))
            .await;
        let user = created.body["id"].as_str().unwrap().parse().unwrap();
        let web = Self::client(&harness, "web", Some(LOGOUT_URL)).await;
        let app = Self::client(&harness, "app", None).await;
        Self {
            harness,
            recorder,
            admin,
            user,
            web,
            app,
        }
    }

    async fn client(harness: &Harness, client_id: &str, logout: Option<&str>) -> ClientId {
        let tenant = harness.find_tenant(TENANT).await;
        let realm = harness.realm(TENANT, REALM).await;
        let tx = harness.store.begin(tenant.context()).await.unwrap();
        let backchannel_logout = logout.map(|url| BackchannelLogout {
            url: url.parse().unwrap(),
            session_required: true,
            revoke_offline_sessions: false,
        });
        let client = tx
            .clients()
            .create(
                Client::new(
                    ClientId::generate(),
                    realm.context(),
                    client_id.parse().unwrap(),
                )
                .with_oidc(OidcSettings {
                    backchannel_logout,
                    ..OidcSettings::default()
                }),
            )
            .await
            .unwrap();
        tx.commit().await.unwrap();
        client.id
    }

    /// A session of the user of `kind` that `clients` take part in.
    async fn session(&self, kind: SessionKind, clients: &[ClientId]) -> UserSessionId {
        let tenant = self.harness.find_tenant(TENANT).await;
        let realm = self.harness.realm(TENANT, REALM).await;
        let tx = self.harness.store.begin(tenant.context()).await.unwrap();
        let now = Timestamp::now();
        let later = now + TimeDelta::hours(1);
        let session = tx
            .user_sessions()
            .create(UserSession::new(
                UserSessionId::generate(),
                realm.context(),
                self.user,
                kind,
                now,
                later,
            ))
            .await
            .unwrap();
        for client in clients {
            tx.client_sessions()
                .put(ClientSession::new(&session, *client, now, later))
                .await
                .unwrap();
        }
        tx.commit().await.unwrap();
        session.id
    }

    async fn sessions(&self) -> Value {
        let listed = self
            .harness
            .get(
                &admin_path(&format!("/users/{}/sessions", self.user)),
                &self.admin,
            )
            .await;
        assert_eq!(listed.status, StatusCode::OK, "{}", listed.body);
        listed.body
    }

    async fn stored_user(&self) -> kc_model::User {
        let tenant = self.harness.find_tenant(TENANT).await;
        let realm = self.harness.realm(TENANT, REALM).await;
        let tx = self.harness.store.begin(tenant.context()).await.unwrap();
        tx.users()
            .get(realm.context(), self.user)
            .await
            .unwrap()
            .unwrap()
    }
}

fn kinds(sessions: &Value) -> Vec<&str> {
    sessions
        .as_array()
        .unwrap()
        .iter()
        .map(|session| session["kind"].as_str().unwrap())
        .collect()
}

#[tokio::test]
async fn sessions_are_listed_and_ended_with_back_channel_logout() {
    let fixture = Fixture::new().await;
    fixture
        .session(SessionKind::Online, &[fixture.web, fixture.app])
        .await;
    fixture.session(SessionKind::Online, &[]).await;
    fixture.session(SessionKind::Offline, &[fixture.web]).await;

    let viewer = fixture
        .harness
        .token(TENANT, REALM, &[management::role::VIEW_USERS])
        .await;
    let listed = fixture
        .harness
        .get(
            &admin_path(&format!("/users/{}/sessions", fixture.user)),
            &viewer,
        )
        .await;
    assert_eq!(listed.status, StatusCode::OK);
    assert_eq!(kinds(&listed.body), ["online", "online", "offline"]);
    assert_eq!(listed.body[0]["clients"], json!(["app", "web"]));
    let sessions = admin_path(&format!("/users/{}/sessions", fixture.user));
    assert_eq!(
        fixture.harness.delete(&sessions, &viewer).await.status,
        StatusCode::FORBIDDEN
    );

    let online = fixture.harness.delete(&sessions, &fixture.admin).await;
    assert_eq!(online.status, StatusCode::NO_CONTENT, "{}", online.body);
    assert_eq!(kinds(&fixture.sessions().await), ["offline"]);
    assert_eq!(
        *fixture.recorder.sent.lock().await,
        [LOGOUT_URL.parse::<Url>().unwrap()]
    );
    assert_eq!(fixture.stored_user().await.revoked_before, None);

    let all = fixture
        .harness
        .delete(&format!("{sessions}?scope=all"), &fixture.admin)
        .await;
    assert_eq!(all.status, StatusCode::NO_CONTENT);
    assert_eq!(fixture.sessions().await, json!([]));
    assert_eq!(fixture.recorder.sent.lock().await.len(), 2);
    assert!(fixture.stored_user().await.revoked_before.is_some());
}

#[tokio::test]
async fn realm_sessions_are_listed_by_cursor() {
    let fixture = Fixture::new().await;
    let in_web = fixture.session(SessionKind::Online, &[fixture.web]).await;
    fixture.session(SessionKind::Online, &[]).await;
    let offline = fixture.session(SessionKind::Offline, &[fixture.app]).await;
    let viewer = fixture
        .harness
        .token(TENANT, REALM, &[management::role::VIEW_USERS])
        .await;
    let listed = |query: String| {
        let harness = &fixture.harness;
        let viewer = &viewer;
        async move {
            let page = harness
                .get(&admin_path(&format!("/sessions{query}")), viewer)
                .await;
            assert_eq!(page.status, StatusCode::OK, "{}", page.body);
            page.body
        }
    };
    let ids = |page: &Value| -> Vec<String> {
        page["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|session| session["id"].as_str().unwrap().to_owned())
            .collect()
    };

    let first = listed("?max=2".to_owned()).await;
    assert_eq!(ids(&first).len(), 2);
    assert_eq!(first["items"][0]["userId"], fixture.user.to_string());
    let cursor = first["cursor"].as_str().unwrap();
    let rest = listed(format!("?max=2&cursor={cursor}")).await;
    assert_eq!(ids(&rest), [offline.to_string()]);
    assert!(rest.get("cursor").is_none());

    let web = listed(format!("?client={}", fixture.web)).await;
    assert_eq!(ids(&web), [in_web.to_string()]);
    assert_eq!(web["items"][0]["clients"], json!(["web"]));
    let offline_only = listed("?kind=offline".to_owned()).await;
    assert_eq!(ids(&offline_only), [offline.to_string()]);
    assert_eq!(
        ids(&listed(format!("?user={}", fixture.user)).await).len(),
        3
    );

    let garbled = fixture
        .harness
        .get(&admin_path("/sessions?cursor=not-a-cursor"), &viewer)
        .await;
    assert_eq!(garbled.status, StatusCode::BAD_REQUEST);
    assert_eq!(garbled.fields(), ["cursor"]);
    assert_eq!(garbled.body["errors"][0]["code"], "error-not-a-cursor");
}

#[tokio::test]
async fn single_sessions_are_ended_by_id() {
    let fixture = Fixture::new().await;
    let ended = fixture.session(SessionKind::Online, &[fixture.web]).await;
    fixture.session(SessionKind::Online, &[]).await;

    let session = admin_path(&format!("/sessions/{ended}"));
    let deleted = fixture.harness.delete(&session, &fixture.admin).await;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT, "{}", deleted.body);
    let remaining = fixture.sessions().await;
    assert_eq!(remaining.as_array().unwrap().len(), 1);
    assert_ne!(remaining[0]["id"], ended.to_string());
    assert_eq!(fixture.recorder.sent.lock().await.len(), 1);
    assert_eq!(
        fixture
            .harness
            .delete(&session, &fixture.admin)
            .await
            .status,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn revoking_a_consent_ends_the_clients_offline_access() {
    let fixture = Fixture::new().await;
    let tenant = fixture.harness.find_tenant(TENANT).await;
    let realm = fixture.harness.realm(TENANT, REALM).await;
    let tx = fixture.harness.store.begin(tenant.context()).await.unwrap();
    let profile = tx
        .client_scopes()
        .list(realm.context())
        .await
        .unwrap()
        .into_iter()
        .find(|scope| scope.name == "profile")
        .unwrap();
    tx.user_consents()
        .create(UserConsent {
            scopes: BTreeSet::from([profile.id]),
            ..UserConsent::new(realm.context(), fixture.user, fixture.web, Timestamp::now())
        })
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let shared = fixture
        .session(SessionKind::Offline, &[fixture.web, fixture.app])
        .await;
    fixture.session(SessionKind::Offline, &[fixture.web]).await;

    let consents = admin_path(&format!("/users/{}/consents", fixture.user));
    let listed = fixture.harness.get(&consents, &fixture.admin).await;
    assert_eq!(listed.body[0]["clientId"], "web");
    assert_eq!(listed.body[0]["scopes"], json!(["profile"]));

    let revoke = format!("{consents}/{}", fixture.web);
    let revoked = fixture.harness.delete(&revoke, &fixture.admin).await;
    assert_eq!(revoked.status, StatusCode::NO_CONTENT, "{}", revoked.body);
    let remaining = fixture.sessions().await;
    assert_eq!(remaining.as_array().unwrap().len(), 1);
    assert_eq!(remaining[0]["id"], shared.to_string());
    assert_eq!(remaining[0]["clients"], json!(["app"]));
    assert_eq!(
        fixture.harness.get(&consents, &fixture.admin).await.body,
        json!([])
    );
    assert_eq!(
        fixture.harness.delete(&revoke, &fixture.admin).await.status,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn sessions_of_superiors_are_not_ended_by_id() {
    let fixture = Fixture::new().await;
    let tenant = fixture.harness.find_tenant(TENANT).await;
    let realm = fixture.harness.realm(TENANT, REALM).await.context();
    let tx = fixture.harness.store.begin(tenant.context()).await.unwrap();
    let management = tx
        .clients()
        .get_by_client_id(realm, &management::CLIENT_ID.parse().unwrap())
        .await
        .unwrap()
        .unwrap();
    let realm_admin = tx
        .roles()
        .get_by_name(
            realm,
            kc_model::RoleContainer::Client(management.id),
            &management::role::REALM_ADMIN.parse().unwrap(),
        )
        .await
        .unwrap()
        .unwrap();
    tx.users()
        .grant_role(realm, fixture.user, realm_admin.id)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let session = fixture.session(SessionKind::Online, &[]).await;
    let manager = fixture
        .harness
        .token(TENANT, REALM, &[management::role::MANAGE_USERS])
        .await;
    let path = admin_path(&format!("/sessions/{session}"));
    let refused = fixture.harness.delete(&path, &manager).await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN, "{}", refused.body);
    assert_eq!(refused.body["code"], "error-superior");
    assert_eq!(fixture.sessions().await.as_array().unwrap().len(), 1);
    let ended = fixture.harness.delete(&path, &fixture.admin).await;
    assert_eq!(ended.status, StatusCode::NO_CONTENT);
}
