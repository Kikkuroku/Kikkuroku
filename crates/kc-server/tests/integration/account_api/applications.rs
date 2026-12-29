//! Listing applications and revoking their access.

use axum::http::{Method, StatusCode};
use kc_model::vocabulary::scope;
use kc_model::{
    ClientIdentifier, ClientScopeId, ClientSession, EventKind, ScopeName, SessionKind, TimeDelta,
    Timestamp, UserConsent, UserSession, UserSessionId, Username,
};
use serde_json::{Value, json};

use super::{JANE, NOBODY, Response, SPA, Server, VIEWER, server};

const APPLICATIONS: &str = "/t/acme/realms/main/account/v1/applications";
const SEPARATOR: &str = "/";
const CONSENT: &str = "consent";
const SESSIONS: &str = "sessions";
const UNKNOWN: &str = "unknown";

fn application(client: &str, rest: &str) -> String {
    [APPLICATIONS, SEPARATOR, client, SEPARATOR, rest].concat()
}

/// The listed application with `client_id`, or null.
fn listed(response: &Response, client_id: &str) -> Value {
    response
        .json()
        .as_array()
        .into_iter()
        .flatten()
        .find(|application| application["clientId"] == client_id)
        .cloned()
        .unwrap_or(Value::Null)
}

fn client_ids(response: &Response) -> Vec<String> {
    response
        .json()
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|application| application["clientId"].as_str().map(str::to_owned))
        .collect()
}

impl Server {
    async fn applications(&self, token: &str) -> Response {
        self.call(Method::GET, APPLICATIONS, token, None).await
    }

    /// Jane's consent to `client`'s `profile` scope.
    async fn consent(&self, client: &str) {
        self.consent_to(client, &[scope::PROFILE]).await;
    }

    /// Jane's consent to `client`'s `scopes`; their ids, in order.
    async fn consent_to(&self, client: &str, scopes: &[&str]) -> Vec<ClientScopeId> {
        let tx = self.store.begin(self.tenant.context()).await.unwrap();
        let ctx = self.realm.context();
        let jane = tx
            .users()
            .get_by_username(ctx, &Username::parse(JANE).unwrap())
            .await
            .unwrap()
            .unwrap();
        let client = tx
            .clients()
            .get_by_client_id(ctx, &ClientIdentifier::parse(client).unwrap())
            .await
            .unwrap()
            .unwrap();
        let mut ids = Vec::new();
        for name in scopes {
            let found = tx
                .client_scopes()
                .get_by_name(ctx, &ScopeName::parse(name).unwrap())
                .await
                .unwrap()
                .unwrap();
            ids.push(found.id);
        }
        let now = Timestamp::now();
        tx.user_consents()
            .create(UserConsent::new(ctx, jane.id, client.id, now).granting(ids.clone(), now))
            .await
            .unwrap();
        tx.commit().await.unwrap();
        ids
    }

    /// An offline session of Jane's that `client` has a part in.
    async fn offline_access(&self, client: &str) -> UserSessionId {
        let tx = self.store.begin(self.tenant.context()).await.unwrap();
        let ctx = self.realm.context();
        let jane = tx
            .users()
            .get_by_username(ctx, &Username::parse(JANE).unwrap())
            .await
            .unwrap()
            .unwrap();
        let client = tx
            .clients()
            .get_by_client_id(ctx, &ClientIdentifier::parse(client).unwrap())
            .await
            .unwrap()
            .unwrap();
        let now = Timestamp::now();
        let expires = now + TimeDelta::days(1);
        let session = tx
            .user_sessions()
            .create(UserSession::new(
                UserSessionId::generate(),
                ctx,
                jane.id,
                SessionKind::Offline,
                now,
                expires,
            ))
            .await
            .unwrap();
        tx.client_sessions()
            .put(ClientSession::new(&session, client.id, now, expires))
            .await
            .unwrap();
        tx.commit().await.unwrap();
        session.id
    }

    async fn session_exists(&self, id: UserSessionId) -> bool {
        let tx = self.store.begin(self.tenant.context()).await.unwrap();
        let session = tx
            .user_sessions()
            .get(self.realm.context(), id, Timestamp::now())
            .await
            .unwrap();
        tx.rollback().await.unwrap();
        session.is_some()
    }
}

#[tokio::test]
async fn users_list_the_applications_they_use_with_consents_and_offline_access() {
    let server = server().await;
    let token = server.token(SPA).await;
    server.consent(VIEWER).await;
    server.offline_access(NOBODY).await;

    let applications = server.applications(&token).await;

    assert_eq!(applications.status, StatusCode::OK, "{}", applications.body);
    assert_eq!(client_ids(&applications), [NOBODY, SPA, VIEWER]);
    let spa = listed(&applications, SPA);
    assert_eq!(spa["inUse"], true);
    assert_eq!(spa["offlineAccess"], false);
    assert!(spa["consent"].is_null());
    let nobody = listed(&applications, NOBODY);
    assert_eq!(nobody["inUse"], false);
    assert_eq!(nobody["offlineAccess"], true);
    let viewer = listed(&applications, VIEWER);
    assert_eq!(viewer["inUse"], false);
    assert_eq!(
        viewer["consent"]["grantedScopes"][0]["name"],
        scope::PROFILE
    );
}

#[tokio::test]
async fn revoking_consent_ends_the_offline_access_it_allowed() {
    let server = server().await;
    let token = server.token(SPA).await;
    server.consent(SPA).await;
    let offline = server.offline_access(SPA).await;

    let revoked = server
        .call(Method::DELETE, &application(SPA, CONSENT), &token, None)
        .await;
    let unknown = server
        .call(Method::DELETE, &application(UNKNOWN, CONSENT), &token, None)
        .await;

    assert_eq!(revoked.status, StatusCode::NO_CONTENT, "{}", revoked.body);
    assert_eq!(unknown.status, StatusCode::NOT_FOUND, "{}", unknown.body);
    assert!(!server.session_exists(offline).await);
    let spa = listed(&server.applications(&token).await, SPA);
    assert_eq!(spa["inUse"], true);
    assert_eq!(spa["offlineAccess"], false);
    assert!(spa["consent"].is_null());
    assert_eq!(server.login_events(EventKind::RevokeGrant).await, 1);
}

#[tokio::test]
async fn revoking_an_applications_sessions_signs_it_out_everywhere() {
    let server = server().await;
    let first = server.token(SPA).await;
    let token = server.token(SPA).await;
    let offline = server.offline_access(SPA).await;
    let other = server.offline_access(NOBODY).await;

    let unknown = server
        .call(
            Method::DELETE,
            &application(UNKNOWN, SESSIONS),
            &token,
            None,
        )
        .await;
    let revoked = server
        .call(Method::DELETE, &application(SPA, SESSIONS), &token, None)
        .await;

    assert_eq!(unknown.status, StatusCode::NO_CONTENT, "{}", unknown.body);
    assert_eq!(revoked.status, StatusCode::NO_CONTENT, "{}", revoked.body);
    assert!(!server.session_exists(offline).await);
    assert!(server.session_exists(other).await);
    assert_eq!(
        server.applications(&first).await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        server.applications(&token).await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(server.login_events(EventKind::Logout).await, 3);
}

#[tokio::test]
async fn consents_narrow_to_some_of_their_scopes_and_the_application_signs_in_again() {
    let server = server().await;
    let token = server.token(SPA).await;
    let ids = server
        .consent_to(NOBODY, &[scope::PROFILE, scope::EMAIL])
        .await;
    let offline = server.offline_access(NOBODY).await;
    let keeping = |kept: &[ClientScopeId]| json!({"grantedScopes": kept.iter().map(|id| json!({"id": id})).collect::<Vec<_>>()});
    let consent = application(NOBODY, CONSENT);

    let narrowed = server
        .call(Method::PUT, &consent, &token, Some(keeping(&ids[..1])))
        .await;
    assert_eq!(narrowed.status, StatusCode::NO_CONTENT, "{}", narrowed.body);
    assert!(!server.session_exists(offline).await);
    let nobody = listed(&server.applications(&token).await, NOBODY);
    assert_eq!(
        nobody["consent"]["grantedScopes"]
            .as_array()
            .map(|scopes| scopes
                .iter()
                .map(|scope| scope["name"].clone())
                .collect::<Vec<_>>()),
        Some(vec![json!(scope::PROFILE)])
    );

    let widened = server
        .call(Method::PUT, &consent, &token, Some(keeping(&ids[1..])))
        .await;
    assert_eq!(widened.status, StatusCode::BAD_REQUEST, "{}", widened.body);
    let unknown = server
        .call(
            Method::PUT,
            &application(UNKNOWN, CONSENT),
            &token,
            Some(keeping(&[])),
        )
        .await;
    assert_eq!(unknown.status, StatusCode::NOT_FOUND, "{}", unknown.body);

    let emptied = server
        .call(Method::PUT, &consent, &token, Some(keeping(&[])))
        .await;
    assert_eq!(emptied.status, StatusCode::NO_CONTENT, "{}", emptied.body);
    assert!(listed(&server.applications(&token).await, NOBODY).is_null());
    assert_eq!(server.login_events(EventKind::RevokeGrant).await, 2);
}
