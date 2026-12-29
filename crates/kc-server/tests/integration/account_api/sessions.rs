//! Listing and ending sessions.

use axum::http::{Method, StatusCode};
use kc_model::{
    EventKind, SessionKind, TimeDelta, Timestamp, UserSession, UserSessionId, Username,
};
use serde_json::{Value, json};

use super::{CLIENT_ADDRESS, Network, Response, SPA, Server, server, server_at};

const SESSIONS: &str = "/t/acme/realms/main/account/v1/sessions";
const SEPARATOR: &str = "/";
const MAX: &str = "max";

fn session(id: &str) -> String {
    [SESSIONS, SEPARATOR, id].concat()
}

fn listed(response: &Response) -> Vec<Value> {
    response.json().as_array().cloned().unwrap_or_default()
}

fn ids(response: &Response) -> Vec<String> {
    listed(response)
        .iter()
        .filter_map(|session| session["id"].as_str().map(str::to_owned))
        .collect()
}

impl Server {
    async fn sessions(&self, token: &str) -> Response {
        self.call(Method::GET, SESSIONS, token, None).await
    }

    /// A session of another user, started directly in the store.
    async fn foreign_session(&self, username: &str) -> UserSessionId {
        let tx = self.store.begin(self.tenant.context()).await.unwrap();
        let user = tx
            .users()
            .get_by_username(self.realm.context(), &Username::parse(username).unwrap())
            .await
            .unwrap()
            .unwrap();
        let now = Timestamp::now();
        let created = tx
            .user_sessions()
            .create(UserSession::new(
                UserSessionId::generate(),
                self.realm.context(),
                user.id,
                SessionKind::Online,
                now,
                now + TimeDelta::hours(1),
            ))
            .await
            .unwrap();
        tx.commit().await.unwrap();
        created.id
    }
}

#[tokio::test]
async fn users_see_their_sessions_with_address_device_and_applications() {
    let server = server().await;
    server.token(SPA).await;
    let token = server.token(SPA).await;

    let sessions = server.sessions(&token).await;

    assert_eq!(sessions.status, StatusCode::OK, "{}", sessions.body);
    let listed = listed(&sessions);
    assert_eq!(listed.len(), 2, "{}", sessions.body);
    let current = &listed[0];
    assert_eq!(current["current"], true);
    assert_eq!(listed[1]["current"], false);
    assert_eq!(current["ipAddress"], CLIENT_ADDRESS.to_string());
    assert_eq!(
        current["device"],
        json!({
            "browser": { "name": "Firefox", "version": "131.0" },
            "os": { "name": "Linux" },
            "formFactor": "desktop",
        })
    );
    assert_eq!(current["clients"][0]["clientId"], SPA);
    assert!(current["lastAccess"].is_string());
}

#[tokio::test]
async fn users_end_one_session_or_every_other() {
    let server = server().await;
    let first = server.token(SPA).await;
    server.token(SPA).await;
    server.token(SPA).await;
    let token = server.token(SPA).await;
    let all = ids(&server.sessions(&token).await);
    assert_eq!(all.len(), 4);

    let ended = server
        .call(Method::DELETE, &session(&all[3]), &token, None)
        .await;
    assert_eq!(ended.status, StatusCode::NO_CONTENT, "{}", ended.body);
    assert_eq!(ids(&server.sessions(&token).await).len(), 3);

    let others = server.call(Method::DELETE, SESSIONS, &token, None).await;
    assert_eq!(others.status, StatusCode::NO_CONTENT, "{}", others.body);
    assert_eq!(ids(&server.sessions(&token).await), [all[0].clone()]);
    assert_eq!(
        server.sessions(&first).await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(server.login_events(EventKind::Logout).await, 3);
}

#[tokio::test]
async fn ending_other_sessions_asks_for_a_step_up_the_session_lacks() {
    let server = server().await;
    server.require_gold().await;
    let other = server.token(SPA).await;
    let token = server.token(SPA).await;
    let all = ids(&server.sessions(&token).await);
    assert_eq!(all.len(), 2);

    for path in [SESSIONS.to_owned(), session(&all[1])] {
        let refused = server.call(Method::DELETE, &path, &token, None).await;
        assert_eq!(
            refused.status,
            StatusCode::UNAUTHORIZED,
            "{path}: {}",
            refused.body
        );
    }
    assert_eq!(server.sessions(&other).await.status, StatusCode::OK);
    let own = server
        .call(Method::DELETE, &session(&all[0]), &token, None)
        .await;
    assert_eq!(own.status, StatusCode::NO_CONTENT, "{}", own.body);
}

#[tokio::test]
async fn sessions_of_other_users_are_not_found() {
    let server = server().await;
    let token = server.token(SPA).await;
    let foreign = server.foreign_session(MAX).await;

    let refused = server
        .call(Method::DELETE, &session(&foreign.to_string()), &token, None)
        .await;
    let unknown = server
        .call(
            Method::DELETE,
            &session(&UserSessionId::generate().to_string()),
            &token,
            None,
        )
        .await;

    assert_eq!(refused.status, StatusCode::NOT_FOUND, "{}", refused.body);
    assert_eq!(unknown.status, StatusCode::NOT_FOUND, "{}", unknown.body);
    assert_eq!(server.login_events(EventKind::Logout).await, 0);
}

#[tokio::test]
async fn sessions_record_the_client_a_trusted_proxy_forwards() {
    let server = server_at(Network::BehindProxy).await;
    let token = server.token(SPA).await;
    let sessions = server.sessions(&token).await;
    assert_eq!(sessions.status, StatusCode::OK, "{}", sessions.body);
    assert_eq!(
        listed(&sessions)[0]["ipAddress"],
        CLIENT_ADDRESS.to_string(),
        "not the proxy, not what the client claimed"
    );
}
