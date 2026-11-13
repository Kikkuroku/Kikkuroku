//! Deleting the account, with a step-up.

use axum::body::Body;
use axum::http::header::WWW_AUTHENTICATE;
use axum::http::{Method, Request, StatusCode};
use kc_core::built_in_client_role;
use kc_model::realm::AccountSettings;
use kc_model::vocabulary::account;
use kc_model::{AuthenticationLevel, EventKind, Realm};

use super::{DOCUMENT, DOCUMENTED_PATH, JANE, SPA, Server, server};

const GOLD: &str = "gold";
const GOLD_LEVEL: AuthenticationLevel = AuthenticationLevel::new(2);

impl Server {
    async fn grant_deletion(&self) {
        let tx = self.store.begin(self.tenant.context()).await.unwrap();
        let jane = tx
            .users()
            .get_by_username(self.realm.context(), &JANE.parse().unwrap())
            .await
            .unwrap()
            .unwrap();
        let role = built_in_client_role(
            self.realm.id,
            account::CLIENT_ID,
            account::role::DELETE_ACCOUNT,
        );
        tx.users()
            .grant_role(self.realm.context(), jane.id, role)
            .await
            .unwrap();
        tx.commit().await.unwrap();
    }

    /// Makes sensitive operations need the level `gold`, which a password login does not reach.
    pub(super) async fn require_gold(&self) {
        let tx = self.store.begin(self.tenant.context()).await.unwrap();
        let realm = tx
            .realms()
            .get(self.realm.context())
            .await
            .unwrap()
            .unwrap();
        tx.realms()
            .update(Realm {
                acr_levels: [(GOLD.parse().unwrap(), GOLD_LEVEL)].into_iter().collect(),
                account: AccountSettings {
                    level: Some(GOLD.parse().unwrap()),
                    ..realm.account.clone()
                },
                ..realm
            })
            .await
            .unwrap();
        tx.commit().await.unwrap();
    }

    async fn jane_exists(&self) -> bool {
        let tx = self.store.begin(self.tenant.context()).await.unwrap();
        let jane = tx
            .users()
            .get_by_username(self.realm.context(), &JANE.parse().unwrap())
            .await
            .unwrap();
        tx.rollback().await.unwrap();
        jane.is_some()
    }
}

#[tokio::test]
async fn users_with_the_role_delete_their_account_after_a_recent_login() {
    let server = server().await;
    let token = server.token(SPA).await;
    let refused = server.account(Method::DELETE, &token, None).await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN, "{}", refused.body);

    server.grant_deletion().await;
    let token = server.token(SPA).await;
    let deleted = server.account(Method::DELETE, &token, None).await;

    assert_eq!(deleted.status, StatusCode::NO_CONTENT, "{}", deleted.body);
    assert!(!server.jane_exists().await);
    assert_eq!(server.login_events(EventKind::DeleteAccount).await, 1);
}

#[tokio::test]
async fn sensitive_operations_ask_for_a_step_up_the_session_lacks() {
    let server = server().await;
    server.grant_deletion().await;
    server.require_gold().await;
    let token = server.token(SPA).await;

    let refused = server.account(Method::DELETE, &token, None).await;

    assert_eq!(refused.status, StatusCode::UNAUTHORIZED, "{}", refused.body);
    assert_eq!(
        refused.headers[WWW_AUTHENTICATE],
        r#"Bearer error="insufficient_user_authentication", max_age="300", acr_values="gold""#
    );
    assert!(server.jane_exists().await);
    let document = server
        .send(Request::get(DOCUMENT).body(Body::empty()).unwrap())
        .await
        .json();
    assert_eq!(
        document["paths"][DOCUMENTED_PATH]["delete"]["x-step-up"],
        true
    );
    assert!(document["paths"][DOCUMENTED_PATH]["get"]["x-step-up"].is_null());
}
