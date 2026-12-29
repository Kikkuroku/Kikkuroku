use std::sync::Arc;

use axum::http::StatusCode;
use kc_federation::testkit::FakeFederation;
use kc_federation::{FederatedUser, Federations};
use kc_model::vocabulary::{component, management};
use kc_model::{FederationLink, User, UserId, UserOrigin};
use serde_json::json;

use crate::common::{Harness, REALM, TENANT, admin_path};
use crate::user_federation::{path, provider};

/// What the fake directory says of itself when it cannot be reached.
const DIRECTORY_TEXT: &str = "fake directory";
const UNREACHABLE: &str = "unreachable";

#[tokio::test]
async fn directory_failures_are_answered_without_the_directorys_words() {
    let directory = FakeFederation::default()
        .with_user(FederatedUser::new("1", "jane".parse().unwrap()), "secret")
        .unavailable(UNREACHABLE);
    let federations = Federations::default().with(component::LDAP, Arc::new(directory));
    let harness = Harness::configured(|state| state.with_federations(federations)).await;
    let admin = harness.admin().await;
    let mut writable = provider(UNREACHABLE, "other");
    writable["editMode"] = json!("writable");
    let created = harness.post(&path(""), &admin, writable).await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    let provider_id = created.body["id"].as_str().unwrap().to_owned();
    let tenant = harness.find_tenant(TENANT).await;
    let realm = harness.realm(TENANT, REALM).await;
    let tx = harness.store.begin(tenant.context()).await.unwrap();
    let jane = tx
        .users()
        .create(
            User::new(
                UserId::generate(),
                realm.context(),
                "jane".parse().unwrap(),
                kc_model::Timestamp::now(),
            )
            .with_origin(UserOrigin::Federated(FederationLink {
                provider: provider_id.parse().unwrap(),
                external_id: "1".to_owned(),
            })),
        )
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let manager = harness
        .token(TENANT, REALM, &[management::role::MANAGE_USERS])
        .await;
    let user = admin_path(&format!("/users/{}", jane.id));

    let mut renamed = harness.get(&user, &admin).await.body;
    renamed["lastName"] = json!("Roe");
    let answers = [
        harness.put(&user, &manager, renamed).await,
        harness
            .put(
                &format!("{user}/password"),
                &manager,
                json!({"password": "Another-Secret-42"}),
            )
            .await,
        harness.delete(&user, &manager).await,
    ];
    for answer in &answers {
        assert_eq!(answer.status, StatusCode::BAD_GATEWAY, "{}", answer.body);
        assert!(
            !answer.body.to_string().contains(DIRECTORY_TEXT),
            "{}",
            answer.body
        );
    }
}
