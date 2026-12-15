use std::sync::Arc;

use axum::http::StatusCode;
use kc_federation::Federations;
use kc_federation::testkit::{FakeFederation, FakeWrite};
use kc_model::vocabulary::component;
use kc_model::{Limit, TenantLimits};
use serde_json::json;

use crate::common::{Harness, admin_path};
use crate::quotas::{assert_quota_reached, limit_acme};
use crate::user_federation::{path, provider};

#[tokio::test]
async fn users_the_realm_refuses_get_no_entry_at_the_provider() {
    let directory = FakeFederation::default();
    let federations = Federations::default().with(component::LDAP, Arc::new(directory.clone()));
    let harness = Harness::configured(|state| {
        state
            .with_federations(federations)
            .with_default_limits(TenantLimits {
                users: Some(Limit::At(0)),
                ..TenantLimits::default()
            })
    })
    .await;
    let admin = harness.admin().await;
    let mut taking = provider("corp", "other");
    taking["editMode"] = json!("writable");
    taking["newUsers"] = json!("provider");
    let created = harness.post(&path(""), &admin, taking).await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);

    let users = admin_path("/users");
    assert_quota_reached(
        &harness
            .post(&users, &admin, json!({"username": "newbie"}))
            .await,
    );
    assert_eq!(
        directory.writes(),
        [],
        "the directory is written to once the realm took the user"
    );

    limit_acme(&harness, json!({"users": "unlimited"})).await;
    let newbie = harness
        .post(&users, &admin, json!({"username": "newbie"}))
        .await;
    assert_eq!(newbie.status, StatusCode::CREATED, "{}", newbie.body);
    assert_eq!(newbie.body["origin"]["externalId"], "created-newbie");
    assert_eq!(
        directory.writes(),
        [FakeWrite::Created {
            external_id: "created-newbie".to_owned(),
            username: "newbie".to_owned(),
        }]
    );
}
