mod common;

use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use axum::http::StatusCode;
use chrono::{TimeDelta, Utc};
use common::{Harness, REALM, TENANT, admin_path};
use kc_model::realm::{OtpAlgorithm, OtpDigits};
use kc_model::vocabulary::management;
use kc_model::{
    Credential, CredentialData, CredentialId, CredentialKind, LoginFailures, OtpCredential,
    OtpMode, Secret, UserId,
};
use serde_json::{Value, json};

const OTP_PERIOD: Duration = Duration::from_secs(30);

async fn create_user(harness: &Harness, admin: &str, username: &str) -> UserId {
    let created = harness
        .post(&admin_path("/users"), admin, json!({"username": username}))
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    created.body["id"].as_str().unwrap().parse().unwrap()
}

async fn record_admin_events(harness: &Harness, admin: &str) {
    let enabled = harness
        .put(
            &admin_path("/settings/events"),
            admin,
            json!({"adminEvents": {"includeRepresentation": true}}),
        )
        .await;
    assert_eq!(enabled.status, StatusCode::OK, "{}", enabled.body);
}

/// Stores `data` as a new credential of `user`.
async fn add_credential(harness: &Harness, user: UserId, data: CredentialData) -> CredentialId {
    let tenant = harness.find_tenant(TENANT).await;
    let realm = harness.realm(TENANT, REALM).await;
    let tx = harness.store.begin(tenant.context()).await.unwrap();
    let credential = tx
        .credentials()
        .create(Credential::new(
            CredentialId::generate(),
            realm.context(),
            user,
            data,
            Utc::now(),
        ))
        .await
        .unwrap();
    tx.commit().await.unwrap();
    credential.id
}

fn otp() -> CredentialData {
    CredentialData::Otp(OtpCredential {
        secret: Secret::new("JBSWY3DPEHPK3PXP"),
        algorithm: OtpAlgorithm::Sha1,
        digits: OtpDigits::Six,
        mode: OtpMode::Totp {
            period: OTP_PERIOD,
            last_used_step: None,
        },
    })
}

async fn stored_kinds(harness: &Harness, user: UserId) -> Vec<CredentialKind> {
    let tenant = harness.find_tenant(TENANT).await;
    let realm = harness.realm(TENANT, REALM).await;
    let tx = harness.store.begin(tenant.context()).await.unwrap();
    tx.credentials()
        .list_for_user(realm.context(), user)
        .await
        .unwrap()
        .iter()
        .map(Credential::kind)
        .collect()
}

fn listed_kinds(listed: &Value) -> Vec<&str> {
    listed
        .as_array()
        .unwrap()
        .iter()
        .map(|credential| credential["kind"].as_str().unwrap())
        .collect()
}

/// `(operation, resourcePath)` of the realm's admin events of `resource`, newest first.
async fn admin_events(harness: &Harness, admin: &str, resource: &str) -> Vec<(String, String)> {
    let events = harness
        .get(
            &admin_path(&format!("/admin-events?resource={resource}")),
            admin,
        )
        .await;
    assert_eq!(events.status, StatusCode::OK, "{}", events.body);
    events.body["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|event| {
            (
                event["operation"].as_str().unwrap().to_owned(),
                event["resourcePath"].as_str().unwrap().to_owned(),
            )
        })
        .collect()
}

#[tokio::test]
async fn credentials_are_relabelled_and_deleted() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    record_admin_events(&harness, &admin).await;
    harness
        .put(
            &admin_path("/settings/password-policy"),
            &admin,
            json!({"history": 2}),
        )
        .await;
    let user = create_user(&harness, &admin, "jane").await;
    let password = admin_path(&format!("/users/{user}/password"));
    for secret in ["correct horse battery", "another horse battery"] {
        let set = harness
            .put(&password, &admin, json!({"password": secret}))
            .await;
        assert_eq!(set.status, StatusCode::NO_CONTENT, "{}", set.body);
    }
    let phone = add_credential(&harness, user, otp()).await;
    add_credential(&harness, user, otp()).await;
    let credentials = admin_path(&format!("/users/{user}/credentials"));
    let listed = harness.get(&credentials, &admin).await;
    assert_eq!(listed_kinds(&listed.body), ["password", "otp", "otp"]);
    let stored = stored_kinds(&harness, user).await;
    assert!(stored.contains(&CredentialKind::PasswordHistory));

    let label = admin_path(&format!("/users/{user}/credentials/{phone}/label"));
    let relabelled = harness
        .put(&label, &admin, json!({"label": "  phone  "}))
        .await;
    assert_eq!(relabelled.status, StatusCode::OK, "{}", relabelled.body);
    assert_eq!(relabelled.body["label"], "phone");
    assert_eq!(relabelled.body["kind"], "otp");
    let blank = harness.put(&label, &admin, json!({"label": " "})).await;
    assert_eq!(blank.status, StatusCode::BAD_REQUEST);
    assert_eq!(
        blank.body["errors"],
        json!([{"field": "label", "code": "missingCredentialLabel", "message": "a label is required"}])
    );
    let long = harness
        .put(&label, &admin, json!({"label": "x".repeat(256)}))
        .await;
    assert_eq!(
        long.body["errors"],
        json!([{
            "field": "label",
            "code": "credentialLabelTooLongMessage",
            "message": "the label must be at most 255 characters long",
            "parameters": ["255"],
        }])
    );
    let stranger = create_user(&harness, &admin, "joe").await;
    let elsewhere = harness
        .put(
            &admin_path(&format!("/users/{stranger}/credentials/{phone}/label")),
            &admin,
            json!({"label": "mine"}),
        )
        .await;
    assert_eq!(elsewhere.status, StatusCode::NOT_FOUND);

    let viewer = harness
        .token(TENANT, REALM, &[management::role::VIEW_USERS])
        .await;
    let forbidden = harness
        .delete(&format!("{credentials}?kind=otp"), &viewer)
        .await;
    assert_eq!(forbidden.status, StatusCode::FORBIDDEN);
    let history_kind = harness
        .delete(&format!("{credentials}?kind=password_history"), &admin)
        .await;
    assert_eq!(history_kind.status, StatusCode::BAD_REQUEST);
    let otps = harness
        .delete(&format!("{credentials}?kind=otp"), &admin)
        .await;
    assert_eq!(otps.status, StatusCode::NO_CONTENT, "{}", otps.body);
    let listed = harness.get(&credentials, &admin).await;
    assert_eq!(listed_kinds(&listed.body), ["password"]);

    let password_id = listed.body[0]["id"].as_str().unwrap().to_owned();
    let one = admin_path(&format!("/users/{user}/credentials/{password_id}"));
    let removed = harness.delete(&one, &admin).await;
    assert_eq!(removed.status, StatusCode::NO_CONTENT, "{}", removed.body);
    assert_eq!(
        stored_kinds(&harness, user).await,
        [] as [CredentialKind; 0]
    );
    assert_eq!(
        harness.delete(&one, &admin).await.status,
        StatusCode::NOT_FOUND
    );

    let events = admin_events(&harness, &admin, "credential").await;
    let path = |id: &str| format!("users/{user}/credentials/{id}");
    assert_eq!(events.len(), 4, "{events:?}");
    assert_eq!(events[0], ("delete".to_owned(), path(&password_id)));
    assert!(
        events[1..3]
            .iter()
            .all(|(operation, _)| operation == "delete")
    );
    assert_eq!(events[3], ("update".to_owned(), path(&phone.to_string())));
}

#[tokio::test]
async fn login_failures_are_read_and_cleared_per_user_and_realm() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    record_admin_events(&harness, &admin).await;
    let jane = create_user(&harness, &admin, "jane").await;
    let joe = create_user(&harness, &admin, "joe").await;
    let now = Utc::now();
    let tenant = harness.find_tenant(TENANT).await;
    let realm = harness.realm(TENANT, REALM).await;
    let tx = harness.store.begin(tenant.context()).await.unwrap();
    for user in [jane, joe] {
        tx.login_failures()
            .put(LoginFailures {
                failures: 5,
                temporary_lockouts: 1,
                last_failure: Some(now),
                last_ip: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                locked_until: Some(now + TimeDelta::minutes(15)),
                ..LoginFailures::none(realm.context(), user)
            })
            .await
            .unwrap();
    }
    tx.commit().await.unwrap();
    let failures = |user: UserId| admin_path(&format!("/users/{user}/login-failures"));

    let viewer = harness
        .token(TENANT, REALM, &[management::role::VIEW_USERS])
        .await;
    let locked = harness.get(&failures(jane), &viewer).await;
    assert_eq!(locked.status, StatusCode::OK, "{}", locked.body);
    assert_eq!(locked.body["locked"], true);
    assert_eq!(locked.body["failures"], 5);
    assert_eq!(locked.body["temporaryLockouts"], 1);
    assert_eq!(locked.body["lastIp"], "127.0.0.1");
    assert!(locked.body["lockedUntil"].is_string());
    assert_eq!(
        harness.delete(&failures(jane), &viewer).await.status,
        StatusCode::FORBIDDEN
    );

    let cleared = harness.delete(&failures(jane), &admin).await;
    assert_eq!(cleared.status, StatusCode::NO_CONTENT, "{}", cleared.body);
    let unlocked = harness.get(&failures(jane), &admin).await;
    assert_eq!(
        unlocked.body,
        json!({"locked": false, "failures": 0, "secondFactorFailures": 0, "temporaryLockouts": 0})
    );
    let again = harness.delete(&failures(jane), &admin).await;
    assert_eq!(again.status, StatusCode::NO_CONTENT);

    let all = harness.delete(&admin_path("/login-failures"), &admin).await;
    assert_eq!(all.status, StatusCode::NO_CONTENT, "{}", all.body);
    assert_eq!(
        harness.get(&failures(joe), &admin).await.body["locked"],
        false
    );
    assert_eq!(
        harness
            .get(&failures(UserId::generate()), &admin)
            .await
            .status,
        StatusCode::NOT_FOUND
    );

    assert_eq!(
        admin_events(&harness, &admin, "user_login_failure").await,
        [
            ("delete".to_owned(), "login-failures".to_owned()),
            ("delete".to_owned(), format!("users/{jane}/login-failures")),
        ]
    );
}
