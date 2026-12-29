use std::sync::Arc;

use crate::common::{Harness, REALM, TENANT, TEST_HASHING, admin_path};
use axum::http::StatusCode;
use kc_crypto::{HashVerifier, HashVerifiers, PasswordHash};
use kc_model::vocabulary::management;
use kc_model::vocabulary::required_action::UPDATE_PASSWORD;
use kc_model::{
    AdminOperation, AdminResource, CredentialData, CredentialKind, Timestamp, User, UserId,
};
use kc_storage::{AdminEventQuery, Page};
use serde_json::{Value, json};

fn usernames(page: &Value) -> Vec<String> {
    page["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|user| user["username"].as_str().unwrap().to_owned())
        .collect()
}

/// What `jane123` breaks for `jane` under a minimum length of 10 and the not-username rule.
fn weak_password_violations() -> Value {
    json!([
        {
            "field": "password",
            "code": "invalidPasswordMinLengthMessage",
            "message": "must be at least 10 characters long",
            "parameters": ["10"],
        },
        {
            "field": "password",
            "code": "invalidPasswordNotUsernameMessage",
            "message": "must not contain the username",
        },
    ])
}

async fn create(harness: &Harness, admin: &str, body: Value) -> String {
    let created = harness.post(&admin_path("/users"), admin, body).await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    created.body["id"].as_str().unwrap().to_owned()
}

#[tokio::test]
async fn users_are_created_read_updated_and_deleted() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let created = harness
        .post(
            &admin_path("/users"),
            &admin,
            json!({
                "username": "Jane",
                "email": "jane@example.com",
                "emailVerified": true,
                "firstName": "Jane",
                "requiredActions": ["verify-email"],
            }),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED);
    assert_eq!(created.body["username"], "jane");
    assert_eq!(created.body["origin"], json!({"type": "local"}));
    assert!(created.body["createdAt"].is_string());
    let path = admin_path(&format!("/users/{}", created.body["id"].as_str().unwrap()));

    let sent = Value::Object(
        created
            .body
            .as_object()
            .unwrap()
            .clone()
            .into_iter()
            .chain([("lastName".to_owned(), json!("Doe"))])
            .collect(),
    );
    let updated = harness.put(&path, &admin, sent).await;
    assert_eq!(updated.status, StatusCode::OK);
    assert_eq!(updated.body["lastName"], "Doe");
    assert_eq!(updated.body["createdAt"], created.body["createdAt"]);
    assert_eq!(harness.get(&path, &admin).await.body, updated.body);

    assert_eq!(
        harness.delete(&path, &admin).await.status,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        harness.get(&path, &admin).await.status,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn invalid_users_are_rejected_with_field_paths() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let path = admin_path("/users");
    let spaced = harness
        .post(&path, &admin, json!({"username": "jane doe"}))
        .await;
    assert_eq!(spaced.fields(), ["username"]);
    let invalid = harness
        .post(
            &path,
            &admin,
            json!({"username": "jane", "emailVerified": true, "requiredActions": ["fly"]}),
        )
        .await;
    assert_eq!(invalid.fields(), ["emailVerified", "requiredActions"]);
    let bad_email = harness
        .post(&path, &admin, json!({"username": "jane", "email": "nope"}))
        .await;
    assert_eq!(bad_email.fields(), ["email"]);
    assert_eq!(bad_email.body["errors"][0]["code"], "error-invalid-email");
    let unmanaged = harness
        .post(
            &path,
            &admin,
            json!({"username": "jane", "attributes": {"department": ["it"]}}),
        )
        .await;
    assert_eq!(unmanaged.fields(), ["attributes.department"]);
    let short = harness.post(&path, &admin, json!({"username": "j"})).await;
    assert_eq!(short.fields(), ["username"]);
    assert_eq!(
        short.body["errors"][0]["parameters"],
        json!(["username", "3", "255"])
    );

    create(&harness, &admin, json!({"username": "jane"})).await;
    let duplicate = harness
        .post(&path, &admin, json!({"username": "JANE"}))
        .await;
    assert_eq!(duplicate.status, StatusCode::CONFLICT);
}

#[tokio::test]
async fn names_that_are_another_user_s_other_name_are_rejected() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let path = admin_path("/users");
    create(
        &harness,
        &admin,
        json!({"username": "jane", "email": "jane@corp.example"}),
    )
    .await;
    let named = harness
        .post(&path, &admin, json!({"username": "jane@corp.example"}))
        .await;
    assert_eq!(named.fields(), ["username"], "{}", named.body);

    create(&harness, &admin, json!({"username": "joe@corp.example"})).await;
    let addressed = harness
        .post(
            &path,
            &admin,
            json!({"username": "joseph", "email": "joe@corp.example"}),
        )
        .await;
    assert_eq!(addressed.fields(), ["email"], "{}", addressed.body);

    let joseph = create(&harness, &admin, json!({"username": "joseph"})).await;
    let joseph = format!("{path}/{joseph}");
    let mut moved = harness.get(&joseph, &admin).await.body;
    moved["email"] = json!("joe@corp.example");
    let moved = harness.put(&joseph, &admin, moved).await;
    assert_eq!(moved.fields(), ["email"], "{}", moved.body);

    let own = harness
        .post(
            &path,
            &admin,
            json!({"username": "ann@corp.example", "email": "ann@corp.example"}),
        )
        .await;
    assert_eq!(own.status, StatusCode::CREATED, "{}", own.body);
}

#[tokio::test]
async fn users_are_searched_counted_and_paged() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    for (username, enabled) in [("alice", true), ("albert", false), ("bob", true)] {
        create(
            &harness,
            &admin,
            json!({"username": username, "enabled": enabled}),
        )
        .await;
    }
    let all = harness.get(&admin_path("/users"), &admin).await;
    assert_eq!(usernames(&all.body), ["albert", "alice", "bob"]);
    let page = harness
        .get(&admin_path("/users?search=AL&max=1&first=1"), &admin)
        .await;
    assert_eq!(usernames(&page.body), ["alice"]);
    assert_eq!(page.body["next"], Value::Null);
    let enabled = harness
        .get(&admin_path("/users?search=al&enabled=true"), &admin)
        .await;
    assert_eq!(usernames(&enabled.body), ["alice"]);
    let exact = harness
        .get(&admin_path("/users?username=al&exact=true"), &admin)
        .await;
    assert_eq!(usernames(&exact.body), Vec::<String>::new());
    let count = harness
        .get(&admin_path("/users/count?search=al"), &admin)
        .await;
    assert_eq!(count.body, json!({"count": 2}));
    let with_service_accounts = harness
        .get(&admin_path("/users/count?serviceAccounts=true"), &admin)
        .await;
    assert_eq!(with_service_accounts.body["count"], 4);
}

#[tokio::test]
async fn service_accounts_are_deleted_with_their_client_only() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let accounts = harness
        .get(&admin_path("/users?serviceAccounts=true"), &admin)
        .await;
    let account = accounts.body["items"][0]["id"].as_str().unwrap().to_owned();
    assert_eq!(
        accounts.body["items"][0]["origin"]["type"],
        "service_account"
    );
    assert_eq!(
        harness
            .delete(&admin_path(&format!("/users/{account}")), &admin)
            .await
            .status,
        StatusCode::CONFLICT
    );
}

#[tokio::test]
async fn roles_are_granted_and_revoked() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let user = create(&harness, &admin, json!({"username": "jane"})).await;
    let role = harness
        .post(&admin_path("/roles"), &admin, json!({"name": "auditor"}))
        .await
        .body["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let mapping = admin_path(&format!("/users/{user}/role-mappings/{role}"));
    assert_eq!(
        harness.put(&mapping, &admin, json!(null)).await.status,
        StatusCode::NO_CONTENT
    );
    let direct = harness
        .get(&admin_path(&format!("/users/{user}/role-mappings")), &admin)
        .await;
    assert_eq!(direct.body[0]["name"], "auditor");
    let effective = harness
        .get(
            &admin_path(&format!("/users/{user}/role-mappings/effective")),
            &admin,
        )
        .await;
    let names: Vec<&str> = effective
        .body
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        names,
        [
            "auditor",
            "default-roles-main",
            "manage-account",
            "offline_access",
            "view-profile"
        ]
    );

    assert_eq!(
        harness.delete(&mapping, &admin).await.status,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        harness.delete(&mapping, &admin).await.status,
        StatusCode::NOT_FOUND
    );
    let unknown = admin_path(&format!(
        "/users/{user}/role-mappings/{}",
        kc_model::RoleId::generate()
    ));
    assert_eq!(
        harness.put(&unknown, &admin, json!(null)).await.status,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn passwords_follow_the_realm_policy_and_may_be_temporary() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    harness
        .put(
            &admin_path("/settings/password-policy"),
            &admin,
            json!({"minLength": 10, "notUsername": true, "history": 2}),
        )
        .await;
    harness
        .put(
            &admin_path("/settings/events"),
            &admin,
            json!({"adminEvents": {"includeRepresentation": true}}),
        )
        .await;
    let user = create(&harness, &admin, json!({"username": "jane"})).await;
    let path = admin_path(&format!("/users/{user}/password"));

    let weak = harness
        .put(&path, &admin, json!({"password": "jane123"}))
        .await;
    assert_eq!(weak.status, StatusCode::BAD_REQUEST);
    assert_eq!(weak.fields(), ["password", "password"]);
    assert_eq!(weak.body["errors"], weak_password_violations());
    let set = harness
        .put(
            &path,
            &admin,
            json!({"password": "correct horse battery", "temporary": true}),
        )
        .await;
    assert_eq!(set.status, StatusCode::NO_CONTENT);
    let read = harness
        .get(&admin_path(&format!("/users/{user}")), &admin)
        .await;
    assert_eq!(read.body["requiredActions"], json!([UPDATE_PASSWORD]));

    harness
        .put(&path, &admin, json!({"password": "another horse battery"}))
        .await;
    let reused = harness
        .put(&path, &admin, json!({"password": "correct horse battery"}))
        .await;
    assert_eq!(reused.status, StatusCode::BAD_REQUEST);
    assert_eq!(
        reused.body["errors"],
        json!([{
            "field": "password",
            "code": "invalidPasswordHistoryMessage",
            "message": "must not be one of the last 2 passwords",
            "parameters": ["2"],
        }])
    );
    let read = harness
        .get(&admin_path(&format!("/users/{user}")), &admin)
        .await;
    assert_eq!(read.body["requiredActions"], json!([]));

    let tenant = harness.find_tenant(TENANT).await;
    let realm = harness.realm(TENANT, REALM).await;
    let tx = harness.store.begin(tenant.context()).await.unwrap();
    let credentials = tx
        .credentials()
        .list_for_user(realm.context(), user.parse::<UserId>().unwrap())
        .await
        .unwrap();
    let kinds: Vec<_> = credentials.iter().map(kc_model::Credential::kind).collect();
    assert_eq!(
        kinds,
        [CredentialKind::Password, CredentialKind::PasswordHistory]
    );
    let CredentialData::Password(hash) = &credentials[0].data else {
        panic!("expected a password");
    };
    assert!(HashVerifiers::built_in().verify(hash, "another horse battery"));
    let listed = harness
        .get(&admin_path(&format!("/users/{user}/credentials")), &admin)
        .await;
    assert_eq!(listed.status, StatusCode::OK);
    assert_eq!(listed.body[0]["kind"], "password");
    assert_eq!(listed.body[0].get("data"), None);
    let unknown = harness
        .get(
            &admin_path(&format!("/users/{}/credentials", UserId::generate())),
            &admin,
        )
        .await;
    assert_eq!(unknown.status, StatusCode::NOT_FOUND);
    assert_eq!(credentials[0].version, 1);
    let events = tx
        .events()
        .admin_events(realm.context(), &AdminEventQuery::default(), Page::first(1))
        .await
        .unwrap();
    assert_eq!(events[0].operation, AdminOperation::Action);
    assert_eq!(events[0].resource, AdminResource::User);
    assert_eq!(events[0].resource_path, format!("users/{user}/password"));
    assert_eq!(events[0].representation, None);
}

#[tokio::test]
async fn password_hashes_are_imported_when_a_verifier_takes_them() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    harness
        .put(
            &admin_path("/settings/events"),
            &admin,
            json!({"adminEvents": {"includeRepresentation": true}}),
        )
        .await;
    let user = create(&harness, &admin, json!({"username": "jane"})).await;
    let path = admin_path(&format!("/users/{user}/password-hash"));
    let hash = TEST_HASHING.hash("imported horse battery").unwrap();

    let imported = harness
        .put(
            &path,
            &admin,
            json!({"hash": hash.as_phc(), "temporary": true}),
        )
        .await;
    assert_eq!(imported.status, StatusCode::NO_CONTENT, "{}", imported.body);
    let read = harness
        .get(&admin_path(&format!("/users/{user}")), &admin)
        .await;
    assert_eq!(read.body["requiredActions"], json!([UPDATE_PASSWORD]));

    let costly = harness
        .put(
            &path,
            &admin,
            json!({"hash": "$argon2id$v=19$m=4194304,t=1,p=1$c2FsdHNhbHQ$aGFzaGhhc2hoYXNoaGFzaA"}),
        )
        .await;
    assert_eq!(costly.status, StatusCode::BAD_REQUEST, "{}", costly.body);

    let unsupported = harness.put(&path, &admin, json!({"hash": "$md5$eA"})).await;
    assert_eq!(unsupported.status, StatusCode::BAD_REQUEST);
    assert_eq!(
        unsupported.body["errors"],
        json!([{
            "field": "hash",
            "code": "unsupportedPasswordHashMessage",
            "message": "no verifier takes this password hash",
        }])
    );
    let malformed = harness.put(&path, &admin, json!({"hash": "plain"})).await;
    assert_eq!(malformed.status, StatusCode::BAD_REQUEST);

    let tenant = harness.find_tenant(TENANT).await;
    let realm = harness.realm(TENANT, REALM).await;
    let tx = harness.store.begin(tenant.context()).await.unwrap();
    let credentials = tx
        .credentials()
        .list_for_user(realm.context(), user.parse::<UserId>().unwrap())
        .await
        .unwrap();
    let CredentialData::Password(stored) = &credentials[0].data else {
        panic!("expected a password");
    };
    assert!(HashVerifiers::built_in().verify(stored, "imported horse battery"));
    let events = tx
        .events()
        .admin_events(realm.context(), &AdminEventQuery::default(), Page::first(1))
        .await
        .unwrap();
    assert_eq!(
        events[0].resource_path,
        format!("users/{user}/password-hash")
    );
    assert_eq!(events[0].representation, None);
}

/// Hashes whose output is the password itself, as a stand-in for another system's algorithm.
struct Plain;

impl HashVerifier for Plain {
    fn handles(&self, algorithm: &str) -> bool {
        algorithm == "plain"
    }

    fn accepts(&self, hash: &PasswordHash) -> bool {
        hash.hash.is_some()
    }

    fn verify(&self, hash: &PasswordHash, password: &str) -> bool {
        hash.hash
            .is_some_and(|output| output.as_bytes() == password.as_bytes())
    }
}

#[tokio::test]
async fn hashes_of_further_verifiers_are_imported_once_configured() {
    let plain = json!({"hash": "$plain$c29tZXNhbHQ$Y29ycmVjdCBob3JzZQ"});
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let user = create(&harness, &admin, json!({"username": "jane"})).await;
    let path = admin_path(&format!("/users/{user}/password-hash"));
    assert_eq!(
        harness.put(&path, &admin, plain.clone()).await.status,
        StatusCode::BAD_REQUEST
    );

    let harness = Harness::configured(|state| {
        state.with_password_verifiers(HashVerifiers::built_in().with(Arc::new(Plain)))
    })
    .await;
    let admin = harness.admin().await;
    let user = create(&harness, &admin, json!({"username": "jane"})).await;
    let path = admin_path(&format!("/users/{user}/password-hash"));
    let imported = harness.put(&path, &admin, plain).await;
    assert_eq!(imported.status, StatusCode::NO_CONTENT, "{}", imported.body);
}

#[tokio::test]
async fn user_viewers_cannot_change_users() {
    let harness = Harness::new().await;
    let viewer = harness
        .token(TENANT, REALM, &[management::role::VIEW_USERS])
        .await;
    assert_eq!(
        harness.get(&admin_path("/users"), &viewer).await.status,
        StatusCode::OK
    );
    assert_eq!(
        harness
            .post(&admin_path("/users"), &viewer, json!({"username": "jane"}))
            .await
            .status,
        StatusCode::FORBIDDEN
    );
    let manager = harness
        .token(TENANT, REALM, &[management::role::MANAGE_USERS])
        .await;
    create(&harness, &manager, json!({"username": "jane"})).await;
}

#[tokio::test]
async fn users_are_found_by_attributes_and_by_role() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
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
                Timestamp::now(),
            )
            .with_attribute("phoneNumber", ["123".to_owned()]),
        )
        .await
        .unwrap();
    tx.commit().await.unwrap();
    create(&harness, &admin, json!({"username": "bob"})).await;

    let found = harness
        .get(&admin_path("/users?q=phoneNumber:123"), &admin)
        .await;
    assert_eq!(usernames(&found.body), ["jane"]);
    let none = harness
        .get(&admin_path("/users?q=phoneNumber:999"), &admin)
        .await;
    assert_eq!(usernames(&none.body), Vec::<String>::new());
    let malformed = harness
        .get(&admin_path("/users?q=phoneNumber"), &admin)
        .await;
    assert_eq!(malformed.status, StatusCode::BAD_REQUEST);
    let both = harness
        .get(
            &admin_path("/users?q=phoneNumber:123%20phoneNumber:999"),
            &admin,
        )
        .await;
    assert_eq!(usernames(&both.body), Vec::<String>::new());
    let counted = harness
        .get(&admin_path("/users/count?q=phoneNumber:123"), &admin)
        .await;
    assert_eq!(counted.body, json!({"count": 1}));

    let role = harness
        .post(&admin_path("/roles"), &admin, json!({"name": "auditor"}))
        .await;
    let role = role.body["id"].as_str().unwrap().to_owned();
    let granted = harness
        .put(
            &admin_path(&format!("/users/{}/role-mappings/{role}", jane.id)),
            &admin,
            json!(null),
        )
        .await;
    assert_eq!(granted.status, StatusCode::NO_CONTENT);
    let holders = harness
        .get(&admin_path(&format!("/roles/{role}/users")), &admin)
        .await;
    assert_eq!(holders.status, StatusCode::OK);
    assert_eq!(usernames(&holders.body), ["jane"]);
    let unknown = harness
        .get(
            &admin_path(&format!("/roles/{}/users", kc_model::RoleId::generate())),
            &admin,
        )
        .await;
    assert_eq!(unknown.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn passwords_are_validated_without_being_set() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    harness
        .put(
            &admin_path("/settings/password-policy"),
            &admin,
            json!({"minLength": 10, "notUsername": true}),
        )
        .await;
    let user = create(&harness, &admin, json!({"username": "jane"})).await;
    let validate = admin_path(&format!("/users/{user}/password/validate"));
    let checked = harness
        .post(&validate, &admin, json!({"password": "jane123"}))
        .await;
    assert_eq!(checked.status, StatusCode::OK);
    assert_eq!(checked.body["violations"], weak_password_violations());
    let accepted = harness
        .post(
            &validate,
            &admin,
            json!({"password": "correct horse battery"}),
        )
        .await;
    assert_eq!(accepted.body, json!({"violations": []}));
    let viewer = harness
        .token(TENANT, REALM, &[management::role::VIEW_USERS])
        .await;
    let refused = harness
        .post(&validate, &viewer, json!({"password": "jane123"}))
        .await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
    let nobody = admin_path(&format!("/users/{}/password/validate", UserId::generate()));
    let hidden = harness
        .post(&nobody, &viewer, json!({"password": "jane123"}))
        .await;
    assert_eq!(hidden.status, StatusCode::FORBIDDEN);
    let missing = harness
        .post(&nobody, &admin, json!({"password": "jane123"}))
        .await;
    assert_eq!(missing.status, StatusCode::NOT_FOUND);
    let empty = harness
        .post(&validate, &admin, json!({"password": ""}))
        .await;
    assert_eq!(
        empty.body["violations"][0]["code"],
        "missingPasswordMessage"
    );
}
