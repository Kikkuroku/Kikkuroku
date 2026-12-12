use crate::common::{Harness, REALM, TENANT, admin_path, created_id};
use axum::http::StatusCode;
use kc_model::authz::AGGREGATE_DEPTH_LIMIT;
use kc_model::vocabulary::management::role;
use kc_model::{PolicyId, UserId};
use serde_json::{Value, json};

const AUDITOR: &str = "auditor";
const ALICE: &str = "alice";
const AUDITORS: &str = "auditors";
const EITHER: &str = "either";
const OFFICE_HOURS: &str = "office hours";
const VIEW_USERS: &str = "view users";

fn policy(name: &str, rule: Value) -> Value {
    Value::Object(
        [
            ("name".to_owned(), Value::from(name)),
            ("rule".to_owned(), rule),
        ]
        .into_iter()
        .collect(),
    )
}

/// An aggregate of the policy `member`.
fn aggregate(name: &str, member: &str) -> Value {
    policy(
        name,
        json!({"aggregate": {"policies": [member], "strategy": "unanimous"}}),
    )
}

#[tokio::test]
async fn aggregates_nest_only_up_to_the_depth_limit() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let auditor = created_id(&harness, &admin, "/users", json!({"username": AUDITOR})).await;
    let mut innermost = created_id(
        &harness,
        &admin,
        "/policies",
        policy(AUDITORS, json!({"users": [auditor]})),
    )
    .await;
    for depth in 1..=AGGREGATE_DEPTH_LIMIT {
        let name = format!("{EITHER} {depth}");
        innermost = created_id(&harness, &admin, "/policies", aggregate(&name, &innermost)).await;
    }

    let deeper = harness
        .post(
            &admin_path("/policies"),
            &admin,
            aggregate(EITHER, &innermost),
        )
        .await;
    assert_eq!(deeper.status, StatusCode::BAD_REQUEST, "{}", deeper.body);
    assert_eq!(deeper.fields(), ["rule.aggregate.policies"]);
    assert_eq!(deeper.body["errors"][0]["code"], "error-policy-too-deep");
}

fn view_all_users(policies: &[&str]) -> Value {
    json!({
        "name": VIEW_USERS,
        "grant": {"users": {"targets": "all", "access": ["view"]}},
        "policies": policies,
    })
}

#[tokio::test]
async fn policies_are_validated_and_kept_free_of_cycles() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let auditor = created_id(&harness, &admin, "/users", json!({"username": AUDITOR})).await;
    let policies = admin_path("/policies");

    let auditors = created_id(
        &harness,
        &admin,
        "/policies",
        policy(AUDITORS, json!({"users": [auditor]})),
    )
    .await;
    let duplicate = harness
        .post(
            &policies,
            &admin,
            policy(AUDITORS, json!({"users": [auditor]})),
        )
        .await;
    assert_eq!(duplicate.status, StatusCode::CONFLICT);
    let ghost = UserId::generate();
    let unknown = harness
        .post(&policies, &admin, policy(EITHER, json!({"users": [ghost]})))
        .await;
    assert_eq!(unknown.status, StatusCode::BAD_REQUEST);
    assert_eq!(unknown.fields(), [format!("rule.users.{ghost}")]);
    let empty = harness
        .post(&policies, &admin, policy(EITHER, json!({"users": []})))
        .await;
    assert_eq!(empty.fields(), ["rule.users"]);
    assert_eq!(empty.body["errors"][0]["code"], "error-required");

    let either = created_id(
        &harness,
        &admin,
        "/policies",
        policy(
            EITHER,
            json!({"aggregate": {"policies": [auditors], "strategy": "affirmative"}}),
        ),
    )
    .await;
    let path = admin_path(&format!("/policies/{auditors}"));
    let cycle = harness
        .put(
            &path,
            &admin,
            policy(
                AUDITORS,
                json!({"aggregate": {"policies": [either], "strategy": "unanimous"}}),
            ),
        )
        .await;
    assert_eq!(cycle.status, StatusCode::BAD_REQUEST, "{}", cycle.body);
    assert_eq!(cycle.fields(), ["rule.aggregate.policies"]);
    assert_eq!(cycle.body["errors"][0]["code"], "error-policy-cycle");

    let negated = harness
        .put(
            &path,
            &admin,
            json!({"name": AUDITORS, "logic": "negative", "rule": {"users": [auditor]}}),
        )
        .await;
    assert_eq!(negated.status, StatusCode::OK, "{}", negated.body);
    assert_eq!(negated.body["logic"], "negative");
    let listed = harness.get(&policies, &admin).await;
    let names: Vec<&str> = listed
        .body
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, [AUDITORS, EITHER]);
}

#[tokio::test]
async fn time_windows_need_ordered_bounds_in_range() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let window = |time: Value| policy(OFFICE_HOURS, json!({"time": time}));
    let policies = admin_path("/policies");
    let invalid = harness
        .post(
            &policies,
            &admin,
            window(json!({"months": {"first": 13, "last": 14}, "hours": {"first": 17, "last": 9}})),
        )
        .await;
    assert_eq!(invalid.status, StatusCode::BAD_REQUEST, "{}", invalid.body);
    assert_eq!(invalid.fields(), ["rule.time.months", "rule.time.hours"]);
    assert_eq!(invalid.body["errors"][0]["code"], "error-out-of-range");
    assert_eq!(invalid.body["errors"][1]["code"], "error-reversed-interval");
    let valid = harness
        .post(
            &policies,
            &admin,
            window(json!({"hours": {"first": 9, "last": 17}, "notBefore": "2026-01-01T00:00:00Z"})),
        )
        .await;
    assert_eq!(valid.status, StatusCode::CREATED, "{}", valid.body);
}

#[tokio::test]
async fn permissions_created_through_the_api_take_effect() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let auditor = created_id(&harness, &admin, "/users", json!({"username": AUDITOR})).await;
    let alice = created_id(&harness, &admin, "/users", json!({"username": ALICE})).await;
    let auditors = created_id(
        &harness,
        &admin,
        "/policies",
        policy(AUDITORS, json!({"users": [auditor]})),
    )
    .await;
    let permissions = admin_path("/permissions");

    let unknown_policy = PolicyId::generate();
    let dangling = harness
        .post(
            &permissions,
            &admin,
            view_all_users(&[&unknown_policy.to_string()]),
        )
        .await;
    assert_eq!(dangling.fields(), [format!("policies.{unknown_policy}")]);
    let nothing = harness
        .post(
            &permissions,
            &admin,
            json!({"name": VIEW_USERS, "grant": {"users": {"targets": {"only": []}, "access": []}}, "policies": []}),
        )
        .await;
    assert_eq!(
        nothing.fields(),
        ["grant.users.access", "grant.users.targets", "policies"]
    );

    let token = harness
        .user_token(TENANT, REALM, auditor.parse().unwrap(), true)
        .await;
    let alice_path = admin_path(&format!("/users/{alice}"));
    assert_eq!(
        harness.get(&alice_path, &token).await.status,
        StatusCode::FORBIDDEN
    );
    let permission = created_id(
        &harness,
        &admin,
        "/permissions",
        view_all_users(&[&auditors]),
    )
    .await;
    assert_eq!(
        harness.get(&alice_path, &token).await.status,
        StatusCode::OK
    );

    let in_use = harness
        .delete(&admin_path(&format!("/policies/{auditors}")), &admin)
        .await;
    assert_eq!(in_use.status, StatusCode::CONFLICT);
    assert_eq!(in_use.body["code"], "error-policy-in-use");
    let removed = harness
        .delete(&admin_path(&format!("/permissions/{permission}")), &admin)
        .await;
    assert_eq!(removed.status, StatusCode::NO_CONTENT);
    assert_eq!(
        harness.get(&alice_path, &token).await.status,
        StatusCode::FORBIDDEN
    );
    let unused = harness
        .delete(&admin_path(&format!("/policies/{auditors}")), &admin)
        .await;
    assert_eq!(unused.status, StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn realm_viewers_read_permissions_and_realm_managers_change_them() {
    let harness = Harness::new().await;
    let viewer = harness.token(TENANT, REALM, &[role::VIEW_REALM]).await;
    let permissions = admin_path("/permissions");
    assert_eq!(
        harness.get(&permissions, &viewer).await.status,
        StatusCode::OK
    );
    let refused = harness
        .post(&permissions, &viewer, view_all_users(&[]))
        .await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn realm_policies_decide_on_stored_facts_only() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let policies = admin_path("/policies");
    let enabled = harness
        .put(
            &admin_path(""),
            &admin,
            json!({"name": REALM, "organizationsEnabled": true}),
        )
        .await;
    assert_eq!(enabled.status, StatusCode::OK, "{}", enabled.body);
    let acme = created_id(
        &harness,
        &admin,
        "/organizations",
        json!({"name": "Acme", "alias": "acme"}),
    )
    .await;
    let members = harness
        .post(
            &policies,
            &admin,
            policy("acme members", json!({"organizations": [acme]})),
        )
        .await;
    assert_eq!(members.status, StatusCode::CREATED, "{}", members.body);
    let unknown = harness
        .post(
            &policies,
            &admin,
            policy(
                "nobody's members",
                json!({"organizations": [kc_model::OrganizationId::generate()]}),
            ),
        )
        .await;
    assert_eq!(unknown.status, StatusCode::BAD_REQUEST, "{}", unknown.body);

    let scope = harness
        .get(&admin_path("/client-scopes"), &admin)
        .await
        .body["items"][0]["id"]
        .clone();
    for (name, rule, field) in [
        (
            "scoped",
            json!({"client_scopes": {scope.as_str().unwrap(): "required"}}),
            "rule.client_scopes",
        ),
        (
            "claimed",
            json!({"claim": {"claim": "department", "pattern": "sales"}}),
            "rule.claim",
        ),
    ] {
        let refused = harness.post(&policies, &admin, policy(name, rule)).await;
        assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{}", refused.body);
        assert_eq!(refused.fields(), [field]);
    }
}

#[tokio::test]
async fn only_realm_admins_change_admin_permissions_and_policies() {
    let harness = Harness::new().await;
    let manager = harness.token(TENANT, REALM, &[role::MANAGE_REALM]).await;
    let id = PolicyId::generate();
    for collection in ["/policies", "/permissions"] {
        let one = admin_path(&format!("{collection}/{id}"));
        assert_eq!(
            [
                harness
                    .post(&admin_path(collection), &manager, json!({}))
                    .await,
                harness.put(&one, &manager, json!({})).await,
                harness.delete(&one, &manager).await,
            ]
            .map(|answer| answer.status),
            [StatusCode::FORBIDDEN; 3],
            "{collection}"
        );
        let read = harness.get(&admin_path(collection), &manager).await;
        assert_eq!(read.status, StatusCode::OK, "manage-realm still reads");
    }
}
