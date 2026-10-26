use crate::common::{Harness, REALM, TENANT, admin_path};
use axum::http::StatusCode;
use kc_model::vocabulary::management;
use kc_model::vocabulary::role::OFFLINE_ACCESS;
use serde_json::{Value, json};

fn names(page: &Value) -> Vec<String> {
    page["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|role| role["name"].as_str().unwrap().to_owned())
        .collect()
}

#[tokio::test]
async fn realm_roles_are_created_listed_updated_and_deleted() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let created = harness
        .post(
            &admin_path("/roles"),
            &admin,
            json!({"name": "auditor", "description": "Reads everything", "attributes": {"level": ["2"]}}),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED);
    assert_eq!(created.body["composite"], false);
    assert_eq!(created.body.get("client"), None);
    let path = admin_path(&format!("/roles/{}", created.body["id"].as_str().unwrap()));

    let listed = harness.get(&admin_path("/roles?max=2"), &admin).await;
    assert_eq!(names(&listed.body), ["auditor", "default-roles-main"]);
    assert_eq!(listed.body["next"], 2);
    let searched = harness
        .get(&admin_path("/roles?search=AUDIT"), &admin)
        .await;
    assert_eq!(names(&searched.body), ["auditor"]);

    let renamed = harness
        .put(&path, &admin, json!({"name": "reviewer"}))
        .await;
    assert_eq!(renamed.status, StatusCode::OK);
    assert_eq!(renamed.body["name"], "reviewer");
    assert_eq!(renamed.body["attributes"], json!({}));

    let duplicate = harness
        .post(
            &admin_path("/roles"),
            &admin,
            json!({"name": OFFLINE_ACCESS}),
        )
        .await;
    assert_eq!(duplicate.status, StatusCode::CONFLICT);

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
async fn composites_are_added_and_removed_one_by_one() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let create = |name: &'static str| {
        let harness = &harness;
        let admin = admin.clone();
        async move {
            harness
                .post(&admin_path("/roles"), &admin, json!({"name": name}))
                .await
                .body["id"]
                .as_str()
                .unwrap()
                .to_owned()
        }
    };
    let lead = create("lead").await;
    let auditor = create("auditor").await;
    let composite = admin_path(&format!("/roles/{lead}/composites/{auditor}"));
    assert_eq!(
        harness.put(&composite, &admin, json!(null)).await.status,
        StatusCode::NO_CONTENT
    );
    let listed = harness
        .get(&admin_path(&format!("/roles/{lead}/composites")), &admin)
        .await;
    assert_eq!(listed.body[0]["name"], "auditor");
    let lead_role = harness
        .get(&admin_path(&format!("/roles/{lead}")), &admin)
        .await;
    assert_eq!(lead_role.body["composite"], true);

    assert_eq!(
        harness.delete(&composite, &admin).await.status,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        harness.delete(&composite, &admin).await.status,
        StatusCode::NOT_FOUND
    );
    let missing = admin_path(&format!(
        "/roles/{lead}/composites/{}",
        kc_model::RoleId::generate()
    ));
    assert_eq!(
        harness.put(&missing, &admin, json!(null)).await.status,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn client_roles_live_below_their_client() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let client = harness
        .post(
            &admin_path("/clients"),
            &admin,
            json!({"clientId": "api", "oidc": {"grantTypes": []}}),
        )
        .await;
    let client_id = client.body["id"].as_str().unwrap();
    let roles = admin_path(&format!("/clients/{client_id}/roles"));
    let created = harness
        .post(&roles, &admin, json!({"name": "reader"}))
        .await;
    assert_eq!(created.status, StatusCode::CREATED);
    assert_eq!(created.body["client"], client_id);
    let role_id = created.body["id"].as_str().unwrap();
    assert_eq!(
        harness
            .get(&format!("{roles}/{role_id}"), &admin)
            .await
            .status,
        StatusCode::OK
    );
    assert_eq!(
        harness
            .get(&admin_path(&format!("/roles/{role_id}")), &admin)
            .await
            .status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(names(&harness.get(&roles, &admin).await.body), ["reader"]);

    let manager = harness
        .token(TENANT, REALM, &[management::role::MANAGE_CLIENTS])
        .await;
    assert_eq!(
        harness
            .post(&roles, &manager, json!({"name": "writer"}))
            .await
            .status,
        StatusCode::CREATED
    );
    assert_eq!(
        harness
            .post(&admin_path("/roles"), &manager, json!({"name": "writer"}))
            .await
            .status,
        StatusCode::FORBIDDEN
    );
    let missing_client = admin_path(&format!(
        "/clients/{}/roles",
        kc_model::ClientId::generate()
    ));
    assert_eq!(
        harness.get(&missing_client, &admin).await.status,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn built_in_roles_cannot_be_deleted_or_renamed() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let realm = harness.realm(TENANT, REALM).await;
    let default_role = admin_path(&format!("/roles/{}", realm.defaults.role_id.unwrap()));
    assert_eq!(
        harness.delete(&default_role, &admin).await.status,
        StatusCode::CONFLICT
    );
    let described = harness
        .put(
            &default_role,
            &admin,
            json!({"name": "default-roles-main", "description": "Everyone"}),
        )
        .await;
    assert_eq!(described.status, StatusCode::OK);

    let clients = harness
        .get(
            &admin_path(&format!("/clients?clientId={}", management::CLIENT_ID)),
            &admin,
        )
        .await;
    let management_id = clients.body["items"][0]["id"].as_str().unwrap().to_owned();
    let admin_roles = harness
        .get(
            &admin_path(&format!(
                "/clients/{management_id}/roles?search={}",
                management::role::REALM_ADMIN
            )),
            &admin,
        )
        .await;
    let realm_admin = admin_roles.body["items"][0]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let path = admin_path(&format!("/clients/{management_id}/roles/{realm_admin}"));
    assert_eq!(
        harness
            .put(&path, &admin, json!({"name": "super"}))
            .await
            .status,
        StatusCode::CONFLICT
    );
    assert_eq!(
        harness.delete(&path, &admin).await.status,
        StatusCode::CONFLICT
    );
}

#[tokio::test]
async fn groups_holding_a_role_include_organization_groups() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let id = |response: &crate::common::Response| response.body["id"].as_str().unwrap().to_owned();
    let role = id(&harness
        .post(&admin_path("/roles"), &admin, json!({"name": "auditor"}))
        .await);
    harness
        .put(
            &admin_path(""),
            &admin,
            json!({"name": REALM, "organizationsEnabled": true}),
        )
        .await;
    let organization = id(&harness
        .post(
            &admin_path("/organizations"),
            &admin,
            json!({"name": "Acme", "alias": "acme"}),
        )
        .await);
    let organization_groups = format!("/organizations/{organization}/groups");
    let create = async |path: &str, name: &str| {
        id(&harness
            .post(&admin_path(path), &admin, json!({"name": name}))
            .await)
    };
    let staff = create("/groups", "staff").await;
    create("/groups", "unrelated").await;
    let audit = create(&organization_groups, "acme-audit").await;
    for (path, group) in [("/groups", &staff), (organization_groups.as_str(), &audit)] {
        let granted = harness
            .put(
                &admin_path(&format!("{path}/{group}/role-mappings/{role}")),
                &admin,
                Value::Null,
            )
            .await;
        assert_eq!(granted.status, StatusCode::NO_CONTENT);
    }

    let holders = harness
        .get(&admin_path(&format!("/roles/{role}/groups")), &admin)
        .await;
    assert_eq!(holders.status, StatusCode::OK);
    assert_eq!(names(&holders.body), ["acme-audit", "staff"]);
    assert_eq!(holders.body["items"][0]["organizationId"], organization);
    assert_eq!(holders.body["items"][1].get("organizationId"), None);
    let paged = harness
        .get(&admin_path(&format!("/roles/{role}/groups?max=1")), &admin)
        .await;
    assert_eq!(names(&paged.body), ["acme-audit"]);
    assert_eq!(paged.body["next"], 1);

    let viewer = harness
        .token(TENANT, REALM, &[management::role::VIEW_REALM])
        .await;
    assert_eq!(
        harness
            .get(&admin_path(&format!("/roles/{role}/groups")), &viewer)
            .await
            .status,
        StatusCode::FORBIDDEN
    );
}
