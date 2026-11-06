use crate::common::{ADMIN_REALM, Harness, SYSTEM, TENANT};
use axum::http::StatusCode;
use kc_model::vocabulary::management::role;
use kc_model::vocabulary::required_action::UPDATE_PASSWORD;
use serde_json::json;

fn tenants(suffix: &str) -> String {
    format!("/t/{SYSTEM}/admin/v1/tenants{suffix}")
}

async fn operator(harness: &Harness, roles: &[&str]) -> String {
    harness.token(SYSTEM, ADMIN_REALM, roles).await
}

#[tokio::test]
async fn operators_create_tenants_with_an_admin_realm_and_its_first_administrator() {
    let harness = Harness::new().await;
    let operator = operator(&harness, &[role::MANAGE_TENANTS]).await;

    let created = harness
        .post(
            &tenants(""),
            &operator,
            json!({"name": "newco", "displayName": "NewCo",
                   "admin": {"username": "root", "password": "a first password"}}),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    assert_eq!(created.body["name"], "newco");
    assert_eq!(created.body["enabled"], true);

    let realm = harness.realm("newco", ADMIN_REALM).await;
    let tenant = harness.find_tenant("newco").await;
    let tx = harness.store.begin(tenant.context()).await.unwrap();
    let root = tx
        .users()
        .get_by_username(realm.context(), &"root".parse().unwrap())
        .await
        .unwrap()
        .unwrap();
    tx.rollback().await.unwrap();
    assert!(root.required_actions.contains(UPDATE_PASSWORD));

    let tenant_admin = harness
        .user_token("newco", ADMIN_REALM, root.id, true)
        .await;
    let realm_created = harness
        .post(
            "/t/newco/admin/v1/realms",
            &tenant_admin,
            json!({"name": "shop"}),
        )
        .await;
    assert_eq!(
        realm_created.status,
        StatusCode::CREATED,
        "{}",
        realm_created.body
    );
    assert_eq!(
        harness.get(&tenants(""), &tenant_admin).await.status,
        StatusCode::UNAUTHORIZED,
        "tenant admins' tokens do not reach the system tenant"
    );

    let listed = harness.get(&tenants("?max=2"), &operator).await;
    assert_eq!(listed.status, StatusCode::OK, "{}", listed.body);
    let names: Vec<&str> = listed.body["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|tenant| tenant["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["acme", "newco"]);
    assert_eq!(listed.body["next"], 2);

    let again = harness
        .post(&tenants(""), &operator, json!({"name": "newco"}))
        .await;
    assert_eq!(again.status, StatusCode::CONFLICT, "{}", again.body);
}

#[tokio::test]
async fn suspended_tenants_lock_their_admins_out_until_resumed() {
    let harness = Harness::new().await;
    let operator = operator(&harness, &[role::MANAGE_TENANTS]).await;
    harness.add_realm(TENANT, ADMIN_REALM).await;
    let tenant_admin = harness
        .token(TENANT, ADMIN_REALM, &[role::REALM_ADMIN])
        .await;
    let realms = format!("/t/{TENANT}/admin/v1/realms");
    assert_eq!(
        harness.get(&realms, &tenant_admin).await.status,
        StatusCode::OK
    );

    let suspended = harness
        .put(
            &tenants(&format!("/{TENANT}")),
            &operator,
            json!({"name": TENANT, "enabled": false}),
        )
        .await;
    assert_eq!(suspended.status, StatusCode::OK, "{}", suspended.body);
    assert_eq!(suspended.body["enabled"], false);
    assert_eq!(
        harness.get(&realms, &tenant_admin).await.status,
        StatusCode::UNAUTHORIZED
    );
    let renamed = harness
        .put(
            &tenants(&format!("/{TENANT}")),
            &operator,
            json!({"name": "other"}),
        )
        .await;
    assert_eq!(renamed.fields(), ["name"]);

    let resumed = harness
        .put(
            &tenants(&format!("/{TENANT}")),
            &operator,
            json!({"name": TENANT, "displayName": "Acme"}),
        )
        .await;
    assert_eq!(resumed.body["displayName"], "Acme");
    assert_eq!(
        harness.get(&realms, &tenant_admin).await.status,
        StatusCode::OK
    );
}

#[tokio::test]
async fn operators_set_a_tenant_s_limits() {
    let harness = Harness::new().await;
    let operator = operator(&harness, &[role::MANAGE_TENANTS]).await;
    let tenant = tenants(&format!("/{TENANT}"));
    let limits = json!({
        "realmRequests": {"perSecond": 50, "burst": 100},
        "adminRequests": "unlimited",
        "extensionConcurrency": 2,
        "extensionCpuMillis": 5,
        "extensionMemoryMib": "unlimited",
    });

    let limited = harness
        .put(
            &tenant,
            &operator,
            json!({"name": TENANT, "limits": limits}),
        )
        .await;
    assert_eq!(limited.status, StatusCode::OK, "{}", limited.body);
    assert_eq!(limited.body["limits"], limits);
    assert_eq!(harness.get(&tenant, &operator).await.body["limits"], limits);

    let zero = harness
        .put(
            &tenant,
            &operator,
            json!({"name": TENANT, "limits": {"realmRequests": {"perSecond": 0, "burst": 1}}}),
        )
        .await;
    assert!(zero.status.is_client_error(), "{}", zero.body);
    let no_slots = harness
        .put(
            &tenant,
            &operator,
            json!({"name": TENANT, "limits": {"extensionConcurrency": 0}}),
        )
        .await;
    assert!(no_slots.status.is_client_error(), "{}", no_slots.body);

    let defaults = harness
        .put(&tenant, &operator, json!({"name": TENANT}))
        .await;
    assert_eq!(defaults.body["limits"], json!({}), "back to the defaults");
}

#[tokio::test]
async fn deleted_tenants_are_gone_with_everything_in_them() {
    let harness = Harness::new().await;
    let operator = operator(&harness, &[role::MANAGE_TENANTS]).await;

    let deleted = harness
        .delete(&tenants(&format!("/{TENANT}")), &operator)
        .await;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT, "{}", deleted.body);
    assert_eq!(
        harness
            .get(&tenants(&format!("/{TENANT}")), &operator)
            .await
            .status,
        StatusCode::NOT_FOUND
    );
    let sys = harness.store.begin_system().await.unwrap();
    assert!(
        sys.tenants()
            .get_by_name(&TENANT.parse().unwrap())
            .await
            .unwrap()
            .is_none()
    );
    sys.rollback().await.unwrap();

    for refused in [
        harness
            .delete(&tenants(&format!("/{SYSTEM}")), &operator)
            .await,
        harness
            .put(
                &tenants(&format!("/{SYSTEM}")),
                &operator,
                json!({"name": SYSTEM, "enabled": false}),
            )
            .await,
    ] {
        assert_eq!(refused.status, StatusCode::CONFLICT, "{}", refused.body);
    }
}

#[tokio::test]
async fn only_operators_manage_tenants() {
    let harness = Harness::new().await;
    let viewer = operator(&harness, &[role::VIEW_TENANTS]).await;
    let realm_operator = operator(&harness, &[role::MANAGE_REALM]).await;
    harness.add_realm(TENANT, ADMIN_REALM).await;
    let tenant_admin = harness
        .token(TENANT, ADMIN_REALM, &[role::REALM_ADMIN])
        .await;

    assert_eq!(
        harness.get(&tenants(""), &viewer).await.status,
        StatusCode::OK
    );
    assert_eq!(
        harness
            .post(&tenants(""), &viewer, json!({"name": "newco"}))
            .await
            .status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        harness.get(&tenants(""), &realm_operator).await.status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        harness
            .get(&format!("/t/{TENANT}/admin/v1/tenants"), &tenant_admin)
            .await
            .status,
        StatusCode::NOT_FOUND,
        "tenants are managed through the system tenant only"
    );
}

#[tokio::test]
async fn operators_give_tenants_their_own_domains() {
    let harness = Harness::new().await;
    let operator = operator(&harness, &[role::MANAGE_TENANTS]).await;
    harness.add_realm(TENANT, ADMIN_REALM).await;
    let before = harness
        .token(TENANT, ADMIN_REALM, &[role::REALM_ADMIN])
        .await;
    let acme = tenants(&format!("/{TENANT}"));
    let realms = format!("/t/{TENANT}/admin/v1/realms");

    let domains = json!({"canonical": "login.acme.example",
                         "aliases": {"acme.example": "redirect", "old.acme.example": "serve"}});
    let updated = harness
        .put(
            &acme,
            &operator,
            json!({"name": TENANT, "domains": domains}),
        )
        .await;
    assert_eq!(updated.status, StatusCode::OK, "{}", updated.body);
    assert_eq!(updated.body["domains"], domains);
    assert_eq!(
        harness.get(&realms, &before).await.status,
        StatusCode::UNAUTHORIZED,
        "tokens of the old issuer no longer fit"
    );
    let after = harness
        .token(TENANT, ADMIN_REALM, &[role::REALM_ADMIN])
        .await;
    assert_eq!(harness.get(&realms, &after).await.status, StatusCode::OK);

    let refused = [
        json!({"canonical": "auth.test"}),
        json!({"aliases": {"acme.example": "redirect"}}),
    ];
    for domains in refused {
        let response = harness
            .put(
                &acme,
                &operator,
                json!({"name": TENANT, "domains": domains}),
            )
            .await;
        assert_eq!(
            response.status,
            StatusCode::BAD_REQUEST,
            "{}",
            response.body
        );
        assert_eq!(response.fields(), ["domains"]);
    }
    let taken = harness
        .post(
            &tenants(""),
            &operator,
            json!({"name": "newco", "domains": {"aliases": {"old.acme.example": "serve"}}}),
        )
        .await;
    assert_eq!(taken.status, StatusCode::CONFLICT, "{}", taken.body);
}
