use crate::common::{Harness, REALM, TENANT, admin_path};
use axum::http::StatusCode;
use kc_model::{AdminOperation, AdminResource, UserId};
use kc_storage::{AdminEventQuery, Page};
use serde_json::{Value, json};

/// A realm with organizations enabled, `acme` with the members alice and bob, `globex` with
/// carol, and dave in no organization.
struct Customers {
    harness: Harness,
    admin: String,
    acme: String,
    globex: String,
    alice: String,
    bob: String,
    carol: String,
    dave: String,
}

fn at(organization: &str, suffix: &str) -> String {
    admin_path(&format!("/organizations/{organization}{suffix}"))
}

impl Customers {
    async fn new() -> Self {
        let harness = Harness::new().await;
        let admin = harness.admin().await;
        let enabled = harness
            .put(
                &admin_path(""),
                &admin,
                json!({"name": REALM, "organizationsEnabled": true}),
            )
            .await;
        assert_eq!(enabled.status, StatusCode::OK);
        let created = async |path: &str, body: Value| {
            let created = harness.post(&admin_path(path), &admin, body).await;
            assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
            created.body["id"].as_str().unwrap().to_owned()
        };
        let organization = |alias: &str| json!({"name": alias, "alias": alias});
        let user = |name: &str| json!({"username": name});
        let acme = created("/organizations", organization("acme")).await;
        let globex = created("/organizations", organization("globex")).await;
        let alice = created("/users", user("alice")).await;
        let bob = created("/users", user("bob")).await;
        let carol = created("/users", user("carol")).await;
        let dave = created("/users", user("dave")).await;
        let customers = Self {
            harness,
            admin,
            acme,
            globex,
            alice,
            bob,
            carol,
            dave,
        };
        for (organization, user) in [
            (&customers.acme, &customers.alice),
            (&customers.acme, &customers.bob),
            (&customers.globex, &customers.carol),
        ] {
            let joined = customers
                .harness
                .put(
                    &at(organization, &format!("/members/{user}")),
                    &customers.admin,
                    Value::Null,
                )
                .await;
            assert_eq!(joined.status, StatusCode::NO_CONTENT);
        }
        customers
    }

    fn administration(organization: &str, user: &str) -> String {
        at(organization, &format!("/members/{user}/administration"))
    }

    /// Alice's token after she is made a `manage` admin of acme.
    async fn acme_manager(&self) -> String {
        assert_eq!(
            self.appoint(&self.admin, &self.acme, &self.alice, "manage")
                .await,
            StatusCode::OK
        );
        self.token_of(&self.alice).await
    }

    async fn appoint(
        &self,
        token: &str,
        organization: &str,
        user: &str,
        access: &str,
    ) -> StatusCode {
        self.harness
            .put(
                &Self::administration(organization, user),
                token,
                json!({"access": access}),
            )
            .await
            .status
    }

    async fn token_of(&self, user: &str) -> String {
        let user: UserId = user.parse().unwrap();
        self.harness.user_token(TENANT, REALM, user, true).await
    }
}

#[tokio::test]
async fn organization_admins_read_but_do_not_change_their_organization() {
    let c = Customers::new().await;
    let alice = c.acme_manager().await;
    let members = c.harness.get(&at(&c.acme, "/members"), &c.admin).await;
    let admins: Vec<(&str, &Value)> = members.body["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|member| {
            (
                member["user"]["username"].as_str().unwrap(),
                &member["admin"],
            )
        })
        .collect();
    assert!(admins.contains(&("alice", &json!("manage"))));
    assert!(admins.contains(&("bob", &Value::Null)));

    let get = async |path: &str| c.harness.get(path, &alice).await.status;
    assert_eq!(get(&at(&c.acme, "")).await, StatusCode::OK);
    assert_eq!(get(&at(&c.acme, "/members")).await, StatusCode::OK);
    assert_eq!(get(&at(&c.globex, "")).await, StatusCode::FORBIDDEN);
    assert_eq!(get(&at(&c.globex, "/members")).await, StatusCode::FORBIDDEN);
    assert_eq!(
        get(&admin_path("/organizations")).await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(get(&admin_path("/groups")).await, StatusCode::FORBIDDEN);
    assert_eq!(get(&admin_path("/users")).await, StatusCode::FORBIDDEN);
    let renamed = c
        .harness
        .put(
            &at(&c.acme, ""),
            &alice,
            json!({"name": "Acme 2", "alias": "acme"}),
        )
        .await;
    assert_eq!(renamed.status, StatusCode::FORBIDDEN);
    let deleted = c.harness.delete(&at(&c.acme, ""), &alice).await;
    assert_eq!(deleted.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn organization_admins_brand_their_own_organization_only() {
    let c = Customers::new().await;
    let alice = c.acme_manager().await;
    let set = c
        .harness
        .put(&at(&c.acme, "/theme"), &alice, json!({"seed": "#0f766e"}))
        .await;
    assert_eq!(set.status, StatusCode::OK, "{}", set.body);
    assert_eq!(set.body, json!({"seed": "#0f766e"}));
    let elsewhere = c
        .harness
        .put(&at(&c.globex, "/theme"), &alice, json!({"seed": "#0f766e"}))
        .await;
    assert_eq!(elsewhere.status, StatusCode::FORBIDDEN);
    let realm = c
        .harness
        .put(&admin_path("/settings/theme"), &alice, json!({}))
        .await;
    assert_eq!(realm.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn organization_admins_manage_groups_and_members_within_their_organization() {
    let c = Customers::new().await;
    let alice = c.acme_manager().await;
    let team = c
        .harness
        .post(&at(&c.acme, "/groups"), &alice, json!({"name": "team"}))
        .await;
    assert_eq!(team.status, StatusCode::CREATED);
    let team = team.body["id"].as_str().unwrap();
    let foreign = c
        .harness
        .post(&at(&c.globex, "/groups"), &alice, json!({"name": "team"}))
        .await;
    assert_eq!(foreign.status, StatusCode::FORBIDDEN);
    let group_membership = |user: &str| at(&c.acme, &format!("/members/{user}/groups/{team}"));
    let joined = c
        .harness
        .put(&group_membership(&c.bob), &alice, Value::Null)
        .await;
    assert_eq!(joined.status, StatusCode::NO_CONTENT);
    let outsider = c
        .harness
        .put(&group_membership(&c.dave), &alice, Value::Null)
        .await;
    assert_eq!(outsider.status, StatusCode::NOT_FOUND);

    let role = c
        .harness
        .post(&admin_path("/roles"), &c.admin, json!({"name": "billing"}))
        .await;
    let role = role.body["id"].as_str().unwrap();
    let granted = c
        .harness
        .put(
            &at(&c.acme, &format!("/groups/{team}/role-mappings/{role}")),
            &alice,
            Value::Null,
        )
        .await;
    assert_eq!(granted.status, StatusCode::FORBIDDEN);
    let pulled_in = c
        .harness
        .put(
            &at(&c.acme, &format!("/members/{}", c.dave)),
            &alice,
            Value::Null,
        )
        .await;
    assert_eq!(pulled_in.status, StatusCode::FORBIDDEN);
    let retyped = c
        .harness
        .put(
            &at(
                &c.acme,
                &format!("/members/{}?membershipType=managed", c.bob),
            ),
            &alice,
            Value::Null,
        )
        .await;
    assert_eq!(retyped.status, StatusCode::FORBIDDEN);
    assert_eq!(
        c.appoint(&alice, &c.globex, &c.carol, "manage").await,
        StatusCode::FORBIDDEN
    );

    let removed = c
        .harness
        .delete(&at(&c.acme, &format!("/members/{}", c.bob)), &alice)
        .await;
    assert_eq!(removed.status, StatusCode::NO_CONTENT);
    let users = c
        .harness
        .get(&admin_path(&format!("/users/{}", c.bob)), &c.admin)
        .await;
    assert_eq!(users.status, StatusCode::OK);
}

#[tokio::test]
async fn admins_appoint_and_dismiss_admins_within_their_level() {
    let c = Customers::new().await;
    assert_eq!(
        c.appoint(&c.admin, &c.acme, &c.alice, "manage").await,
        StatusCode::OK
    );
    let alice = c.token_of(&c.alice).await;
    assert_eq!(
        c.appoint(&alice, &c.acme, &c.bob, "view").await,
        StatusCode::OK
    );
    assert_eq!(
        c.appoint(&alice, &c.acme, &c.dave, "view").await,
        StatusCode::NOT_FOUND
    );
    let bad = c
        .harness
        .put(
            &Customers::administration(&c.acme, &c.bob),
            &alice,
            json!({"access": "owner"}),
        )
        .await;
    assert_eq!(bad.status, StatusCode::BAD_REQUEST);

    let bob = c.token_of(&c.bob).await;
    assert_eq!(
        c.harness.get(&at(&c.acme, "/groups"), &bob).await.status,
        StatusCode::OK
    );
    let created = c
        .harness
        .post(&at(&c.acme, "/groups"), &bob, json!({"name": "mine"}))
        .await;
    assert_eq!(created.status, StatusCode::FORBIDDEN);
    assert_eq!(
        c.appoint(&bob, &c.acme, &c.bob, "manage").await,
        StatusCode::FORBIDDEN
    );

    let dismissed = c
        .harness
        .delete(&Customers::administration(&c.acme, &c.bob), &alice)
        .await;
    assert_eq!(dismissed.status, StatusCode::NO_CONTENT);
    let again = c
        .harness
        .delete(&Customers::administration(&c.acme, &c.bob), &alice)
        .await;
    assert_eq!(again.status, StatusCode::NOT_FOUND);
    assert_eq!(
        c.harness.get(&at(&c.acme, "/groups"), &bob).await.status,
        StatusCode::FORBIDDEN
    );
}

#[tokio::test]
async fn only_full_scope_tokens_carry_the_administration() {
    let c = Customers::new().await;
    assert_eq!(
        c.appoint(&c.admin, &c.acme, &c.alice, "view").await,
        StatusCode::OK
    );
    let user: UserId = c.alice.parse().unwrap();
    let narrow = c.harness.user_token(TENANT, REALM, user, false).await;
    assert_eq!(
        c.harness.get(&at(&c.acme, ""), &narrow).await.status,
        StatusCode::FORBIDDEN
    );
    let full = c.token_of(&c.alice).await;
    assert_eq!(
        c.harness.get(&at(&c.acme, ""), &full).await.status,
        StatusCode::OK
    );
}

#[tokio::test]
async fn managed_members_removed_by_organization_admins_are_deleted() {
    let c = Customers::new().await;
    let managed = c
        .harness
        .put(
            &at(
                &c.acme,
                &format!("/members/{}?membershipType=managed", c.bob),
            ),
            &c.admin,
            Value::Null,
        )
        .await;
    assert_eq!(managed.status, StatusCode::NO_CONTENT);
    let events = c
        .harness
        .put(
            &admin_path("/settings/events"),
            &c.admin,
            json!({"adminEvents": {}}),
        )
        .await;
    assert_eq!(events.status, StatusCode::OK);
    assert_eq!(
        c.appoint(&c.admin, &c.acme, &c.alice, "manage").await,
        StatusCode::OK
    );
    let alice = c.token_of(&c.alice).await;
    let removed = c
        .harness
        .delete(&at(&c.acme, &format!("/members/{}", c.bob)), &alice)
        .await;
    assert_eq!(removed.status, StatusCode::NO_CONTENT);
    assert_eq!(
        c.harness
            .get(&admin_path(&format!("/users/{}", c.bob)), &c.admin)
            .await
            .status,
        StatusCode::NOT_FOUND
    );

    let tenant = c.harness.find_tenant(TENANT).await;
    let realm = c.harness.realm(TENANT, REALM).await;
    let tx = c.harness.store.begin(tenant.context()).await.unwrap();
    let stored = tx
        .events()
        .admin_events(realm.context(), &AdminEventQuery::default(), Page::ALL)
        .await
        .unwrap();
    tx.rollback().await.unwrap();
    let recorded: Vec<(AdminOperation, AdminResource, String, Option<UserId>)> = stored
        .iter()
        .take(3)
        .map(|event| {
            (
                event.operation,
                event.resource,
                event.resource_path.clone(),
                event.actor.user_id,
            )
        })
        .collect();
    let alice_id: UserId = c.alice.parse().unwrap();
    let admin_events = [
        (
            AdminOperation::Delete,
            AdminResource::User,
            format!("users/{}", c.bob),
            Some(alice_id),
        ),
        (
            AdminOperation::Delete,
            AdminResource::OrganizationMembership,
            format!("organizations/{}/members/{}", c.acme, c.bob),
            Some(alice_id),
        ),
    ];
    assert_eq!(recorded[..2], admin_events);
    assert_eq!(
        recorded[2].2,
        format!(
            "organizations/{}/members/{}/administration",
            c.acme, c.alice
        )
    );
}

#[tokio::test]
async fn organization_admins_delete_no_members_who_outrank_them() {
    let c = Customers::new().await;
    let managed = c
        .harness
        .put(
            &at(
                &c.acme,
                &format!("/members/{}?membershipType=managed", c.bob),
            ),
            &c.admin,
            Value::Null,
        )
        .await;
    assert_eq!(managed.status, StatusCode::NO_CONTENT);
    let clients = c
        .harness
        .get(&admin_path("/clients?clientId=realm-management"), &c.admin)
        .await;
    let management = clients.body["items"][0]["id"].as_str().unwrap().to_owned();
    let roles = c
        .harness
        .get(
            &admin_path(&format!("/clients/{management}/roles")),
            &c.admin,
        )
        .await;
    let realm_admin = roles.body["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|role| role["name"] == "realm-admin")
        .and_then(|role| role["id"].as_str())
        .unwrap()
        .to_owned();
    let granted = c
        .harness
        .put(
            &admin_path(&format!("/users/{}/role-mappings/{realm_admin}", c.bob)),
            &c.admin,
            json!({}),
        )
        .await;
    assert_eq!(granted.status, StatusCode::NO_CONTENT);
    assert_eq!(
        c.appoint(&c.admin, &c.acme, &c.alice, "manage").await,
        StatusCode::OK
    );
    let alice = c.token_of(&c.alice).await;
    let refused = c
        .harness
        .delete(&at(&c.acme, &format!("/members/{}", c.bob)), &alice)
        .await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN, "{}", refused.body);
    assert_eq!(refused.body["code"], "error-superior");
    assert_eq!(
        c.harness
            .get(&admin_path(&format!("/users/{}", c.bob)), &c.admin)
            .await
            .status,
        StatusCode::OK,
        "the member stays"
    );
}

#[tokio::test]
async fn organization_admins_delete_no_members_administering_other_organizations() {
    let c = Customers::new().await;
    for (organization, options) in [(&c.acme, "?membershipType=managed"), (&c.globex, "")] {
        let joined = c
            .harness
            .put(
                &at(organization, &format!("/members/{}{options}", c.bob)),
                &c.admin,
                Value::Null,
            )
            .await;
        assert_eq!(joined.status, StatusCode::NO_CONTENT);
    }
    assert_eq!(
        c.appoint(&c.admin, &c.globex, &c.bob, "manage").await,
        StatusCode::OK
    );
    let alice = c.acme_manager().await;
    let refused = c
        .harness
        .delete(&at(&c.acme, &format!("/members/{}", c.bob)), &alice)
        .await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN, "{}", refused.body);
    assert_eq!(refused.body["code"], "error-superior");
}
