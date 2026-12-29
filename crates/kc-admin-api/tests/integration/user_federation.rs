use std::sync::Arc;

use axum::http::StatusCode;
use kc_federation::testkit::{FakeFederation, FakeWrite};
use kc_federation::{FederatedUser, Federations, GrantChange, GrantRef, GroupRef, RoleRef};
use kc_model::vocabulary::{component, management, required_action};
use kc_model::{FederationLink, LdapBind, RoleId, User, UserId, UserOrigin};
use serde_json::{Value, json};

use crate::common::{Harness, REALM, TENANT, admin_path};

const FEDERATION: &str = "/user-federation";
const UNREACHABLE: &str = "unreachable";

pub(crate) fn provider(name: &str, vendor: &str) -> Value {
    json!({
        "name": name,
        "vendor": vendor,
        "connection": {
            "urls": ["ldaps://directory.example"],
            "bind": {"type": "simple", "name": r"EXAMPLE\realm", "password": "bind-secret"},
        },
        "users": {
            "dn": "ou=people,dc=example,dc=org",
            "objectClasses": ["inetOrgPerson"],
            "usernameAttribute": "uid",
            "rdnAttribute": "uid",
            "uuidAttribute": "entryUUID",
        },
    })
}

pub(crate) async fn harness() -> Harness {
    Harness::configured(|state| {
        state.with_federations(Federations::default().with(
            component::LDAP,
            Arc::new(FakeFederation::default().unavailable(UNREACHABLE)),
        ))
    })
    .await
}

pub(crate) fn path(rest: &str) -> String {
    admin_path(&[FEDERATION, rest].concat())
}

/// The stored LDAP settings of the provider `id`.
async fn stored_bind(harness: &Harness, id: &str) -> LdapBind {
    let tenant = harness.find_tenant(TENANT).await;
    let realm = harness.realm(TENANT, REALM).await;
    let tx = harness.store.begin(tenant.context()).await.unwrap();
    tx.components()
        .get(realm.context(), id.parse().unwrap())
        .await
        .unwrap()
        .unwrap()
        .config
        .ldap_federation()
        .unwrap()
        .connection
        .bind
        .clone()
}

fn mapper_names(mappers: &Value) -> Vec<&str> {
    mappers
        .as_array()
        .unwrap()
        .iter()
        .map(|mapper| mapper["name"].as_str().unwrap())
        .collect()
}

#[tokio::test]
async fn providers_are_created_with_default_mappers_and_keep_their_password() {
    let harness = harness().await;
    let admin = harness.admin().await;
    let created = harness
        .post(&path(""), &admin, provider("corp", "active_directory"))
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    let id = created.body["id"].as_str().unwrap().to_owned();
    assert_eq!(created.body["connection"]["bind"]["name"], r"EXAMPLE\realm");
    assert_eq!(created.body["connection"]["bind"].get("password"), None);
    assert_eq!(created.body["users"]["scope"], "subtree");
    assert_eq!(created.body["connection"]["connectTimeoutSeconds"], 10);

    let mappers = harness.get(&path(&format!("/{id}/mappers")), &admin).await;
    assert_eq!(
        mapper_names(&mappers.body),
        ["account controls", "email", "first name", "last name"]
    );
    let listed = harness.get(&path(""), &admin).await;
    assert_eq!(listed.body.as_array().unwrap().len(), 1);

    let read = harness.get(&path(&format!("/{id}")), &admin).await;
    let etag = read.etag().unwrap().to_owned();
    let mut body = read.body.clone();
    body["name"] = json!("corporate");
    body["priority"] = json!(5);
    let updated = harness
        .put_if(&path(&format!("/{id}")), &admin, body.clone(), &etag)
        .await;
    assert_eq!(updated.status, StatusCode::OK, "{}", updated.body);
    assert_eq!(updated.body["priority"], 5);
    assert!(
        matches!(stored_bind(&harness, &id).await, LdapBind::Simple { password, .. } if password.expose() == "bind-secret"),
        "a bind without a password keeps the stored one"
    );

    let mut renamed_bind = body.clone();
    renamed_bind["connection"]["bind"]["name"] = json!("cn=other,dc=example,dc=org");
    let refused = harness
        .put(&path(&format!("/{id}")), &admin, renamed_bind)
        .await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{}", refused.body);
    assert_eq!(refused.fields(), ["connection.bind.password"]);
    let mut elsewhere = body.clone();
    elsewhere["connection"]["urls"] = json!(["ldap://attacker.example"]);
    let refused = harness
        .put(&path(&format!("/{id}")), &admin, elsewhere.clone())
        .await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{}", refused.body);
    assert_eq!(
        refused.fields(),
        ["connection.bind.password"],
        "a kept password goes to no other server"
    );
    elsewhere["id"] = json!(id);
    let checked = harness.post(&path("/checks"), &admin, elsewhere).await;
    assert_eq!(checked.status, StatusCode::BAD_REQUEST, "{}", checked.body);
    assert_eq!(checked.fields(), ["connection.bind.password"]);
}

#[tokio::test]
async fn unusable_settings_are_refused_at_their_place() {
    let harness = harness().await;
    let admin = harness.admin().await;
    let mut empty = provider(" ", "other");
    empty["users"]["objectClasses"] = json!([]);
    let refused = harness.post(&path(""), &admin, empty).await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{}", refused.body);
    assert_eq!(refused.fields(), ["name", "users.objectClasses"]);

    let mut start_tls = provider("corp", "other");
    start_tls["connection"]["transport"] = json!("start_tls");
    let refused = harness.post(&path(""), &admin, start_tls).await;
    assert_eq!(refused.fields(), ["connection"]);

    let mut no_password = provider("corp", "other");
    no_password["connection"]["bind"] = json!({"type": "simple", "name": "cn=realm,dc=example"});
    let refused = harness.post(&path(""), &admin, no_password).await;
    assert_eq!(refused.fields(), ["connection.bind.password"]);
}

#[tokio::test]
async fn only_realm_admins_let_providers_grant_admin_roles() {
    let harness = harness().await;
    let admin = harness.admin().await;
    let manager = harness
        .token(TENANT, REALM, &[management::role::MANAGE_REALM])
        .await;
    let mut allowing = provider("corp", "other");
    allowing["adminRoles"] = json!("allowed");
    let refused = harness.post(&path(""), &manager, allowing.clone()).await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN, "{}", refused.body);

    let created = harness.post(&path(""), &admin, allowing).await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    let id = created.body["id"].as_str().unwrap();
    let mapper = json!({
        "name": "locale",
        "mapper": {"type": "hardcoded_attribute", "attribute": "locale", "value": "pl"},
    });
    let refused = harness
        .post(&path(&format!("/{id}/mappers")), &manager, mapper.clone())
        .await;
    assert_eq!(
        refused.status,
        StatusCode::FORBIDDEN,
        "the mappers of a provider granting admin roles are the realm admins'"
    );
    let added = harness
        .post(&path(&format!("/{id}/mappers")), &admin, mapper)
        .await;
    assert_eq!(added.status, StatusCode::CREATED, "{}", added.body);
    let kept = harness.delete(&path(&format!("/{id}")), &manager).await;
    assert_eq!(
        kept.status,
        StatusCode::FORBIDDEN,
        "deleting it would delete the admins it imported"
    );
    let deleted = harness.delete(&path(&format!("/{id}")), &admin).await;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn mappers_are_typed_and_checked() {
    let harness = harness().await;
    let admin = harness.admin().await;
    let created = harness
        .post(&path(""), &admin, provider("corp", "other"))
        .await;
    let id = created.body["id"].as_str().unwrap().to_owned();
    let mappers = path(&format!("/{id}/mappers"));

    let unknown_role = harness
        .post(
            &mappers,
            &admin,
            json!({"name": "role", "mapper": {"type": "hardcoded_role", "role": RoleId::generate()}}),
        )
        .await;
    assert_eq!(
        unknown_role.status,
        StatusCode::BAD_REQUEST,
        "{}",
        unknown_role.body
    );
    assert_eq!(unknown_role.fields(), ["mapper.role"]);

    let username = harness
        .post(
            &mappers,
            &admin,
            json!({"name": "username", "mapper": {"type": "attribute", "attribute": "username", "ldapAttribute": "cn"}}),
        )
        .await;
    assert_eq!(username.fields(), ["mapper"]);
    let managed = |value: &str| json!({"name": "managed", "mapper": {"type": "hardcoded_ldap_attribute", "ldapAttribute": "description", "value": value}});
    let valueless = harness.post(&mappers, &admin, managed("")).await;
    assert_eq!(valueless.fields(), ["mapper"]);
    let created = harness.post(&mappers, &admin, managed("realm")).await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    assert_eq!(created.body["mapper"]["ldapAttribute"], "description");

    let membership = json!({
        "name": "roles",
        "mapper": {
            "type": "membership",
            "source": {
                "from": "user_attribute",
                "attribute": "memberOf",
                "nameAttribute": "cn",
                "groupsDn": "ou=groups,dc=example,dc=org",
                "groupsScope": "subtree",
            },
            "rules": [
                {"match": "exact", "name": "APP_keyusers_GS", "target": "KeyUser"},
                {"match": "pattern", "pattern": "APP_(.+)_GS", "template": "$1"},
            ],
            "target": {"type": "client_role", "client": "app"},
            "selection": "all",
            "edits": "realm",
        },
    });
    let mut written_to_member_of = membership.clone();
    written_to_member_of["mapper"]["edits"] = json!("directory");
    let refused = harness.post(&mappers, &admin, written_to_member_of).await;
    assert_eq!(
        refused.status,
        StatusCode::BAD_REQUEST,
        "memberOf is not written: {}",
        refused.body
    );
    let added = harness.post(&mappers, &admin, membership.clone()).await;
    assert_eq!(added.status, StatusCode::CREATED, "{}", added.body);
    let mapper_id = added.body["id"].as_str().unwrap().to_owned();
    assert_eq!(added.body["mapper"], membership["mapper"]);

    let mut broken = membership.clone();
    broken["mapper"]["rules"][1]["pattern"] = json!("APP_(.+_GS");
    let refused = harness.post(&mappers, &admin, broken).await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{}", refused.body);

    let custom = harness
        .post(
            &mappers,
            &admin,
            json!({"name": "extension", "mapper": {"type": "custom", "provider": "shouting-name", "config": {"case": ["upper"]}}}),
        )
        .await;
    assert_eq!(custom.status, StatusCode::CREATED, "{}", custom.body);
    assert_eq!(custom.body["mapper"]["provider"], "shouting-name");

    let mapper = path(&format!("/{id}/mappers/{mapper_id}"));
    let read = harness.get(&mapper, &admin).await;
    let mut changed = read.body.clone();
    changed["mapper"]["selection"] = json!("first");
    let updated = harness
        .put_if(&mapper, &admin, changed, read.etag().unwrap())
        .await;
    assert_eq!(updated.status, StatusCode::OK, "{}", updated.body);
    assert_eq!(updated.body["mapper"]["selection"], "first");
    assert_eq!(
        harness.delete(&mapper, &admin).await.status,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        harness.get(&mapper, &admin).await.status,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn checks_tell_whether_providers_are_reachable() {
    let harness = harness().await;
    let admin = harness.admin().await;
    let check = |name: &'static str| {
        let (harness, admin) = (&harness, &admin);
        async move {
            let created = harness
                .post(&path(""), admin, provider(name, "other"))
                .await;
            let id = created.body["id"].as_str().unwrap().to_owned();
            harness
                .post(&path(&format!("/{id}/checks")), admin, json!({}))
                .await
        }
    };
    let reachable = check("corp").await;
    assert_eq!(reachable.status, StatusCode::OK, "{}", reachable.body);
    assert_eq!(reachable.body, json!({"outcome": "reachable"}));
    let unreachable = check(UNREACHABLE).await;
    assert_eq!(unreachable.body["outcome"], "unavailable");
    assert!(unreachable.body["message"].is_string());

    let viewer = harness
        .token(TENANT, REALM, &[management::role::VIEW_REALM])
        .await;
    let listed = harness.get(&path(""), &viewer).await;
    assert_eq!(listed.status, StatusCode::OK);
    let refused = harness
        .post(&path(""), &viewer, provider("other", "other"))
        .await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn settings_are_checked_before_they_are_saved() {
    let harness = harness().await;
    let admin = harness.admin().await;
    let checks = path("/checks");
    let reachable = harness
        .post(&checks, &admin, provider("corp", "other"))
        .await;
    assert_eq!(reachable.status, StatusCode::OK, "{}", reachable.body);
    assert_eq!(reachable.body, json!({"outcome": "reachable"}));
    let unreachable = harness
        .post(&checks, &admin, provider(UNREACHABLE, "other"))
        .await;
    assert_eq!(unreachable.body["outcome"], "unavailable");

    let mut passwordless = provider("corp", "other");
    passwordless["connection"]["bind"]
        .as_object_mut()
        .unwrap()
        .remove("password");
    let refused = harness.post(&checks, &admin, passwordless.clone()).await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{}", refused.body);
    assert_eq!(refused.fields(), ["connection.bind.password"]);
    let created = harness
        .post(&path(""), &admin, provider("corp", "other"))
        .await;
    passwordless["id"] = created.body["id"].clone();
    let kept = harness.post(&checks, &admin, passwordless).await;
    assert_eq!(kept.status, StatusCode::OK, "{}", kept.body);
    assert_eq!(kept.body, json!({"outcome": "reachable"}));
    assert_eq!(
        harness
            .get(&path(""), &admin)
            .await
            .body
            .as_array()
            .unwrap()
            .len(),
        1,
        "checks save nothing"
    );

    let viewer = harness
        .token(TENANT, REALM, &[management::role::VIEW_REALM])
        .await;
    let forbidden = harness
        .post(&checks, &viewer, provider("corp", "other"))
        .await;
    assert_eq!(forbidden.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn providers_take_their_mappers_and_users_with_them() {
    let harness = harness().await;
    let admin = harness.admin().await;
    let created = harness
        .post(&path(""), &admin, provider("corp", "other"))
        .await;
    let id = created.body["id"].as_str().unwrap().to_owned();
    let mappers = path(&format!("/{id}/mappers"));
    let tenant = harness.find_tenant(TENANT).await;
    let realm = harness.realm(TENANT, REALM).await;
    let tx = harness.store.begin(tenant.context()).await.unwrap();
    let imported = tx
        .users()
        .create(
            User::new(
                UserId::generate(),
                realm.context(),
                "jane".parse().unwrap(),
                kc_model::Timestamp::now(),
            )
            .with_origin(UserOrigin::Federated(FederationLink {
                provider: id.parse().unwrap(),
                external_id: "jane".to_owned(),
            })),
        )
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(
        harness
            .delete(&path(&format!("/{id}")), &admin)
            .await
            .status,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        harness.get(&mappers, &admin).await.status,
        StatusCode::NOT_FOUND
    );
    let tx = harness.store.begin(tenant.context()).await.unwrap();
    assert!(
        tx.users()
            .get(realm.context(), imported.id)
            .await
            .unwrap()
            .is_none(),
        "the users imported from the provider go with it"
    );
}

#[tokio::test]
async fn syncs_import_the_providers_users_on_demand() {
    let harness = Harness::configured(|state| {
        state.with_federations(
            Federations::default().with(
                component::LDAP,
                Arc::new(
                    FakeFederation::default()
                        .with_user(FederatedUser::new("1", "jane".parse().unwrap()), "secret")
                        .with_user(FederatedUser::new("2", "john".parse().unwrap()), "secret")
                        .unavailable(UNREACHABLE),
                ),
            ),
        )
    })
    .await;
    let admin = harness.admin().await;
    let create = |name: &'static str| {
        let (harness, admin) = (&harness, &admin);
        async move {
            let created = harness
                .post(&path(""), admin, provider(name, "other"))
                .await;
            created.body["id"].as_str().unwrap().to_owned()
        }
    };
    let id = create("corp").await;
    let synced = harness
        .post(
            &path(&format!("/{id}/syncs")),
            &admin,
            json!({"mode": "full"}),
        )
        .await;
    assert_eq!(synced.status, StatusCode::OK, "{}", synced.body);
    assert_eq!(
        synced.body,
        json!({"added": 2, "refreshed": 0, "removed": 0, "failed": 0})
    );
    let changed = harness
        .post(
            &path(&format!("/{id}/syncs")),
            &admin,
            json!({"mode": "changed"}),
        )
        .await;
    assert_eq!(changed.body["refreshed"], 2);

    let unreachable = create(UNREACHABLE).await;
    let failed = harness
        .post(
            &path(&format!("/{unreachable}/syncs")),
            &admin,
            json!({"mode": "full"}),
        )
        .await;
    assert_eq!(failed.status, StatusCode::BAD_GATEWAY, "{}", failed.body);

    let read = harness.get(&path(&format!("/{id}")), &admin).await;
    let mut disabled = read.body.clone();
    disabled["enabled"] = json!(false);
    harness
        .put(&path(&format!("/{id}")), &admin, disabled)
        .await;
    let refused = harness
        .post(
            &path(&format!("/{id}/syncs")),
            &admin,
            json!({"mode": "full"}),
        )
        .await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{}", refused.body);
}

#[tokio::test]
async fn read_only_providers_keep_their_users_profile_and_password() {
    let directory = FakeFederation::default().with_user(
        FederatedUser::new("1", "jane".parse().unwrap())
            .with_attribute("firstName", vec!["Jane".to_owned()]),
        "secret",
    );
    let harness = Harness::configured(|state| {
        state.with_federations(Federations::default().with(component::LDAP, Arc::new(directory)))
    })
    .await;
    let admin = harness.admin().await;
    let created = harness
        .post(&path(""), &admin, provider("corp", "other"))
        .await;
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
            .with_name("Jane", "Doe")
            .with_origin(UserOrigin::Federated(FederationLink {
                provider: provider_id.parse().unwrap(),
                external_id: "1".to_owned(),
            })),
        )
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let user = admin_path(&format!("/users/{}", jane.id));

    let metadata = harness.get(&format!("{user}/profile"), &admin).await;
    let access = |name: &str| {
        metadata.body["attributes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|attribute| attribute["name"] == name)
            .map(|attribute| attribute["access"].clone())
    };
    assert_eq!(
        access("firstName"),
        Some(json!("read_only")),
        "{}",
        metadata.body
    );
    assert_eq!(access("username"), Some(json!("read_only")));
    assert_eq!(access("lastName"), Some(json!("optional")));

    let read = harness.get(&user, &admin).await;
    let mut renamed = read.body.clone();
    renamed["firstName"] = json!("Janet");
    let refused = harness.put(&user, &admin, renamed).await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{}", refused.body);
    assert_eq!(refused.fields(), ["firstName"]);
    let mut surname = read.body.clone();
    surname["lastName"] = json!("Roe");
    let changed = harness.put(&user, &admin, surname).await;
    assert_eq!(changed.status, StatusCode::OK, "{}", changed.body);

    let password = harness
        .put(
            &format!("{user}/password"),
            &admin,
            json!({"password": "Another-Secret-42"}),
        )
        .await;
    assert_eq!(password.status, StatusCode::CONFLICT, "{}", password.body);
}

#[tokio::test]
async fn imported_users_are_removed_or_unlinked_on_demand() {
    let harness = Harness::configured(|state| {
        state.with_federations(
            Federations::default().with(
                component::LDAP,
                Arc::new(
                    FakeFederation::default()
                        .with_user(FederatedUser::new("1", "jane".parse().unwrap()), "secret")
                        .with_user(FederatedUser::new("2", "john".parse().unwrap()), "secret"),
                ),
            ),
        )
    })
    .await;
    let admin = harness.admin().await;
    let created = harness
        .post(&path(""), &admin, provider("corp", "other"))
        .await;
    let id = created.body["id"].as_str().unwrap().to_owned();
    let synced = harness
        .post(
            &path(&format!("/{id}/syncs")),
            &admin,
            json!({"mode": "full"}),
        )
        .await;
    assert_eq!(synced.body["added"], 2);

    let unlinked = harness
        .post(&path(&format!("/{id}/unlinks")), &admin, json!({}))
        .await;
    assert_eq!(unlinked.status, StatusCode::OK, "{}", unlinked.body);
    assert_eq!(unlinked.body, json!({"count": 2}));
    let local = harness
        .get(
            &admin_path("/users?origin=local&username=jane&exact=true"),
            &admin,
        )
        .await;
    assert_eq!(local.body["items"].as_array().unwrap().len(), 1);

    let removed = harness.delete(&path(&format!("/{id}/users")), &admin).await;
    assert_eq!(removed.status, StatusCode::OK, "{}", removed.body);
    assert_eq!(removed.body, json!({"count": 0}));
}

#[tokio::test]
async fn transitive_memberships_need_members_by_dn() {
    let harness = harness().await;
    let admin = harness.admin().await;
    let created = harness
        .post(&path(""), &admin, provider("corp", "other"))
        .await;
    let id = created.body["id"].as_str().unwrap().to_owned();
    let mappers = path(&format!("/{id}/mappers"));
    let groups = harness
        .post(
            &mappers,
            &admin,
            json!({"name": "groups", "mapper": {
                "type": "membership",
                "source": {
                    "from": "group_entries",
                    "dn": "ou=groups,dc=example,dc=org",
                    "objectClasses": ["group"],
                    "memberAttribute": "member",
                    "member": {"by": "attribute", "attribute": "uid"},
                    "nameAttribute": "cn",
                    "nesting": "transitive",
                },
                "rules": [{"match": "exact", "name": "admins", "target": "admin"}],
                "target": {"type": "realm_role"},
            }}),
        )
        .await;
    assert_eq!(groups.status, StatusCode::BAD_REQUEST, "{}", groups.body);
    assert_eq!(
        groups.fields(),
        ["mapper"],
        "transitive memberships go by DN"
    );
}

#[tokio::test]
async fn writable_providers_take_their_users_profiles_and_passwords() {
    let directory = FakeFederation::default().with_user(
        FederatedUser::new("1", "jane".parse().unwrap())
            .with_attribute("lastName", vec!["Doe".to_owned()]),
        "secret",
    );
    let federations = Federations::default().with(component::LDAP, Arc::new(directory.clone()));
    let harness = Harness::configured(|state| state.with_federations(federations)).await;
    let admin = harness.admin().await;
    let mut writable = provider("corp", "other");
    writable["editMode"] = json!("writable");
    let created = harness.post(&path(""), &admin, writable).await;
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
            .with_name("Jane", "Doe")
            .with_origin(UserOrigin::Federated(FederationLink {
                provider: provider_id.parse().unwrap(),
                external_id: "1".to_owned(),
            })),
        )
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let user = admin_path(&format!("/users/{}", jane.id));

    let mut renamed = harness.get(&user, &admin).await.body;
    renamed["lastName"] = json!("Roe");
    let changed = harness.put(&user, &admin, renamed).await;
    assert_eq!(changed.status, StatusCode::OK, "{}", changed.body);
    let password = harness
        .put(
            &format!("{user}/password"),
            &admin,
            json!({"password": "Another-Secret-42"}),
        )
        .await;
    assert_eq!(password.status, StatusCode::NO_CONTENT, "{}", password.body);
    let hash = harness
        .put(
            &format!("{user}/password-hash"),
            &admin,
            json!({"hash": "$argon2id$v=19$m=19456,t=2,p=1$c29tZXNhbHQ$aGFzaA"}),
        )
        .await;
    assert_eq!(hash.status, StatusCode::CONFLICT, "{}", hash.body);
    let temporary = harness
        .put(
            &format!("{user}/password"),
            &admin,
            json!({"password": "Temporary-Secret-42", "temporary": true}),
        )
        .await;
    assert_eq!(
        temporary.status,
        StatusCode::NO_CONTENT,
        "{}",
        temporary.body
    );

    let asked = |user: &User| {
        user.required_actions
            .iter()
            .any(|action| action.as_str() == required_action::UPDATE_PASSWORD)
    };
    let writes = directory.writes();
    assert!(
        matches!(
            &writes[..],
            [
                FakeWrite::Profile { user: written, .. },
                FakeWrite::Password { password, .. },
                FakeWrite::Profile { user: kept, .. },
                FakeWrite::Password { .. },
                FakeWrite::Profile { user: to_change, .. },
            ] if written.last_name.as_deref() == Some("Roe")
                && password == "Another-Secret-42"
                && !asked(kept)
                && asked(to_change)
        ),
        "{writes:?}"
    );
}

#[tokio::test]
async fn writable_providers_take_users_admins_create_and_delete() {
    let directory = FakeFederation::default();
    let federations = Federations::default().with(component::LDAP, Arc::new(directory.clone()));
    let harness = Harness::configured(|state| state.with_federations(federations)).await;
    let admin = harness.admin().await;
    let mut taking = provider("corp", "other");
    taking["editMode"] = json!("writable");
    taking["newUsers"] = json!("provider");
    taking["sync"] = json!({"fullEverySeconds": 3600});
    let created = harness.post(&path(""), &admin, taking).await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    assert_eq!(created.body["newUsers"], "provider");
    assert_eq!(created.body["sync"], json!({"fullEverySeconds": 3600}));
    let mut renamed = created.body.clone();
    renamed["name"] = json!("corporate");
    let updated = harness
        .put(
            &path(&format!("/{}", created.body["id"].as_str().unwrap())),
            &admin,
            renamed,
        )
        .await;
    assert_eq!(updated.status, StatusCode::OK, "{}", updated.body);
    assert_eq!(updated.body["newUsers"], "provider");
    assert_eq!(updated.body["sync"], json!({"fullEverySeconds": 3600}));

    let user = harness
        .post(
            &admin_path("/users"),
            &admin,
            json!({"username": "newbie", "email": "newbie@example.org", "firstName": "New", "lastName": "Bie"}),
        )
        .await;
    assert_eq!(user.status, StatusCode::CREATED, "{}", user.body);
    assert_eq!(user.body["origin"]["type"], "federated");
    assert_eq!(user.body["origin"]["externalId"], "created-newbie");
    let id = user.body["id"].as_str().unwrap();
    let deleted = harness
        .delete(&admin_path(&format!("/users/{id}")), &admin)
        .await;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT, "{}", deleted.body);
    assert_eq!(
        directory.writes(),
        [
            FakeWrite::Created {
                external_id: "created-newbie".to_owned(),
                username: "newbie".to_owned(),
            },
            FakeWrite::Deleted {
                external_id: "created-newbie".to_owned(),
            },
        ]
    );
}

#[tokio::test]
async fn writable_providers_take_the_grants_admins_make() {
    let directory = FakeFederation::default()
        .with_translated(GrantRef::Role(RoleRef::Realm("admin".to_owned())))
        .with_translated(GrantRef::Group(GroupRef::Path("/staff".to_owned())));
    let federations = Federations::default().with(component::LDAP, Arc::new(directory.clone()));
    let harness = Harness::configured(|state| state.with_federations(federations)).await;
    let admin = harness.admin().await;
    let mut taking = provider("corp", "other");
    taking["editMode"] = json!("writable");
    taking["newUsers"] = json!("provider");
    let created = harness.post(&path(""), &admin, taking).await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    let created_id = |path: &str, body: Value| {
        let (harness, admin, path) = (&harness, &admin, admin_path(path));
        async move {
            let created = harness.post(&path, admin, body).await;
            assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
            created.body["id"].as_str().unwrap().to_owned()
        }
    };
    let user = created_id(
        "/users",
        json!({"username": "newbie", "email": "newbie@example.org", "firstName": "New", "lastName": "Bie"}),
    )
    .await;
    let role = created_id("/roles", json!({"name": "admin"})).await;
    let group = created_id("/groups", json!({"name": "staff"})).await;
    let mapped = admin_path(&format!("/users/{user}/role-mappings/{role}"));
    let joined = admin_path(&format!("/users/{user}/groups/{group}"));
    let status = |response: crate::common::Response| response.status;
    assert_eq!(
        status(harness.put(&mapped, &admin, json!({})).await),
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        status(harness.put(&joined, &admin, json!({})).await),
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        status(harness.delete(&joined, &admin).await),
        StatusCode::NO_CONTENT
    );

    let grant = |change| FakeWrite::Grant {
        external_id: "created-newbie".to_owned(),
        change,
    };
    let grants: Vec<FakeWrite> = directory
        .writes()
        .into_iter()
        .filter(|write| matches!(write, FakeWrite::Grant { .. }))
        .collect();
    assert_eq!(
        grants,
        [
            grant(GrantChange::Grant(GrantRef::Role(RoleRef::Realm(
                "admin".to_owned()
            )))),
            grant(GrantChange::Grant(GrantRef::Group(GroupRef::Path(
                "/staff".to_owned()
            )))),
            grant(GrantChange::Revoke(GrantRef::Group(GroupRef::Path(
                "/staff".to_owned()
            )))),
        ]
    );
}
