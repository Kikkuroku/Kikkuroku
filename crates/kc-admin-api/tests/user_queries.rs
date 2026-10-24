mod common;

use axum::http::StatusCode;
use chrono::Utc;
use common::{Harness, REALM, TENANT, admin_path};
use kc_model::{Group, GroupId, Role, RoleId, User, UserId};
use serde_json::{Value, json};

const READER: &str = "reader";
const EDITOR: &str = "editor";
const STAFF: &str = "staff";
const LEADS: &str = "leads";
const ALICE: &str = "alice";
const BOB: &str = "bob";
const CAROL: &str = "carol";
const QUERY: &str = "/users/query";
const COUNT: &str = "/users/query/count";

struct Realm {
    reader: RoleId,
    staff: GroupId,
}

/// `alice` holds `reader` directly; `bob` is in `leads` below `staff`, which maps `editor`, a
/// composite of `reader`; `carol` holds nothing.
async fn populated(harness: &Harness) -> Realm {
    let tenant = harness.find_tenant(TENANT).await;
    let realm = harness.realm(TENANT, REALM).await;
    let ctx = realm.context();
    let tx = harness.store.begin(tenant.context()).await.unwrap();
    let reader = tx
        .roles()
        .create(Role::realm_role(
            RoleId::generate(),
            ctx,
            READER.parse().unwrap(),
        ))
        .await
        .unwrap();
    let editor = tx
        .roles()
        .create(
            Role::realm_role(RoleId::generate(), ctx, EDITOR.parse().unwrap())
                .with_composites([reader.id]),
        )
        .await
        .unwrap();
    let staff = tx
        .groups()
        .create(Group {
            role_mappings: [editor.id].into(),
            ..Group::new(GroupId::generate(), ctx, STAFF.parse().unwrap())
        })
        .await
        .unwrap();
    let leads = tx
        .groups()
        .create(Group::child_of(
            &staff,
            GroupId::generate(),
            LEADS.parse().unwrap(),
        ))
        .await
        .unwrap();
    let user = |name: &str| User::new(UserId::generate(), ctx, name.parse().unwrap(), Utc::now());
    let alice = tx.users().create(user(ALICE)).await.unwrap();
    let bob = tx.users().create(user(BOB)).await.unwrap();
    tx.users().create(user(CAROL)).await.unwrap();
    tx.users()
        .grant_role(ctx, alice.id, reader.id)
        .await
        .unwrap();
    tx.users().join_group(ctx, bob.id, leads.id).await.unwrap();
    tx.commit().await.unwrap();
    Realm {
        reader: reader.id,
        staff: staff.id,
    }
}

fn usernames(page: &Value) -> Vec<&str> {
    page["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|user| user["username"].as_str().unwrap())
        .collect()
}

#[tokio::test]
async fn users_are_found_by_the_roles_and_groups_they_hold() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let realm = populated(&harness).await;
    let query = |criteria: Value| {
        let (harness, admin) = (&harness, &admin);
        async move {
            let found = harness.post(&admin_path(QUERY), admin, criteria).await;
            assert_eq!(found.status, StatusCode::OK, "{}", found.body);
            found.body
        }
    };

    let effective = json!({"role": {"id": realm.reader, "holding": "effective"}});
    assert_eq!(usernames(&query(effective.clone()).await), [ALICE, BOB]);
    let direct = query(json!({"role": {"id": realm.reader}})).await;
    assert_eq!(usernames(&direct), [ALICE]);
    let subtree = query(json!({"group": {"id": realm.staff, "members": "subtree"}})).await;
    assert_eq!(usernames(&subtree), [BOB]);
    let members = query(json!({"group": {"id": realm.staff}})).await;
    assert_eq!(usernames(&members), Vec::<&str>::new());

    let counted = harness
        .post(&admin_path(COUNT), &admin, effective.clone())
        .await;
    assert_eq!(counted.body, json!({"count": 2}));

    let first = harness
        .post(
            &admin_path(&format!("{QUERY}?max=1")),
            &admin,
            effective.clone(),
        )
        .await;
    assert_eq!(usernames(&first.body), [ALICE]);
    let cursor = first.body["cursor"].as_str().unwrap();
    let second = harness
        .post(
            &admin_path(&format!("{QUERY}?max=1&cursor={cursor}")),
            &admin,
            effective,
        )
        .await;
    assert_eq!(usernames(&second.body), [BOB]);
    assert_eq!(second.body.get("cursor"), None);
}

#[tokio::test]
async fn unknown_entities_broken_cursors_and_large_pages_are_refused() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let unknown = harness
        .post(
            &admin_path(QUERY),
            &admin,
            json!({"role": {"id": RoleId::generate()}, "group": {"id": GroupId::generate()},
                   "identityProvider": READER}),
        )
        .await;
    assert_eq!(unknown.status, StatusCode::BAD_REQUEST);
    assert_eq!(unknown.fields(), ["role", "group", "identityProvider"]);
    for (page, field) in [
        ("?cursor=%25%25", "cursor"),
        ("?max=0", "max"),
        ("?max=101", "max"),
    ] {
        let refused = harness
            .post(&admin_path(&format!("{QUERY}{page}")), &admin, json!({}))
            .await;
        assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{page}");
        assert_eq!(refused.fields(), [field], "{page}");
    }
}
