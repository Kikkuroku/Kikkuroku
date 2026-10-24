mod common;

use axum::http::StatusCode;
use common::{Harness, REALM, admin_path, created_id};
use serde_json::{Value, json};

const STAFF: &str = "staff";
const LEADS: &str = "leads";
const INTERNS: &str = "interns";
const SITE: &str = "site";
const COST_CENTER: &str = "costCenter";
const KRAKOW: &str = "krakow";
const WARSAW: &str = "warsaw";
const SALES: &str = "sales";
const ACME: &str = "Acme";
const ACME_ALIAS: &str = "acme";
const INHERITED: &str = "inherited";

/// The realm settings with organizations enabled and subgroups inheriting attributes or not.
fn realm(inheriting: bool) -> Value {
    let mut realm = json!({"name": REALM, "organizationsEnabled": true});
    if inheriting {
        realm["subgroupAttributes"] = json!(INHERITED);
    }
    realm
}

async fn configured(inheriting: bool) -> (Harness, String) {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let updated = harness
        .put(&admin_path(""), &admin, realm(inheriting))
        .await;
    assert_eq!(updated.status, StatusCode::OK, "{}", updated.body);
    (harness, admin)
}

/// A parent group below `base` with a site and a cost center, and the attributes of a subgroup
/// created below it with its own site, through `children` (`POST …/{parent}/children`) or with
/// `parentId`.
async fn subgroup_attributes(harness: &Harness, admin: &str, base: &str) -> (Value, Value) {
    let parent = created_id(
        harness,
        admin,
        &format!("{base}/groups"),
        json!({"name": STAFF, "attributes": {SITE: [KRAKOW], COST_CENTER: [SALES]}}),
    )
    .await;
    let own = json!({SITE: [WARSAW]});
    let through_children = harness
        .post(
            &admin_path(&format!("{base}/groups/{parent}/children")),
            admin,
            json!({"name": LEADS, "attributes": own}),
        )
        .await;
    assert_eq!(through_children.status, StatusCode::CREATED);
    let through_parent = harness
        .post(
            &admin_path(&format!("{base}/groups")),
            admin,
            json!({"name": INTERNS, "parentId": parent, "attributes": own}),
        )
        .await;
    assert_eq!(through_parent.status, StatusCode::CREATED);
    (
        through_children.body["attributes"].clone(),
        through_parent.body["attributes"].clone(),
    )
}

#[tokio::test]
async fn subgroups_start_with_their_parents_attributes_when_the_realm_says_so() {
    let (harness, admin) = configured(true).await;
    let realm = harness.get(&admin_path(""), &admin).await;
    assert_eq!(realm.body["subgroupAttributes"], json!(INHERITED));
    let merged = json!({SITE: [WARSAW], COST_CENTER: [SALES]});
    assert_eq!(
        subgroup_attributes(&harness, &admin, "").await,
        (merged.clone(), merged.clone())
    );
    let acme = created_id(
        &harness,
        &admin,
        "/organizations",
        json!({"name": ACME, "alias": ACME_ALIAS}),
    )
    .await;
    assert_eq!(
        subgroup_attributes(&harness, &admin, &format!("/organizations/{acme}")).await,
        (merged.clone(), merged),
        "organization groups too"
    );
}

#[tokio::test]
async fn subgroups_keep_only_their_own_attributes_by_default() {
    let (harness, admin) = configured(false).await;
    let own = json!({SITE: [WARSAW]});
    assert_eq!(
        subgroup_attributes(&harness, &admin, "").await,
        (own.clone(), own)
    );
}
