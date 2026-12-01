use crate::common::{Harness, REALM, TENANT, admin_path};
use axum::http::StatusCode;
use kc_model::vocabulary::management::role;
use kc_model::{
    Group, GroupId, IdentityProvider, IdentityProviderId, OidcProviderConfig,
    ProviderClientAuthentication, Secret,
};
use serde_json::{Value, json};

const ACME: &str = "Acme";
const ACME_ALIAS: &str = "acme";
const ACME_SSO: &str = "acme-sso";
const ACME_DOMAIN: &str = "acme.example";
const BOB: &str = "bob";
const BOB_SUBJECT: &str = "bob-at-acme";
const BOB_ACME_EMAIL: &str = "bob@acme.example";
const BOB_GLOBEX_EMAIL: &str = "bob@globex.example";
const MANAGED: &str = "managed";
const UNMANAGED: &str = "unmanaged";
const EMAIL_FIELD: &str = "email";
const GLOBEX: &str = "Globex";
const GLOBEX_ALIAS: &str = "globex";
const ALICE: &str = "alice";
const JOINED: &str = "join_organization";
const LEFT: &str = "leave_organization";
const ORGANIZATION_DETAIL: &str = "org_id";

async fn enable_organizations(harness: &Harness, admin: &str) {
    let enabled = harness
        .put(
            &admin_path(""),
            admin,
            json!({"name": REALM, "organizationsEnabled": true}),
        )
        .await;
    assert_eq!(enabled.status, StatusCode::OK, "{}", enabled.body);
}

async fn identity_provider(harness: &Harness, alias: &str) -> IdentityProviderId {
    let tenant = harness.find_tenant(TENANT).await;
    let realm = harness.realm(TENANT, REALM).await;
    let tx = harness.store.begin(tenant.context()).await.unwrap();
    let provider = tx
        .identity_providers()
        .create(IdentityProvider::new(
            IdentityProviderId::generate(),
            realm.context(),
            alias.parse().unwrap(),
            OidcProviderConfig::new(
                format!("https://{alias}.example"),
                "realm-client".parse().unwrap(),
                ProviderClientAuthentication::ClientSecretBasic {
                    secret: Secret::new("secret"),
                },
            )
            .into(),
        ))
        .await
        .unwrap();
    tx.commit().await.unwrap();
    provider.id
}

async fn created_id(harness: &Harness, admin: &str, path: &str, body: Value) -> String {
    let created = harness.post(&admin_path(path), admin, body).await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    created.body["id"].as_str().unwrap().to_owned()
}

async fn organization(harness: &Harness, admin: &str, name: &str, alias: &str) -> String {
    let body = json!({"name": name, "alias": alias});
    created_id(harness, admin, "/organizations", body).await
}

fn member(organization: &str, user: &str) -> String {
    admin_path(&format!("/organizations/{organization}/members/{user}"))
}

async fn join(
    harness: &Harness,
    admin: &str,
    organization: &str,
    user: &str,
    membership: &str,
) -> StatusCode {
    let path = format!("{}?membershipType={membership}", member(organization, user));
    harness.put(&path, admin, Value::Null).await.status
}

fn aliases(items: &Value) -> Vec<&str> {
    items
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["alias"].as_str().unwrap())
        .collect()
}

#[tokio::test]
async fn organizations_need_the_realm_to_enable_them() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let refused = harness
        .post(
            &admin_path("/organizations"),
            &admin,
            json!({"name": "Acme", "alias": "acme"}),
        )
        .await;
    assert_eq!(refused.status, StatusCode::CONFLICT);

    enable_organizations(&harness, &admin).await;
    organization(&harness, &admin, "Acme", "acme").await;
}

#[tokio::test]
async fn organizations_are_created_searched_updated_and_deleted() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    enable_organizations(&harness, &admin).await;
    let sso = identity_provider(&harness, "acme-sso").await;
    let acme = json!({
        "name": "Acme",
        "alias": "acme",
        "description": "Rockets",
        "redirectUrl": "https://acme.example/home",
        "domains": {"Acme.EXAMPLE": {"verified": true, "identityProvider": sso, "autoRedirect": true}},
        "identityProviders": {sso.to_string(): {"autoMembership": true, "membershipType": "managed"}},
    });
    let created = harness
        .post(&admin_path("/organizations"), &admin, acme.clone())
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    assert_eq!(created.body["enabled"], true);
    assert_eq!(
        created.body["domains"]["acme.example"]["identityProvider"],
        sso.to_string()
    );
    let id = created.body["id"].as_str().unwrap().to_owned();
    organization(&harness, &admin, "Globex", "globex").await;

    let listed = harness.get(&admin_path("/organizations"), &admin).await;
    assert_eq!(aliases(&listed.body["items"]), ["acme", "globex"]);
    let searched = harness
        .get(&admin_path("/organizations?search=GLO"), &admin)
        .await;
    assert_eq!(aliases(&searched.body["items"]), ["globex"]);
    let paged = harness
        .get(&admin_path("/organizations?max=1"), &admin)
        .await;
    assert_eq!(paged.body["next"], 1);

    let duplicate = harness
        .post(
            &admin_path("/organizations"),
            &admin,
            json!({"name": "Acme 2", "alias": "acme"}),
        )
        .await;
    assert_eq!(duplicate.status, StatusCode::CONFLICT);
    let taken_domain = harness
        .post(
            &admin_path("/organizations"),
            &admin,
            json!({"name": "Initech", "alias": "initech", "domains": {"acme.example": {}}}),
        )
        .await;
    assert_eq!(taken_domain.status, StatusCode::CONFLICT);

    let path = admin_path(&format!("/organizations/{id}"));
    let updated = harness
        .put(
            &path,
            &admin,
            json!({"name": "Acme Corporation", "alias": "acme", "enabled": false}),
        )
        .await;
    assert_eq!(updated.status, StatusCode::OK, "{}", updated.body);
    assert_eq!(updated.body["domains"], json!({}));
    assert_eq!(harness.get(&path, &admin).await.body, updated.body);
    assert_eq!(updated.body["name"], "Acme Corporation");
    assert_eq!(updated.body["enabled"], false);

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
async fn domains_and_identity_providers_are_checked() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    enable_organizations(&harness, &admin).await;
    let sso = identity_provider(&harness, "acme-sso").await;
    let missing = IdentityProviderId::generate();
    let invalid = harness
        .post(
            &admin_path("/organizations"),
            &admin,
            json!({
                "name": " ",
                "alias": "acme",
                "domains": {
                    "acme.example": {"identityProvider": sso},
                    "acme.test": {"autoRedirect": true},
                },
            }),
        )
        .await;
    assert_eq!(invalid.status, StatusCode::BAD_REQUEST);
    assert_eq!(
        invalid.fields(),
        [
            "name",
            "domains.acme.example.identityProvider",
            "domains.acme.test.autoRedirect"
        ]
    );
    let unknown = harness
        .post(
            &admin_path("/organizations"),
            &admin,
            json!({"name": "Acme", "alias": "acme", "identityProviders": {missing.to_string(): {}}}),
        )
        .await;
    assert_eq!(unknown.status, StatusCode::BAD_REQUEST);
    assert_eq!(unknown.fields(), [format!("identityProviders.{missing}")]);

    let id = organization(&harness, &admin, "Acme", "acme").await;
    let renamed = harness
        .put(
            &admin_path(&format!("/organizations/{id}")),
            &admin,
            json!({"name": "Acme", "alias": "acme-corp"}),
        )
        .await;
    assert_eq!(renamed.status, StatusCode::BAD_REQUEST);
    assert_eq!(renamed.fields(), ["alias"]);
}

#[tokio::test]
async fn members_join_and_leave_and_managed_members_go_with_the_organization() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    enable_organizations(&harness, &admin).await;
    let acme = organization(&harness, &admin, "Acme", "acme").await;
    let globex = organization(&harness, &admin, "Globex", "globex").await;
    let alice = created_id(&harness, &admin, "/users", json!({"username": "alice"})).await;
    let bob = created_id(&harness, &admin, "/users", json!({"username": "bob"})).await;
    for organization in [&globex, &acme] {
        assert_eq!(
            join(&harness, &admin, organization, &alice, "unmanaged").await,
            StatusCode::NO_CONTENT
        );
    }
    let again = harness
        .put(&member(&acme, &alice), &admin, Value::Null)
        .await;
    assert_eq!(again.status, StatusCode::NO_CONTENT);
    for retyped in ["managed", "unmanaged"] {
        assert_eq!(
            join(&harness, &admin, &acme, &alice, retyped).await,
            StatusCode::NO_CONTENT
        );
    }
    assert_eq!(
        join(&harness, &admin, &acme, &bob, "managed").await,
        StatusCode::NO_CONTENT
    );

    let members = harness
        .get(
            &admin_path(&format!("/organizations/{acme}/members")),
            &admin,
        )
        .await;
    let listed: Vec<(&str, &str)> = members.body["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|member| {
            (
                member["user"]["username"].as_str().unwrap(),
                member["membershipType"].as_str().unwrap(),
            )
        })
        .collect();
    let expected = if alice < bob {
        [("alice", "unmanaged"), ("bob", "managed")]
    } else {
        [("bob", "managed"), ("alice", "unmanaged")]
    };
    assert_eq!(listed, expected);
    let of_alice = harness
        .get(
            &admin_path(&format!("/users/{alice}/organizations")),
            &admin,
        )
        .await;
    assert_eq!(aliases(&of_alice.body), ["acme", "globex"]);

    let left = harness.delete(&member(&globex, &alice), &admin).await;
    assert_eq!(left.status, StatusCode::NO_CONTENT);
    let not_member = harness.delete(&member(&globex, &alice), &admin).await;
    assert_eq!(not_member.status, StatusCode::NOT_FOUND);
    let user = |id: &str| admin_path(&format!("/users/{id}"));
    assert_eq!(
        harness.get(&user(&alice), &admin).await.status,
        StatusCode::OK
    );

    let organization = harness
        .delete(&admin_path(&format!("/organizations/{acme}")), &admin)
        .await;
    assert_eq!(organization.status, StatusCode::NO_CONTENT);
    assert_eq!(
        harness.get(&user(&bob), &admin).await.status,
        StatusCode::NOT_FOUND
    );
    let of_alice = harness
        .get(
            &admin_path(&format!("/users/{alice}/organizations")),
            &admin,
        )
        .await;
    assert_eq!(of_alice.body, json!([]));
}

#[tokio::test]
async fn leaving_ends_organization_group_memberships_and_deletes_managed_members() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    enable_organizations(&harness, &admin).await;
    let acme = organization(&harness, &admin, "Acme", "acme").await;
    let alice = created_id(&harness, &admin, "/users", json!({"username": "alice"})).await;
    let carol = created_id(&harness, &admin, "/users", json!({"username": "carol"})).await;
    let realm_group = created_id(&harness, &admin, "/groups", json!({"name": "staff"})).await;
    join(&harness, &admin, &acme, &alice, "unmanaged").await;
    join(&harness, &admin, &acme, &carol, "managed").await;
    harness
        .put(
            &admin_path(&format!("/users/{alice}/groups/{realm_group}")),
            &admin,
            Value::Null,
        )
        .await;

    let tenant = harness.find_tenant(TENANT).await;
    let realm = harness.realm(TENANT, REALM).await;
    let ctx = realm.context();
    let tx = harness.store.begin(tenant.context()).await.unwrap();
    let team = tx
        .groups()
        .create(
            Group::new(GroupId::generate(), ctx, "team".parse().unwrap())
                .in_organization(acme.parse().unwrap()),
        )
        .await
        .unwrap();
    tx.users()
        .join_group(ctx, alice.parse().unwrap(), team.id)
        .await
        .unwrap();
    tx.commit().await.unwrap();

    assert_eq!(
        harness.delete(&member(&acme, &alice), &admin).await.status,
        StatusCode::NO_CONTENT
    );
    let tx = harness.store.begin(tenant.context()).await.unwrap();
    let groups = tx
        .users()
        .group_memberships(ctx, alice.parse().unwrap())
        .await
        .unwrap();
    tx.rollback().await.unwrap();
    assert_eq!(
        groups.into_iter().collect::<Vec<_>>(),
        [realm_group.parse().unwrap()]
    );

    assert_eq!(
        harness.delete(&member(&acme, &carol), &admin).await.status,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        harness
            .get(&admin_path(&format!("/users/{carol}")), &admin)
            .await
            .status,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn service_accounts_cannot_join() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    enable_organizations(&harness, &admin).await;
    let acme = organization(&harness, &admin, "Acme", "acme").await;
    let client = created_id(
        &harness,
        &admin,
        "/clients",
        json!({
            "clientId": "backend",
            "authentication": {"method": "client_secret"},
            "oidc": {"grantTypes": ["client_credentials"]},
        }),
    )
    .await;
    let account = harness
        .get(
            &admin_path(&format!("/clients/{client}/service-account-user")),
            &admin,
        )
        .await;
    let account = account.body["id"].as_str().unwrap();
    let refused = harness
        .put(
            &admin_path(&format!("/organizations/{acme}/members/{account}")),
            &admin,
            Value::Null,
        )
        .await;
    assert_eq!(refused.status, StatusCode::CONFLICT);
}

#[tokio::test]
async fn organization_roles_cover_organizations_and_adding_members_needs_user_roles() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    enable_organizations(&harness, &admin).await;
    let acme = organization(&harness, &admin, "Acme", "acme").await;
    let alice = created_id(&harness, &admin, "/users", json!({"username": "alice"})).await;
    let token = async |roles: &[&str]| harness.token(TENANT, REALM, roles).await;
    let viewer = token(&[role::VIEW_ORGANIZATIONS]).await;
    let manager = token(&[role::MANAGE_ORGANIZATIONS]).await;
    let member_admin = token(&[role::MANAGE_ORGANIZATIONS, role::MANAGE_USERS]).await;
    let realm_admin = token(&[role::MANAGE_REALM]).await;
    let users_admin = token(&[role::MANAGE_USERS]).await;
    let organizations = admin_path("/organizations");
    let members = admin_path(&format!("/organizations/{acme}/members"));
    let alice_in_acme = member(&acme, &alice);

    let listed = harness.get(&organizations, &viewer).await;
    assert_eq!(aliases(&listed.body["items"]), ["acme"]);
    assert_eq!(harness.get(&members, &viewer).await.status, StatusCode::OK);
    let globex = json!({"name": "Globex", "alias": "globex"});
    for (token, expected) in [
        (&viewer, StatusCode::FORBIDDEN),
        (&realm_admin, StatusCode::FORBIDDEN),
        (&manager, StatusCode::CREATED),
    ] {
        let created = harness.post(&organizations, token, globex.clone()).await;
        assert_eq!(created.status, expected);
    }
    for token in [&realm_admin, &users_admin] {
        let listed = harness.get(&organizations, token).await;
        assert_eq!(listed.status, StatusCode::FORBIDDEN);
        assert_eq!(
            harness.get(&members, token).await.status,
            StatusCode::FORBIDDEN
        );
    }

    for (token, expected) in [
        (&manager, StatusCode::FORBIDDEN),
        (&users_admin, StatusCode::FORBIDDEN),
        (&member_admin, StatusCode::NO_CONTENT),
    ] {
        let joined = harness.put(&alice_in_acme, token, Value::Null).await;
        assert_eq!(joined.status, expected);
    }
    let left = harness.delete(&alice_in_acme, &manager).await;
    assert_eq!(left.status, StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn managed_members_keep_addresses_in_the_domains_bound_to_their_provider() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    enable_organizations(&harness, &admin).await;
    let sso = identity_provider(&harness, ACME_SSO).await;
    let acme = created_id(
        &harness,
        &admin,
        "/organizations",
        json!({
            "name": ACME,
            "alias": ACME_ALIAS,
            "identityProviders": {sso.to_string(): {}},
            "domains": {ACME_DOMAIN: {"identityProvider": sso}},
        }),
    )
    .await;
    let bob = created_id(
        &harness,
        &admin,
        "/users",
        json!({"username": BOB, "email": BOB_ACME_EMAIL}),
    )
    .await;
    assert_eq!(
        join(&harness, &admin, &acme, &bob, MANAGED).await,
        StatusCode::NO_CONTENT
    );
    let linked = harness
        .put(
            &admin_path(&format!("/users/{bob}/federated-identities/{ACME_SSO}")),
            &admin,
            json!({"userId": BOB_SUBJECT, "userName": BOB}),
        )
        .await;
    assert_eq!(linked.status, StatusCode::NO_CONTENT, "{}", linked.body);
    let user = admin_path(&format!("/users/{bob}"));

    let outside = harness
        .put(
            &user,
            &admin,
            json!({"username": BOB, "email": BOB_GLOBEX_EMAIL}),
        )
        .await;
    let inside = harness
        .put(
            &user,
            &admin,
            json!({"username": BOB, "email": BOB_ACME_EMAIL}),
        )
        .await;

    assert_eq!(outside.status, StatusCode::BAD_REQUEST, "{}", outside.body);
    assert_eq!(outside.fields(), [EMAIL_FIELD]);
    assert_eq!(inside.status, StatusCode::OK, "{}", inside.body);
}

/// `(user, organization)` of the realm's login events of `kind`, newest first.
async fn membership_events(harness: &Harness, admin: &str, kind: &str) -> Vec<(String, String)> {
    let events = harness
        .get(&admin_path(&format!("/events?kind={kind}")), admin)
        .await;
    assert_eq!(events.status, StatusCode::OK, "{}", events.body);
    events.body["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|event| {
            (
                event["userId"].as_str().unwrap().to_owned(),
                event["details"][ORGANIZATION_DETAIL]
                    .as_str()
                    .unwrap()
                    .to_owned(),
            )
        })
        .collect()
}

#[tokio::test]
async fn joining_and_leaving_record_membership_events() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    enable_organizations(&harness, &admin).await;
    let stored = harness
        .put(
            &admin_path("/settings/events"),
            &admin,
            json!({"loginEvents": {}}),
        )
        .await;
    assert_eq!(stored.status, StatusCode::OK, "{}", stored.body);
    let acme = organization(&harness, &admin, ACME, ACME_ALIAS).await;
    let globex = organization(&harness, &admin, GLOBEX, GLOBEX_ALIAS).await;
    let alice = created_id(&harness, &admin, "/users", json!({"username": ALICE})).await;
    let bob = created_id(&harness, &admin, "/users", json!({"username": BOB})).await;

    for (organization, user, membership) in [
        (&acme, &alice, UNMANAGED),
        (&acme, &alice, MANAGED),
        (&globex, &bob, MANAGED),
    ] {
        assert_eq!(
            join(&harness, &admin, organization, user, membership).await,
            StatusCode::NO_CONTENT
        );
    }
    let left = harness.delete(&member(&acme, &alice), &admin).await;
    assert_eq!(left.status, StatusCode::NO_CONTENT);
    let deleted = harness
        .delete(&admin_path(&format!("/organizations/{globex}")), &admin)
        .await;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT);

    let pair = |user: &str, organization: &str| (user.to_owned(), organization.to_owned());
    assert_eq!(
        membership_events(&harness, &admin, JOINED).await,
        [pair(&bob, &globex), pair(&alice, &acme)]
    );
    assert_eq!(
        membership_events(&harness, &admin, LEFT).await,
        [pair(&bob, &globex), pair(&alice, &acme)]
    );
}

#[tokio::test]
async fn links_making_managed_members_need_manage_users() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    enable_organizations(&harness, &admin).await;
    let sso = identity_provider(&harness, ACME_SSO).await;
    let organizer = harness
        .token(TENANT, REALM, &[role::MANAGE_ORGANIZATIONS])
        .await;
    let both = harness
        .token(
            TENANT,
            REALM,
            &[role::MANAGE_ORGANIZATIONS, role::MANAGE_USERS],
        )
        .await;
    let linked = |alias: &str, automatic: bool, membership: &str| {
        json!({
            "name": alias,
            "alias": alias,
            "identityProviders": {
                sso.to_string(): {"autoMembership": automatic, "membershipType": membership},
            },
        })
    };
    let organizations = admin_path("/organizations");
    let refused = harness
        .post(
            &organizations,
            &organizer,
            linked(ACME_ALIAS, true, MANAGED),
        )
        .await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN, "{}", refused.body);
    let created = harness
        .post(
            &organizations,
            &organizer,
            linked(ACME_ALIAS, true, UNMANAGED),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    let acme = admin_path(&format!(
        "/organizations/{}",
        created.body["id"].as_str().unwrap()
    ));
    let raised = harness
        .put(&acme, &organizer, linked(ACME_ALIAS, true, MANAGED))
        .await;
    assert_eq!(raised.status, StatusCode::FORBIDDEN, "{}", raised.body);
    let by_both = harness
        .put(&acme, &both, linked(ACME_ALIAS, true, MANAGED))
        .await;
    assert_eq!(by_both.status, StatusCode::OK, "{}", by_both.body);
    let kept = harness
        .put(&acme, &organizer, linked(ACME_ALIAS, true, MANAGED))
        .await;
    assert_eq!(
        kept.status,
        StatusCode::OK,
        "a link that already manages is not a new decision: {}",
        kept.body
    );
    let globex = harness
        .post(&organizations, &both, linked(GLOBEX_ALIAS, true, MANAGED))
        .await;
    assert_eq!(globex.status, StatusCode::CREATED, "{}", globex.body);
}
