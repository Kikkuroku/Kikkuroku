use crate::common::{Harness, REALM, TENANT, admin_path};
use axum::http::StatusCode;
use kc_broker::vocabulary::preset::microsoft;
use kc_model::IdentityProviderId;
use kc_model::vocabulary::management::{self, role};
use kc_oidc::vocabulary::param;
use serde_json::{Value, json};

const CORP: &str = "corp";
const ISSUER: &str = "https://idp.example.com";
const NOT_A_URL: &str = "idp.example.com";
const CLIENT_ID: &str = "kikkuroku";
const SECRET: &str = "the-secret-the-provider-issued";
const OTHER_SECRET: &str = "a-rotated-secret";
const CLIENT_SECRET_BASIC: &str = "client_secret_basic";
const CLIENT_SECRET_POST: &str = "client_secret_post";
const PRIVATE_KEY_JWT: &str = "private_key_jwt";
const RS256: &str = "RS256";
const TOO_MUCH_SKEW: u64 = 3_600;
const HUB: &str = "hub";
const GITHUB: &str = "github";
const GOOGLE: &str = "google";

fn providers(suffix: &str) -> String {
    admin_path(&format!("/identity-providers{suffix}"))
}

fn oidc(authentication: Value) -> Value {
    let mut provider = json!({
        "alias": CORP,
        "config": {"type": "oidc", "issuer": ISSUER, "clientId": CLIENT_ID},
    });
    provider["config"]["clientAuthentication"] = authentication;
    provider
}

/// The secret the stored provider `id` authenticates with, if any.
async fn stored_secret(harness: &Harness, id: &str) -> Option<String> {
    let realm = harness.realm(TENANT, REALM).await.context();
    let tenant = harness.find_tenant(TENANT).await;
    let tx = harness.store.begin(tenant.context()).await.unwrap();
    let provider = tx
        .identity_providers()
        .get(realm, id.parse::<IdentityProviderId>().unwrap())
        .await
        .unwrap()
        .unwrap();
    tx.rollback().await.unwrap();
    provider
        .config
        .client_authentication()?
        .secret()
        .map(|secret| secret.expose().to_owned())
}

#[tokio::test]
async fn providers_keep_their_secret_unless_given_another() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let created = harness
        .post(
            &providers(""),
            &admin,
            oidc(json!({"method": CLIENT_SECRET_BASIC, "secret": SECRET})),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    let id = created.body["id"].as_str().unwrap().to_owned();
    assert_eq!(
        created.body["config"]["clientAuthentication"],
        json!({"method": CLIENT_SECRET_BASIC}),
        "secrets are write-only"
    );
    let listed = harness.get(&providers(""), &admin).await;
    assert_eq!(listed.body["items"][0]["alias"], json!(CORP));

    let one = providers(&format!("/{id}"));
    let renamed = harness
        .put(
            &one,
            &admin,
            json!({"alias": CORP, "displayName": CORP,
                   "config": {"type": "oidc", "issuer": ISSUER, "clientId": CLIENT_ID,
                              "clientAuthentication": {"method": CLIENT_SECRET_POST}}}),
        )
        .await;
    assert_eq!(renamed.status, StatusCode::OK, "{}", renamed.body);
    assert_eq!(stored_secret(&harness, &id).await.as_deref(), Some(SECRET));
    let rotated = harness
        .put(
            &one,
            &admin,
            oidc(json!({"method": CLIENT_SECRET_POST, "secret": OTHER_SECRET})),
        )
        .await;
    assert_eq!(rotated.status, StatusCode::OK);
    assert_eq!(
        stored_secret(&harness, &id).await.as_deref(),
        Some(OTHER_SECRET)
    );
    let elsewhere = harness
        .put(
            &one,
            &admin,
            json!({"alias": CORP,
                   "config": {"type": "oidc", "issuer": "https://attacker.example", "clientId": CLIENT_ID,
                              "clientAuthentication": {"method": CLIENT_SECRET_POST}}}),
        )
        .await;
    assert_eq!(
        elsewhere.status,
        StatusCode::BAD_REQUEST,
        "{}",
        elsewhere.body
    );
    assert_eq!(
        elsewhere.fields(),
        ["config.clientAuthentication.secret"],
        "a kept secret goes to no other provider"
    );
    assert_eq!(
        stored_secret(&harness, &id).await.as_deref(),
        Some(OTHER_SECRET)
    );

    let keyed = harness
        .put(
            &one,
            &admin,
            oidc(json!({"method": PRIVATE_KEY_JWT, "algorithm": RS256})),
        )
        .await;
    assert_eq!(keyed.status, StatusCode::OK);
    let without = harness
        .put(&one, &admin, oidc(json!({"method": CLIENT_SECRET_BASIC})))
        .await;
    assert_eq!(without.status, StatusCode::BAD_REQUEST);
    assert_eq!(without.fields(), ["config.clientAuthentication.secret"]);

    assert_eq!(
        harness.delete(&one, &admin).await.status,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        harness.get(&one, &admin).await.status,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn invalid_providers_are_field_errors_and_aliases_are_unique() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let invalid = harness
        .post(
            &providers(""),
            &admin,
            json!({
                "alias": CORP,
                "firstBrokerLoginFlow": IdentityProviderId::generate(),
                "config": {"type": "oidc", "issuer": NOT_A_URL, "clientId": CLIENT_ID,
                           "clockSkewSeconds": TOO_MUCH_SKEW,
                           "clientAuthentication": {"method": CLIENT_SECRET_BASIC}},
            }),
        )
        .await;
    assert_eq!(invalid.status, StatusCode::BAD_REQUEST);
    let mut fields = invalid.fields();
    fields.sort();
    assert_eq!(
        fields,
        [
            "config.clientAuthentication.secret",
            "config.clockSkewSeconds",
            "config.issuer",
        ]
    );
    let unknown_flow = harness
        .post(
            &providers(""),
            &admin,
            json!({
                "alias": CORP,
                "firstBrokerLoginFlow": IdentityProviderId::generate(),
                "config": {"type": "oidc", "issuer": ISSUER, "clientId": CLIENT_ID,
                           "clientAuthentication": {"method": PRIVATE_KEY_JWT, "algorithm": RS256}},
            }),
        )
        .await;
    assert_eq!(unknown_flow.fields(), ["firstBrokerLoginFlow"]);

    let provider = oidc(json!({"method": PRIVATE_KEY_JWT, "algorithm": RS256}));
    assert_eq!(
        harness
            .post(&providers(""), &admin, provider.clone())
            .await
            .status,
        StatusCode::CREATED
    );
    assert_eq!(
        harness.post(&providers(""), &admin, provider).await.status,
        StatusCode::CONFLICT
    );
}

const PARTNER: &str = "partner";
const LIFETIME_SECONDS: u64 = 120;

/// The OpenID Connect provider `alias` at `ISSUER` with `assertion_grants`.
fn asserting(alias: &str, assertion_grants: &Value) -> Value {
    json!({
        "alias": alias,
        "config": {"type": "oidc", "issuer": ISSUER, "clientId": CLIENT_ID,
                   "clientAuthentication": {"method": PRIVATE_KEY_JWT, "algorithm": RS256},
                   "assertionGrants": assertion_grants},
    })
}

#[tokio::test]
async fn providers_accepting_assertions_need_an_issuer_of_their_own() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let settings = json!({"mode": "accepted", "maxLifetimeSeconds": LIFETIME_SECONDS,
                          "replay": "allowed", "signatureAlgorithm": RS256,
                          "tokenExpiry": "not_after_assertion"});
    let created = harness
        .post(&providers(""), &admin, asserting(CORP, &settings))
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    assert_eq!(created.body["config"]["assertionGrants"], settings);

    let accepted = json!({"mode": "accepted"});
    let taken = harness
        .post(&providers(""), &admin, asserting(PARTNER, &accepted))
        .await;
    assert_eq!(taken.status, StatusCode::BAD_REQUEST, "{}", taken.body);
    assert_eq!(taken.fields(), ["config.issuer"]);
    let refusing = harness
        .post(
            &providers(""),
            &admin,
            asserting(PARTNER, &json!({"mode": "refused"})),
        )
        .await;
    assert_eq!(refusing.status, StatusCode::CREATED, "{}", refusing.body);
    let partner = providers(&format!("/{}", refusing.body["id"].as_str().unwrap()));
    let accepting = harness
        .put(&partner, &admin, asserting(PARTNER, &accepted))
        .await;
    assert_eq!(accepting.fields(), ["config.issuer"]);

    let endless = harness
        .put(
            &partner,
            &admin,
            asserting(
                PARTNER,
                &json!({"mode": "accepted", "maxLifetimeSeconds": 0}),
            ),
        )
        .await;
    assert_eq!(
        endless.fields(),
        ["config.assertionGrants.maxLifetimeSeconds"]
    );
}

#[tokio::test]
async fn identity_provider_roles_guard_the_providers() {
    let harness = Harness::new().await;
    let viewer = harness
        .token(TENANT, REALM, &[role::VIEW_IDENTITY_PROVIDERS])
        .await;
    let user_manager = harness.token(TENANT, REALM, &[role::MANAGE_USERS]).await;
    assert_eq!(
        harness.get(&providers(""), &viewer).await.status,
        StatusCode::OK
    );
    assert_eq!(
        harness.get(&providers(""), &user_manager).await.status,
        StatusCode::FORBIDDEN
    );
    let provider = oidc(json!({"method": PRIVATE_KEY_JWT, "algorithm": RS256}));
    assert_eq!(
        harness.post(&providers(""), &viewer, provider).await.status,
        StatusCode::FORBIDDEN
    );
}

const READER: &str = "reader";
const GRANTS_READER: &str = "grants reader";
const RENAMED: &str = "renamed";
const JANE: &str = "jane";
const JOE: &str = "joe";
const SUBJECT: &str = "248289761001";
const OTHER_SUBJECT: &str = "248289761002";
const NOWHERE: &str = "nowhere";
const NOT_HELD: &str = "error-admin-role-not-held";

/// A harness with the provider `corp`, its id and the realm admin's token.
async fn with_provider() -> (Harness, String, String) {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let created = harness
        .post(
            &providers(""),
            &admin,
            oidc(json!({"method": PRIVATE_KEY_JWT, "algorithm": RS256})),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED);
    let id = created.body["id"].as_str().unwrap().to_owned();
    (harness, admin, id)
}

#[tokio::test]
async fn mappers_belong_to_their_provider_and_hand_out_only_held_roles() {
    let (harness, admin, provider) = with_provider().await;
    let reader =
        crate::common::created_id(&harness, &admin, "/roles", json!({"name": READER})).await;
    let mappers = providers(&format!("/{provider}/mappers"));
    let created = harness
        .post(
            &mappers,
            &admin,
            json!({"name": GRANTS_READER, "mapping": {"type": "hardcoded_role", "role": reader}}),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    let mapper = format!("{mappers}/{}", created.body["id"].as_str().unwrap());
    assert_eq!(
        harness.get(&mappers, &admin).await.body[0]["name"],
        json!(GRANTS_READER)
    );
    let read = harness.get(&mapper, &admin).await;
    let renamed = harness
        .put_if(
            &mapper,
            &admin,
            json!({"name": RENAMED, "syncMode": "force",
                   "mapping": {"type": "claim_to_role", "claim": "groups", "value": READER,
                               "role": reader}}),
            read.etag().unwrap(),
        )
        .await;
    assert_eq!(renamed.status, StatusCode::OK, "{}", renamed.body);
    assert_eq!(renamed.body["syncMode"], json!("force"));

    let invalid = harness
        .post(
            &mappers,
            &admin,
            json!({"name": GRANTS_READER, "mapping": {"type": "hardcoded_role",
                                                       "role": IdentityProviderId::generate()}}),
        )
        .await;
    assert_eq!(invalid.status, StatusCode::BAD_REQUEST);
    assert_eq!(invalid.fields(), ["mapping.role"]);
    let blank = harness
        .post(
            &mappers,
            &admin,
            json!({"name": " ", "mapping": {"type": "hardcoded_role", "role": reader}}),
        )
        .await;
    assert_eq!(blank.fields(), ["name"]);
    let repeated = harness
        .post(
            &mappers,
            &admin,
            json!({"name": RENAMED, "mapping": {"type": "hardcoded_role", "role": reader}}),
        )
        .await;
    assert_eq!(repeated.status, StatusCode::CONFLICT, "{}", repeated.body);

    let manager = harness
        .token(TENANT, REALM, &[role::MANAGE_IDENTITY_PROVIDERS])
        .await;
    let clients = harness
        .get(
            &admin_path(&format!("/clients?clientId={}", management::CLIENT_ID)),
            &admin,
        )
        .await;
    let management = clients.body["items"][0]["id"].as_str().unwrap().to_owned();
    let roles = harness
        .get(&admin_path(&format!("/clients/{management}/roles")), &admin)
        .await;
    let realm_admin = roles.body["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|found| found["name"] == role::REALM_ADMIN)
        .and_then(|found| found["id"].as_str())
        .unwrap()
        .to_owned();
    let escalating = harness
        .post(
            &mappers,
            &manager,
            json!({"name": GRANTS_READER,
                   "mapping": {"type": "hardcoded_role", "role": realm_admin}}),
        )
        .await;
    assert_eq!(
        (escalating.status, escalating.body["code"].clone()),
        (StatusCode::FORBIDDEN, json!(NOT_HELD))
    );

    assert_eq!(
        harness.delete(&mapper, &admin).await.status,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        harness.get(&mapper, &admin).await.status,
        StatusCode::NOT_FOUND
    );
}

const ENGINEERS: &str = "engineers";
const ADMINS: &str = "admins";
const JOINS_ENGINEERS: &str = "joins engineers";
const CLAIMS_ENGINEERS: &str = "claims engineers";
const NAMES_USERS: &str = "names users";
const NOTES_TENANT: &str = "notes tenant";
const TEMPLATE: &str = "${ALIAS}.${CLAIM.email | localpart}";
const SPACED_TEMPLATE: &str = "${ALIAS}.${CLAIM.email|localpart}";
const UNKNOWN_SUBSTITUTION: &str = "${USER}";
const BROKEN_PATTERN: &str = "(";

#[tokio::test]
async fn group_username_and_session_note_mappers_are_checked() {
    let (harness, admin, provider) = with_provider().await;
    let engineers =
        crate::common::created_id(&harness, &admin, "/groups", json!({"name": ENGINEERS})).await;
    let mappers = providers(&format!("/{provider}/mappers"));
    let post = |body: Value| harness.post(&mappers, &admin, body);

    let joins = post(json!({"name": JOINS_ENGINEERS,
                            "mapping": {"type": "hardcoded_group", "group": engineers}}))
    .await;
    let claims = post(json!({"name": CLAIMS_ENGINEERS,
        "mapping": {"type": "claims_to_group", "group": engineers, "conditions": [
            {"claim": "groups", "value": "staff"},
            {"claim": "groups", "value": "adm.*", "matching": "pattern"}]}}))
    .await;
    let names = post(json!({"name": NAMES_USERS,
                            "mapping": {"type": "username_template",
                                        "template": SPACED_TEMPLATE}}))
    .await;
    assert_eq!(joins.status, StatusCode::CREATED, "{}", joins.body);
    assert_eq!(claims.status, StatusCode::CREATED, "{}", claims.body);
    assert_eq!(
        claims.body["mapping"]["conditions"][0]["matching"],
        json!("equals")
    );
    assert_eq!(names.status, StatusCode::CREATED, "{}", names.body);
    assert_eq!(names.body["mapping"]["template"], json!(TEMPLATE));

    let unconditional = post(json!({"name": RENAMED,
        "mapping": {"type": "claims_to_group", "group": engineers, "conditions": []}}))
    .await;
    let broken = post(json!({"name": RENAMED,
        "mapping": {"type": "claims_to_group", "group": engineers, "conditions": [
            {"claim": "groups", "value": BROKEN_PATTERN, "matching": "pattern"}]}}))
    .await;
    let unknown = post(json!({"name": RENAMED,
        "mapping": {"type": "hardcoded_group", "group": IdentityProviderId::generate()}}))
    .await;
    let malformed = post(json!({"name": RENAMED,
                                "mapping": {"type": "username_template",
                                            "template": UNKNOWN_SUBSTITUTION}}))
    .await;
    assert_eq!(unconditional.fields(), ["mapping.conditions"]);
    assert_eq!(broken.fields(), ["mapping.conditions[0].value"]);
    assert_eq!(unknown.fields(), ["mapping.group"]);
    assert_eq!(
        malformed.status,
        StatusCode::BAD_REQUEST,
        "{}",
        malformed.body
    );
    let noted = post(json!({"name": NOTES_TENANT,
        "mapping": {"type": "hardcoded_session_note", "note": "tenant", "value": "acme"}}))
    .await;
    let unnamed = post(json!({"name": RENAMED,
        "mapping": {"type": "hardcoded_session_note", "note": " ", "value": "acme"}}))
    .await;
    assert_eq!(noted.status, StatusCode::CREATED, "{}", noted.body);
    assert_eq!(unnamed.fields(), ["mapping.note"]);

    let realm_admin = {
        let clients = harness
            .get(
                &admin_path(&format!("/clients?clientId={}", management::CLIENT_ID)),
                &admin,
            )
            .await;
        let management = clients.body["items"][0]["id"].as_str().unwrap().to_owned();
        let roles = harness
            .get(&admin_path(&format!("/clients/{management}/roles")), &admin)
            .await;
        roles.body["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|found| found["name"] == role::REALM_ADMIN)
            .and_then(|found| found["id"].as_str())
            .unwrap()
            .to_owned()
    };
    let admins =
        crate::common::created_id(&harness, &admin, "/groups", json!({"name": ADMINS})).await;
    let mapped = harness
        .put(
            &admin_path(&format!("/groups/{admins}/role-mappings/{realm_admin}")),
            &admin,
            json!(null),
        )
        .await;
    assert_eq!(mapped.status, StatusCode::NO_CONTENT, "{}", mapped.body);
    let manager = harness
        .token(TENANT, REALM, &[role::MANAGE_IDENTITY_PROVIDERS])
        .await;
    let escalating = harness
        .post(
            &mappers,
            &manager,
            json!({"name": RENAMED, "mapping": {"type": "hardcoded_group", "group": admins}}),
        )
        .await;
    assert_eq!(
        (escalating.status, escalating.body["code"].clone()),
        (StatusCode::FORBIDDEN, json!(NOT_HELD))
    );
}

#[tokio::test]
async fn users_are_linked_to_one_account_per_provider() {
    let (harness, admin, _) = with_provider().await;
    let jane =
        crate::common::created_id(&harness, &admin, "/users", json!({"username": JANE})).await;
    let joe = crate::common::created_id(&harness, &admin, "/users", json!({"username": JOE})).await;
    let link = |user: &str, alias: &str| {
        admin_path(&format!("/users/{user}/federated-identities/{alias}"))
    };
    let jane_corp = link(&jane, CORP);
    assert_eq!(
        harness
            .put(
                &jane_corp,
                &admin,
                json!({"userId": SUBJECT, "userName": JANE})
            )
            .await
            .status,
        StatusCode::NO_CONTENT
    );
    let listed = harness
        .get(
            &admin_path(&format!("/users/{jane}/federated-identities")),
            &admin,
        )
        .await;
    assert_eq!(
        listed.body,
        json!([{"identityProvider": CORP, "userId": SUBJECT, "userName": JANE}])
    );
    assert_eq!(
        harness
            .put(&link(&joe, CORP), &admin, json!({"userId": SUBJECT}))
            .await
            .status,
        StatusCode::CONFLICT,
        "an account links to one user"
    );
    assert_eq!(
        harness
            .put(&jane_corp, &admin, json!({"userId": OTHER_SUBJECT}))
            .await
            .status,
        StatusCode::NO_CONTENT,
        "linking again replaces the account"
    );
    assert_eq!(
        harness
            .put(&link(&jane, NOWHERE), &admin, json!({"userId": SUBJECT}))
            .await
            .status,
        StatusCode::NOT_FOUND
    );
    let blank = harness
        .put(&link(&joe, CORP), &admin, json!({"userId": " "}))
        .await;
    assert_eq!(blank.fields(), ["userId"]);
    assert_eq!(
        harness.delete(&jane_corp, &admin).await.status,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        harness.delete(&jane_corp, &admin).await.status,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn oauth2_providers_and_presets_are_configured_like_oidc_ones() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let oauth2 = json!({
        "alias": HUB,
        "config": {"type": "oauth2", "clientId": CLIENT_ID,
                   "clientAuthentication": {"method": CLIENT_SECRET_POST, "secret": SECRET},
                   "endpoints": {"authorization": "https://hub.example/authorize",
                                 "token": "https://hub.example/token",
                                 "user": "https://api.hub.example/user"},
                   "scopes": ["read:user"],
                   "claims": {"subject": "id", "username": "login"}},
    });
    let created = harness.post(&providers(""), &admin, oauth2).await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    assert_eq!(
        created.body["config"]["clientAuthentication"],
        json!({"method": CLIENT_SECRET_POST}),
        "the secret is write-only"
    );
    assert_eq!(
        created.body["config"]["claims"],
        json!({"subject": "id", "username": "login"})
    );
    let id = created.body["id"].as_str().unwrap().to_owned();
    assert_eq!(stored_secret(&harness, &id).await.as_deref(), Some(SECRET));

    let github = json!({
        "alias": GITHUB,
        "config": {"type": "preset", "preset": GITHUB, "clientId": CLIENT_ID,
                   "clientAuthentication": {"method": CLIENT_SECRET_BASIC, "secret": SECRET}},
    });
    let created = harness.post(&providers(""), &admin, github).await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    assert_eq!(created.body["config"]["type"], "oauth2");
    assert_eq!(
        created.body["config"]["endpoints"]["user"],
        kc_broker::vocabulary::preset::github::USER
    );
    let google = json!({
        "alias": GOOGLE,
        "config": {"type": "preset", "preset": GOOGLE, "clientId": CLIENT_ID,
                   "clientAuthentication": {"method": CLIENT_SECRET_BASIC}},
    });
    let refused = harness.post(&providers(""), &admin, google.clone()).await;
    assert_eq!(
        refused.fields(),
        ["config.clientAuthentication.secret"],
        "new providers need their secret"
    );
    let mut google = google;
    google["config"]["clientAuthentication"]["secret"] = json!(SECRET);
    let created = harness.post(&providers(""), &admin, google).await;
    assert_eq!(created.body["config"]["type"], "oidc");
    assert_eq!(
        created.body["config"]["issuer"],
        kc_broker::vocabulary::preset::GOOGLE_ISSUER
    );
}

const MICROSOFT: &str = "microsoft";
const DIRECTORY: &str = "contoso.onmicrosoft.com";
const DIRECTORY_AUTHORIZATION: &str =
    "https://login.microsoftonline.com/contoso.onmicrosoft.com/oauth2/v2.0/authorize";
const MALFORMED_DIRECTORY: &str = "contoso/evil";
const UNKNOWN_PRESET: &str = "myspace";
const UNKNOWN_PARAMETER: &str = "region";

#[tokio::test]
async fn presets_take_their_parameters_and_refuse_others() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let microsoft = |preset: &str, parameters: Value| {
        json!({
            "alias": MICROSOFT,
            "config": {"type": "preset", "preset": preset, "clientId": CLIENT_ID,
                       "clientAuthentication": {"method": CLIENT_SECRET_POST, "secret": SECRET},
                       "parameters": parameters},
        })
    };

    let unknown = harness
        .post(&providers(""), &admin, microsoft(UNKNOWN_PRESET, json!({})))
        .await;
    assert_eq!(unknown.fields(), ["config.preset"]);
    let foreign = harness
        .post(
            &providers(""),
            &admin,
            microsoft(MICROSOFT, json!({UNKNOWN_PARAMETER: DIRECTORY})),
        )
        .await;
    assert_eq!(
        foreign.fields(),
        [format!("config.parameters.{UNKNOWN_PARAMETER}")]
    );
    let malformed = harness
        .post(
            &providers(""),
            &admin,
            microsoft(MICROSOFT, json!({ microsoft::TENANT: MALFORMED_DIRECTORY })),
        )
        .await;
    assert_eq!(
        malformed.fields(),
        [format!("config.parameters.{}", microsoft::TENANT)]
    );

    let created = harness
        .post(
            &providers(""),
            &admin,
            microsoft(MICROSOFT, json!({ microsoft::TENANT: DIRECTORY })),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    assert_eq!(created.body["config"]["type"], "oauth2");
    assert_eq!(
        created.body["config"]["endpoints"]["authorization"],
        DIRECTORY_AUTHORIZATION
    );
}

const APPLE: &str = "apple";
const SIGNED_CLIENT_SECRET: &str = "signed_client_secret";
const TEAM: &str = "TEAM123456";
const KEY_ID: &str = "KEY1234567";
const PEM_BEGIN: &str = "-----BEGIN PRIVATE KEY-----";
const PEM_END: &str = "-----END PRIVATE KEY-----";
const LINE_BREAK: &str = "\n";
const NOT_A_KEY: &str = "not a key";
const FORM_POST: &str = "form_post";

/// A PKCS #8 PEM of a fresh ES256 key, as Apple issues them.
fn apple_key() -> String {
    let realm = kc_model::TenantContext::new(kc_model::TenantId::generate())
        .realm(kc_model::RealmId::generate());
    let key = kc_crypto::generate_key(
        kc_model::RealmKeyId::generate(),
        realm,
        kc_model::KeyAlgorithm::Es256,
        kc_model::Timestamp::now(),
    )
    .unwrap();
    let kc_model::KeyMaterial::Pkcs8(der) = &key.material else {
        panic!("EC keys are PKCS #8")
    };
    let der = kc_crypto::from_base64url(der.expose()).unwrap();
    [PEM_BEGIN, &data_encoding::BASE64.encode(&der), PEM_END].join(LINE_BREAK)
}

#[tokio::test]
async fn apple_signs_its_client_secrets_with_a_key_it_issued() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let apple = |private_key: Option<&str>| {
        let mut authentication =
            json!({"method": SIGNED_CLIENT_SECRET, "issuer": TEAM, "keyId": KEY_ID});
        if let Some(private_key) = private_key {
            authentication["privateKey"] = json!(private_key);
        }
        json!({
            "alias": APPLE,
            "config": {"type": "preset", "preset": APPLE, "clientId": CLIENT_ID,
                       "clientAuthentication": authentication},
        })
    };

    let missing = harness.post(&providers(""), &admin, apple(None)).await;
    assert_eq!(missing.fields(), ["config.clientAuthentication.privateKey"]);
    let malformed = harness
        .post(&providers(""), &admin, apple(Some(NOT_A_KEY)))
        .await;
    assert_eq!(
        malformed.fields(),
        ["config.clientAuthentication.privateKey"]
    );
    let key = apple_key();
    let created = harness
        .post(&providers(""), &admin, apple(Some(&key)))
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    assert_eq!(created.body["config"]["type"], "oidc");
    assert_eq!(created.body["config"]["responseMode"], FORM_POST);
    assert_eq!(created.body["config"]["pkce"], false);
    assert_eq!(
        created.body["config"]["clientAuthentication"],
        json!({"method": SIGNED_CLIENT_SECRET, "issuer": TEAM, "keyId": KEY_ID}),
        "the key is write-only"
    );
    let id = created.body["id"].as_str().unwrap().to_owned();
    assert_eq!(
        stored_secret(&harness, &id).await.as_deref(),
        Some(key.as_str())
    );
}

const PROMPTING: &str = "prompting";
const SELECT_ACCOUNT: &str = "select_account";

#[tokio::test]
async fn providers_can_always_ask_users_to_choose_an_account() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let mut provider = oidc(json!({"method": CLIENT_SECRET_POST, "secret": SECRET}));
    provider["alias"] = json!(PROMPTING);
    provider["config"]["prompt"] = json!({"mode": "always", "values": [SELECT_ACCOUNT]});
    let created = harness.post(&providers(""), &admin, provider).await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    assert_eq!(
        created.body["config"]["prompt"],
        json!({"mode": "always", "values": [SELECT_ACCOUNT]})
    );
    let mut unknown = oidc(json!({"method": CLIENT_SECRET_POST, "secret": SECRET}));
    unknown["config"]["prompt"] = json!({"mode": "sometimes"});
    let refused = harness.post(&providers(""), &admin, unknown).await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST);
}

const WITH_AUDIENCE: &str = "with-audience";
const AUDIENCE_PARAMETER: &str = "audience";
const AUDIENCE: &str = "https://api.example";

#[tokio::test]
async fn providers_take_extra_token_parameters_except_reserved_ones() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let mut provider = oidc(json!({"method": CLIENT_SECRET_POST, "secret": SECRET}));
    provider["alias"] = json!(WITH_AUDIENCE);
    provider["config"]["tokenParameters"] = json!({ AUDIENCE_PARAMETER: AUDIENCE });
    let created = harness.post(&providers(""), &admin, provider).await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    assert_eq!(
        created.body["config"]["tokenParameters"],
        json!({ AUDIENCE_PARAMETER: AUDIENCE })
    );
    for reserved in [
        param::CLIENT_SECRET,
        param::CODE_VERIFIER,
        param::GRANT_TYPE,
    ] {
        let mut overriding = oidc(json!({"method": CLIENT_SECRET_POST, "secret": SECRET}));
        overriding["config"]["tokenParameters"] = json!({ reserved: AUDIENCE });
        let refused = harness.post(&providers(""), &admin, overriding).await;
        assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{reserved}");
    }
}

const GRANTING_ADMIN: &str = "granting-admin";
const REFUSED: &str = "refused";
const ALLOWED: &str = "allowed";

#[tokio::test]
async fn providers_refuse_mapped_admin_roles_unless_they_allow_them() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let plain = harness
        .post(
            &providers(""),
            &admin,
            oidc(json!({"method": CLIENT_SECRET_POST, "secret": SECRET})),
        )
        .await;
    assert_eq!(plain.status, StatusCode::CREATED, "{}", plain.body);
    assert_eq!(plain.body["adminRoles"], json!(REFUSED));
    let mut allowing = oidc(json!({"method": CLIENT_SECRET_POST, "secret": SECRET}));
    allowing["alias"] = json!(GRANTING_ADMIN);
    allowing["adminRoles"] = json!(ALLOWED);
    let created = harness.post(&providers(""), &admin, allowing).await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    assert_eq!(created.body["adminRoles"], json!(ALLOWED));
}

/// The base64 of the DER of a fresh self-signed certificate.
fn certificate() -> String {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let issued = rcgen::CertificateParams::new(vec!["idp.example".to_owned()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    data_encoding::BASE64.encode(issued.der())
}

#[tokio::test]
async fn saml_providers_name_their_services_and_certificates() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let issued = certificate();
    let config = json!({
        "type": "saml",
        "entityId": "https://idp.example/saml",
        "singleSignOn": {"url": "https://idp.example/sso", "binding": "http_redirect"},
        "singleLogout": {"url": "https://idp.example/slo", "binding": "http_post"},
        "certificates": [issued],
        "signatures": "assertion",
        "requests": {"state": "signed", "algorithm": RS256},
        "nameId": "persistent",
        "principal": {"source": "friendly_name", "name": "uid"},
        "clockSkewSeconds": 30,
    });
    let created = harness
        .post(
            &providers(""),
            &admin,
            json!({"alias": "saml-idp", "config": config}),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    assert_eq!(
        created.body["config"],
        json!({
            "type": "saml",
            "entityId": "https://idp.example/saml",
            "singleSignOn": {"url": "https://idp.example/sso", "binding": "http_redirect"},
            "singleLogout": {"url": "https://idp.example/slo", "binding": "http_post"},
            "certificates": [issued],
            "signatures": "assertion",
            "requests": {"state": "signed", "algorithm": RS256},
            "encryptedAssertions": false,
            "nameId": "persistent",
            "principal": {"source": "friendly_name", "name": "uid"},
            "forceAuthn": false,
            "clockSkewSeconds": 30,
        })
    );

    let refused = harness
        .post(
            &providers(""),
            &admin,
            json!({"alias": "broken", "config": {
                "type": "saml",
                "entityId": " ",
                "singleSignOn": {"url": "https://idp.example/sso", "binding": "http_post"},
                "certificates": ["bm90IGEgY2VydGlmaWNhdGU="],
                "principal": {"source": "attribute", "name": ""},
                "clockSkewSeconds": TOO_MUCH_SKEW,
            }}),
        )
        .await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{}", refused.body);
    assert_eq!(
        refused.fields(),
        [
            "config.entityId",
            "config.certificates[0]",
            "config.principal.name",
            "config.clockSkewSeconds",
        ]
    );
    let without = harness
        .post(
            &providers(""),
            &admin,
            json!({"alias": "bare", "config": {
                "type": "saml",
                "entityId": "https://idp.example/saml",
                "singleSignOn": {"url": "https://idp.example/sso", "binding": "http_post"},
                "certificates": [],
            }}),
        )
        .await;
    assert_eq!(without.fields(), ["config.certificates"]);
}

#[tokio::test]
async fn unknown_members_of_provider_configs_are_refused() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let mut misspelled = oidc(json!({"method": CLIENT_SECRET_POST, "secret": SECRET}));
    misspelled["config"]["jwksUrl"] = json!("https://idp.example.com/keys");
    let mut oauth2 = json!({
        "alias": HUB,
        "config": {"type": "oauth2", "clientId": CLIENT_ID,
                   "clientAuthentication": {"method": CLIENT_SECRET_POST, "secret": SECRET},
                   "endpoints": {"authorization": "https://hub.example/authorize",
                                 "token": "https://hub.example/token",
                                 "user": "https://api.hub.example/user"},
                   "claims": {"subject": "id"}},
    });
    oauth2["config"]["trustEmail"] = json!(true);
    for body in [misspelled, oauth2] {
        let refused = harness.post(&providers(""), &admin, body).await;
        assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{}", refused.body);
        assert_eq!(refused.kind(), "invalid_request");
    }
}
