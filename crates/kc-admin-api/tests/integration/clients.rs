use crate::common::{Harness, REALM, TENANT, admin_path};
use axum::http::StatusCode;
use kc_crypto::verify_secret;
use kc_model::resource_server::{Enforcement, ResourceServer};
use kc_model::vocabulary::management;
use kc_model::{ClientAuthentication, ClientId, ClientProtocol, MIN_PROVIDED_SECRET_CHARS};
use serde_json::{Value, json};

fn public_client(client_id: &str) -> Value {
    json!({
        "clientId": client_id,
        "oidc": {"redirectUris": ["https://app.example.com/callback"]},
    })
}

fn confidential_client(client_id: &str) -> Value {
    json!({
        "clientId": client_id,
        "authentication": {"method": "client_secret"},
        "oidc": {"grantTypes": ["client_credentials"]},
    })
}

async fn stored_client(harness: &Harness, id: &str) -> kc_model::Client {
    let tenant = harness.find_tenant(TENANT).await;
    let realm = harness.realm(TENANT, REALM).await;
    let tx = harness.store.begin(tenant.context()).await.unwrap();
    tx.clients()
        .get(realm.context(), id.parse().unwrap())
        .await
        .unwrap()
        .unwrap()
}

#[tokio::test]
async fn public_clients_get_the_realm_default_scopes_and_no_secret() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let created = harness
        .post(&admin_path("/clients"), &admin, public_client("web"))
        .await;
    assert_eq!(created.status, StatusCode::CREATED);
    assert_eq!(created.body["clientId"], "web");
    assert_eq!(created.body["authentication"]["method"], "none");
    assert_eq!(created.body["secret"], Value::Null);
    let realm = harness.realm(TENANT, REALM).await;
    assert_eq!(
        created.body["clientScopes"].as_object().unwrap().len(),
        realm.defaults.client_scopes.len()
    );
    let id = created.body["id"].as_str().unwrap();
    let read = harness
        .get(&admin_path(&format!("/clients/{id}")), &admin)
        .await;
    assert_eq!(read.status, StatusCode::OK);
    assert_eq!(
        read.body["oidc"]["grantTypes"],
        json!(["authorization_code", "refresh_token"])
    );
    assert_eq!(read.body["oidc"]["acrLevels"], json!({}));
}

#[tokio::test]
async fn clients_choose_their_access_token_profile() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let created = harness
        .post(
            &admin_path("/clients"),
            &admin,
            json!({
                "clientId": "legacy",
                "oidc": {
                    "redirectUris": ["https://legacy.example.com/callback"],
                    "accessTokenProfile": "keycloak_compatible",
                    "postLogoutRedirects": "also_redirect_uris",
                },
            }),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    assert_eq!(
        created.body["oidc"]["accessTokenProfile"],
        "keycloak_compatible"
    );
    let stored = stored_client(&harness, created.body["id"].as_str().unwrap()).await;
    assert_eq!(
        stored.oidc().unwrap().access_token_profile,
        kc_model::AccessTokenProfile::KeycloakCompatible
    );
    assert_eq!(
        created.body["oidc"]["postLogoutRedirects"],
        "also_redirect_uris"
    );
    assert_eq!(
        stored.oidc().unwrap().post_logout_redirects,
        kc_model::PostLogoutRedirects::AlsoRedirectUris
    );
}

#[tokio::test]
async fn clients_map_their_own_acr_values() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let created = harness
        .post(
            &admin_path("/clients"),
            &admin,
            json!({
                "clientId": "bank",
                "oidc": {
                    "redirectUris": ["https://bank.example.com/callback"],
                    "acrLevels": {"strong": 2},
                    "defaultAcrValues": ["strong"],
                },
            }),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED);
    let stored = stored_client(&harness, created.body["id"].as_str().unwrap()).await;
    let oidc = stored.oidc().unwrap();
    assert_eq!(
        oidc.acr_levels.level_of(&"strong".parse().unwrap()),
        Some(kc_model::AuthenticationLevel::new(2))
    );
    assert_eq!(stored.default_acr_values().len(), 1);
}

#[tokio::test]
async fn confidential_clients_get_a_secret_once_and_a_service_account() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let created = harness
        .post(
            &admin_path("/clients"),
            &admin,
            confidential_client("backend"),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED);
    let secret = created.body["secret"].as_str().unwrap().to_owned();
    let id = created.body["id"].as_str().unwrap().to_owned();
    let stored = stored_client(&harness, &id).await;
    let ClientAuthentication::ClientSecret(stored_secret) = &stored.authentication else {
        panic!("expected secret authentication");
    };
    assert!(verify_secret(&stored_secret.current.hash, &secret));

    let read = harness
        .get(&admin_path(&format!("/clients/{id}")), &admin)
        .await;
    assert_eq!(read.body.get("secret"), None);
    assert_eq!(
        read.body["authentication"],
        json!({"method": "client_secret"})
    );

    let tenant = harness.find_tenant(TENANT).await;
    let realm = harness.realm(TENANT, REALM).await;
    let tx = harness.store.begin(tenant.context()).await.unwrap();
    let account = tx
        .users()
        .get_service_account(realm.context(), stored.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(account.username, "service-account-backend");
    let served = harness
        .get(
            &admin_path(&format!("/clients/{id}/service-account-user")),
            &admin,
        )
        .await;
    assert_eq!(served.status, StatusCode::OK);
    assert_eq!(served.body["username"], "service-account-backend");
    let public = harness
        .post(&admin_path("/clients"), &admin, public_client("spa"))
        .await;
    let none = harness
        .get(
            &admin_path(&format!(
                "/clients/{}/service-account-user",
                public.body["id"].as_str().unwrap()
            )),
            &admin,
        )
        .await;
    assert_eq!(none.status, StatusCode::NOT_FOUND);

    let updated = harness
        .put(
            &admin_path(&format!("/clients/{id}")),
            &admin,
            json!({
                "clientId": "backend",
                "name": "Backend",
                "authentication": {"method": "client_secret"},
                "oidc": {"grantTypes": ["client_credentials"]},
            }),
        )
        .await;
    assert_eq!(updated.status, StatusCode::OK);
    assert_eq!(updated.body["name"], "Backend");
    assert_eq!(updated.body.get("secret"), None);
}

#[tokio::test]
async fn clients_take_a_given_secret_on_creation_and_update() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let with_secret = |secret: &str| {
        json!({
            "clientId": "imported",
            "authentication": {"method": "client_secret", "secret": secret},
            "oidc": {"grantTypes": ["client_credentials"]},
        })
    };
    let stored_secret = |client: kc_model::Client| match client.authentication {
        ClientAuthentication::ClientSecret(secret) => secret,
        other => panic!("expected secret authentication, got {other:?}"),
    };
    let first = "f".repeat(MIN_PROVIDED_SECRET_CHARS);
    let created = harness
        .post(&admin_path("/clients"), &admin, with_secret(&first))
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    assert_eq!(created.body.get("secret"), None);
    assert_eq!(
        created.body["authentication"],
        json!({"method": "client_secret"})
    );
    let id = created.body["id"].as_str().unwrap().to_owned();
    let stored = stored_secret(stored_client(&harness, &id).await);
    assert!(verify_secret(&stored.current.hash, &first));

    let second = "s".repeat(MIN_PROVIDED_SECRET_CHARS);
    let updated = harness
        .put(
            &admin_path(&format!("/clients/{id}")),
            &admin,
            with_secret(&second),
        )
        .await;
    assert_eq!(updated.status, StatusCode::OK, "{}", updated.body);
    let stored = stored_secret(stored_client(&harness, &id).await);
    assert!(verify_secret(&stored.current.hash, &second));
    assert_eq!(stored.previous, None);

    let short = harness
        .post(&admin_path("/clients"), &admin, with_secret("short"))
        .await;
    assert_eq!(short.status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn secrets_rotate_with_an_optional_grace_period() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let created = harness
        .post(
            &admin_path("/clients"),
            &admin,
            confidential_client("backend"),
        )
        .await;
    let id = created.body["id"].as_str().unwrap().to_owned();
    let old = created.body["secret"].as_str().unwrap().to_owned();

    let rotated = harness
        .post(
            &admin_path(&format!("/clients/{id}/secret?gracePeriodSeconds=3600")),
            &admin,
            json!({}),
        )
        .await;
    assert_eq!(rotated.status, StatusCode::OK);
    let new = rotated.body["secret"].as_str().unwrap().to_owned();
    assert_ne!(new, old);
    assert!(rotated.body["previousSecretExpiresAt"].is_string());
    let stored = stored_client(&harness, &id).await;
    let ClientAuthentication::ClientSecret(secret) = &stored.authentication else {
        panic!("expected secret authentication");
    };
    assert!(verify_secret(&secret.current.hash, &new));
    assert!(verify_secret(&secret.previous.as_ref().unwrap().hash, &old));

    let immediate = harness
        .post(
            &admin_path(&format!("/clients/{id}/secret")),
            &admin,
            json!({}),
        )
        .await;
    assert_eq!(immediate.body["previousSecretExpiresAt"], Value::Null);
    let too_long = harness
        .post(
            &admin_path(&format!("/clients/{id}/secret?gracePeriodSeconds=99999999")),
            &admin,
            json!({}),
        )
        .await;
    assert_eq!(too_long.fields(), ["gracePeriodSeconds"]);

    let public = harness
        .post(&admin_path("/clients"), &admin, public_client("web"))
        .await;
    let public_id = public.body["id"].as_str().unwrap();
    let conflict = harness
        .post(
            &admin_path(&format!("/clients/{public_id}/secret")),
            &admin,
            json!({}),
        )
        .await;
    assert_eq!(conflict.status, StatusCode::CONFLICT);
}

#[tokio::test]
async fn invalid_clients_are_rejected_with_field_paths() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let path = admin_path("/clients");
    let bad_id = harness
        .post(&path, &admin, public_client("has space"))
        .await;
    assert_eq!(bad_id.status, StatusCode::BAD_REQUEST);
    assert_eq!(bad_id.fields(), ["clientId"]);

    let bad_uri = harness
        .post(
            &path,
            &admin,
            json!({"clientId": "web", "oidc": {"redirectUris": ["not a url"]}}),
        )
        .await;
    assert_eq!(bad_uri.fields(), ["oidc.redirectUris[0]"]);

    let public_service = harness
        .post(
            &path,
            &admin,
            json!({"clientId": "web", "oidc": {"grantTypes": ["client_credentials", "password"]}}),
        )
        .await;
    assert_eq!(public_service.fields(), ["oidc.grantTypes"]);

    let invariant = harness
        .post(
            &path,
            &admin,
            json!({"clientId": "web", "oidc": {"grantTypes": ["client_credentials"]}}),
        )
        .await;
    assert_eq!(invariant.fields(), ["oidc"]);

    harness.post(&path, &admin, public_client("web")).await;
    let duplicate = harness.post(&path, &admin, public_client("web")).await;
    assert_eq!(duplicate.status, StatusCode::CONFLICT);
    assert_eq!(duplicate.kind(), "conflict");

    let missing_scope = harness
        .post(
            &path,
            &admin,
            json!({
                "clientId": "other",
                "clientScopes": {ClientId::generate().to_string(): "default"},
                "oidc": {"grantTypes": []},
            }),
        )
        .await;
    assert_eq!(missing_scope.status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn clients_are_listed_in_pages() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    for name in ["app-a", "app-b", "app-c"] {
        harness
            .post(&admin_path("/clients"), &admin, public_client(name))
            .await;
    }
    let first = harness
        .get(&admin_path("/clients?clientId=app-&max=2"), &admin)
        .await;
    assert_eq!(first.status, StatusCode::OK);
    let ids: Vec<&str> = first.body["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["clientId"].as_str().unwrap())
        .collect();
    assert_eq!(ids, ["app-a", "app-b"]);
    assert_eq!(first.body["next"], 2);
    let last = harness
        .get(&admin_path("/clients?clientId=app-&first=2&max=2"), &admin)
        .await;
    assert_eq!(last.body["items"][0]["clientId"], "app-c");
    assert_eq!(last.body["next"], Value::Null);
    let oversized = harness
        .get(&admin_path("/clients?max=100000"), &admin)
        .await;
    assert_eq!(oversized.status, StatusCode::BAD_REQUEST);
    assert_eq!(oversized.fields(), ["max"]);
    let malformed = harness.get(&admin_path("/clients?max=many"), &admin).await;
    assert_eq!(malformed.status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn deleting_removes_the_client_but_not_the_management_client() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let created = harness
        .post(&admin_path("/clients"), &admin, public_client("web"))
        .await;
    let path = admin_path(&format!(
        "/clients/{}",
        created.body["id"].as_str().unwrap()
    ));
    assert_eq!(
        harness.delete(&path, &admin).await.status,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        harness.get(&path, &admin).await.status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        harness.delete(&path, &admin).await.status,
        StatusCode::NOT_FOUND
    );

    let listed = harness
        .get(
            &admin_path(&format!("/clients?clientId={}", management::CLIENT_ID)),
            &admin,
        )
        .await;
    let management_id = listed.body["items"][0]["id"].as_str().unwrap().to_owned();
    let management_path = admin_path(&format!("/clients/{management_id}"));
    assert_eq!(
        harness.delete(&management_path, &admin).await.status,
        StatusCode::CONFLICT
    );
    let renamed = harness
        .put(
            &management_path,
            &admin,
            json!({"clientId": "renamed", "oidc": {"grantTypes": []}}),
        )
        .await;
    assert_eq!(renamed.status, StatusCode::CONFLICT);
}

#[tokio::test]
async fn clients_of_other_realms_are_not_found() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let other = harness.add_realm(TENANT, "other").await;
    let tenant = harness.find_tenant(TENANT).await;
    let tx = harness.store.begin(tenant.context()).await.unwrap();
    let foreign = tx
        .clients()
        .create(
            kc_model::Client::new(
                ClientId::generate(),
                other.context(),
                "foreign".parse().unwrap(),
            )
            .with_oidc(kc_model::OidcSettings {
                grant_types: std::collections::BTreeSet::new(),
                ..kc_model::OidcSettings::default()
            }),
        )
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let response = harness
        .get(&admin_path(&format!("/clients/{}", foreign.id)), &admin)
        .await;
    assert_eq!(response.status, StatusCode::NOT_FOUND);
    let malformed = harness
        .get(&admin_path("/clients/not-a-uuid"), &admin)
        .await;
    assert_eq!(malformed.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn client_viewers_cannot_change_clients() {
    let harness = Harness::new().await;
    let viewer = harness
        .token(TENANT, REALM, &[management::role::VIEW_CLIENTS])
        .await;
    assert_eq!(
        harness.get(&admin_path("/clients"), &viewer).await.status,
        StatusCode::OK
    );
    assert_eq!(
        harness
            .post(&admin_path("/clients"), &viewer, public_client("web"))
            .await
            .status,
        StatusCode::FORBIDDEN
    );
}

#[tokio::test]
async fn client_scopes_are_managed_with_the_realm() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let created = harness
        .post(
            &admin_path("/client-scopes"),
            &admin,
            json!({"name": "api", "consent": {"display": "shown", "text": "Access the API"}}),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED);
    assert_eq!(created.body["consent"]["text"], "Access the API");
    assert_eq!(created.body["includeInTokenScope"], true);
    let path = admin_path(&format!(
        "/client-scopes/{}",
        created.body["id"].as_str().unwrap()
    ));
    let updated = harness
        .put(
            &path,
            &admin,
            json!({"name": "api", "consent": {"display": "hidden"}, "includeInTokenScope": false}),
        )
        .await;
    assert_eq!(updated.body["consent"], json!({"display": "hidden"}));

    let page = harness
        .get(&admin_path("/client-scopes?max=3"), &admin)
        .await;
    let names: Vec<&str> = page.body["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["acr", "address", "admin-api"]);
    assert_eq!(page.body["next"], 3);

    let bad_name = harness
        .post(
            &admin_path("/client-scopes"),
            &admin,
            json!({"name": "with space"}),
        )
        .await;
    assert_eq!(bad_name.fields(), ["name"]);
    assert_eq!(
        harness.delete(&path, &admin).await.status,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        harness.get(&path, &admin).await.status,
        StatusCode::NOT_FOUND
    );
    let client_manager = harness
        .token(TENANT, REALM, &[management::role::MANAGE_CLIENTS])
        .await;
    assert_eq!(
        harness
            .get(&admin_path("/client-scopes"), &client_manager)
            .await
            .status,
        StatusCode::FORBIDDEN
    );
}

const SERVICE_PROVIDER: &str = "https://sp.example/metadata";
const ACS: &str = "https://sp.example/acs";

/// The standard base64 DER of a fresh self-signed certificate for a key of `algorithm`.
fn certificate(algorithm: &'static rcgen::SignatureAlgorithm) -> String {
    let key = rcgen::KeyPair::generate_for(algorithm).unwrap();
    let issued = rcgen::CertificateParams::new(vec!["sp.example".to_owned()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    data_encoding::BASE64.encode(issued.der())
}

#[tokio::test]
async fn saml_clients_are_service_providers() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let rsa = certificate(&rcgen::PKCS_RSA_SHA256);
    let ec = certificate(&rcgen::PKCS_ECDSA_P256_SHA256);
    let saml = |extra: Value| {
        let mut client = json!({
            "clientId": SERVICE_PROVIDER,
            "saml": {
                "assertionConsumers": {"post": ACS},
                "nameId": {"policy": "forced", "format": "persistent"},
                "signed": "response_and_assertions",
                "requests": {"requirement": "required", "certificates": [ec]},
                "encryption": {"state": "enabled", "certificate": rsa},
                "idpInitiated": {"state": "enabled", "name": "portal", "relayState": "/home"},
            },
        });
        extra
            .as_object()
            .unwrap()
            .iter()
            .for_each(|(name, value)| client[name] = value.clone());
        client
    };
    let created = harness
        .post(&admin_path("/clients"), &admin, saml(json!({})))
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    assert!(created.body.get("oidc").is_none());
    assert_eq!(
        created.body["saml"]["encryption"],
        json!({"state": "enabled", "certificate": rsa, "method": "aes256_gcm"})
    );
    assert_eq!(created.body["saml"]["binding"], "post");
    let id = created.body["id"].as_str().unwrap().to_owned();
    let stored = stored_client(&harness, &id).await;
    assert!(
        stored
            .saml()
            .is_some_and(|settings| settings.assertion_consumers.post.is_some())
    );

    let mut renamed = created.body.clone();
    renamed["saml"]["nameId"] = json!({"policy": "requested", "default": "email_address"});
    renamed["name"] = json!("Portal");
    let updated = harness
        .put(&admin_path(&format!("/clients/{id}")), &admin, renamed)
        .await;
    assert_eq!(updated.status, StatusCode::OK, "{}", updated.body);
    assert_eq!(
        updated.body["saml"]["nameId"],
        json!({"policy": "requested", "default": "email_address"})
    );

    for (extra, field) in [
        (json!({"clientId": "both", "oidc": {}}), "saml"),
        (
            json!({"clientId": "no-consumer", "saml": {"assertionConsumers": {}}}),
            "saml",
        ),
        (
            json!({"clientId": "secret", "authentication": {"method": "client_secret"}}),
            "saml",
        ),
    ] {
        let refused = harness
            .post(&admin_path("/clients"), &admin, saml(extra.clone()))
            .await;
        assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{extra}");
        assert_eq!(refused.fields(), [field], "{extra}");
    }
    let mut broken = saml(json!({"clientId": "broken"}));
    broken["saml"]["requests"]["certificates"] = json!(["not a certificate"]);
    broken["saml"]["encryption"]["certificate"] = json!(ec);
    let refused = harness.post(&admin_path("/clients"), &admin, broken).await;
    assert_eq!(
        refused.fields(),
        [
            "saml.requests.certificates[0]",
            "saml.encryption.certificate"
        ]
    );
}

#[tokio::test]
async fn idp_initiated_names_belong_to_one_provider() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let provider = |client_id: &str, name: &str| {
        json!({
            "clientId": client_id,
            "saml": {
                "assertionConsumers": {"post": ACS},
                "idpInitiated": {"state": "enabled", "name": name},
            },
        })
    };
    let first = harness
        .post(
            &admin_path("/clients"),
            &admin,
            provider("https://first.example", "portal"),
        )
        .await;
    assert_eq!(first.status, StatusCode::CREATED, "{}", first.body);
    let second = harness
        .post(
            &admin_path("/clients"),
            &admin,
            provider("https://second.example", "portal"),
        )
        .await;
    assert_eq!(second.status, StatusCode::BAD_REQUEST, "{}", second.body);
    assert_eq!(second.fields(), ["saml.idpInitiated.name"]);
    let other = harness
        .post(
            &admin_path("/clients"),
            &admin,
            provider("https://second.example", "other"),
        )
        .await;
    assert_eq!(other.status, StatusCode::CREATED, "{}", other.body);
    let id = first.body["id"].as_str().unwrap();
    let kept = harness
        .put(
            &admin_path(&format!("/clients/{id}")),
            &admin,
            provider("https://first.example", "portal"),
        )
        .await;
    assert_eq!(kept.status, StatusCode::OK, "{}", kept.body);
}

/// The settings of `client` as resource server.
fn resource_server(client: &kc_model::Client) -> Option<ResourceServer> {
    match &client.protocol {
        ClientProtocol::OpenIdConnect(oidc) => oidc.authorization,
        ClientProtocol::Saml(_) => None,
    }
}

#[tokio::test]
async fn replacing_a_client_keeps_its_settings_as_resource_server() {
    let harness = Harness::new().await;
    let admin = harness.admin().await;
    let created = harness
        .post(&admin_path("/clients"), &admin, public_client("orders"))
        .await;
    let id = created.body["id"].as_str().unwrap().to_owned();
    let client = stored_client(&harness, &id).await;
    let serving = ResourceServer {
        enforcement: Enforcement::Permissive,
        ..ResourceServer::default()
    };
    let protocol = match client.protocol.clone() {
        ClientProtocol::OpenIdConnect(oidc) => {
            ClientProtocol::OpenIdConnect(Box::new(kc_model::OidcSettings {
                authorization: Some(serving),
                ..*oidc
            }))
        }
        saml @ ClientProtocol::Saml(_) => saml,
    };
    let tenant = harness.find_tenant(TENANT).await;
    let tx = harness.store.begin(tenant.context()).await.unwrap();
    tx.clients()
        .update(kc_model::Client { protocol, ..client })
        .await
        .unwrap();
    tx.commit().await.unwrap();

    let renamed = harness
        .put(
            &admin_path(&format!("/clients/{id}")),
            &admin,
            json!({"clientId": "orders", "name": "Orders",
                   "oidc": {"redirectUris": ["https://app.example.com/callback"]}}),
        )
        .await;
    assert_eq!(renamed.status, StatusCode::OK, "{}", renamed.body);
    assert_eq!(
        resource_server(&stored_client(&harness, &id).await),
        Some(serving)
    );
}
