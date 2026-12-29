#![cfg(feature = "keycloak-compat")]

mod admin_api_scope;
mod client_attributes;
mod impersonation;
mod paging;
mod password_policy;
mod paths;
mod protocol_mappers;
mod realm_settings;
mod scope_mappings;
mod transport;

use axum::Router;
use axum::body::Body;
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE, LOCATION};
use axum::http::{Method, Request, StatusCode};
use http_body_util::BodyExt;
use std::sync::Arc;

use kc_crypto::HashVerifiers;
use kc_media::MediaType;
use kc_model::{CredentialData, GrantType, ProvidedSecret, Realm, SecretHash, Tenant, Timestamp};
use kc_server::bootstrap::bootstrap;
use kc_server::config::{AdminClientConfig, BootstrapConfig, StorageConfig};
use kc_server::{AppState, ServerConfig, app, open_store};
use kc_storage::Store;
use serde_json::{Value, json};
use tower::ServiceExt;

const CLIENT: &str = "automation";
const SECRET: &str = "automation-secret-with-at-least-32-chars";
const REALM: &str = "/t/system/realms/master/protocol/openid-connect";
const KEYCLOAK: &str = "/t/system/admin/realms/master";
const NATIVE: &str = "/t/system/admin/v1/realms/master";

struct Server {
    app: Router,
    token: String,
    store: Arc<dyn Store>,
    tenant: Tenant,
    realm: Realm,
}

struct Answer {
    status: StatusCode,
    location: Option<String>,
    body: Value,
}

impl Server {
    async fn new() -> Self {
        let store = open_store(&StorageConfig::Memory, None).await.unwrap();
        let config = ServerConfig {
            bootstrap: BootstrapConfig {
                admin_client: Some(AdminClientConfig {
                    client_id: CLIENT.parse().unwrap(),
                    secret: ProvidedSecret::parse(SECRET).unwrap(),
                }),
                ..BootstrapConfig::default()
            },
            ..ServerConfig::default()
        };
        let (tenant, realm) = bootstrap(
            store.as_ref(),
            &config.tenancy.system_tenant,
            &config.bootstrap,
            Timestamp::now(),
        )
        .await
        .unwrap();
        let app = app(AppState::new(store.clone(), config));
        let token = Self::send_on(
            &app,
            Request::post(format!("{REALM}/token"))
                .header(CONTENT_TYPE, MediaType::FormUrlEncoded.as_str())
                .body(Body::from(format!(
                    "grant_type=client_credentials&client_id={CLIENT}&client_secret={SECRET}"
                )))
                .unwrap(),
        )
        .await
        .body["access_token"]
            .as_str()
            .unwrap()
            .to_owned();
        Self {
            app,
            token,
            store,
            tenant,
            realm,
        }
    }

    async fn client_credentials(&self, client_id: &str, secret: &str) -> Answer {
        Self::send_on(
            &self.app,
            Request::post(format!("{REALM}/token"))
                .header(CONTENT_TYPE, MediaType::FormUrlEncoded.as_str())
                .body(Body::from(format!(
                    "grant_type=client_credentials&client_id={client_id}&client_secret={secret}"
                )))
                .unwrap(),
        )
        .await
    }

    async fn stored_password(&self, user: &str) -> SecretHash {
        let tx = self.store.begin(self.tenant.context()).await.unwrap();
        let credentials = tx
            .credentials()
            .list_for_user(self.realm.context(), user.parse().unwrap())
            .await
            .unwrap();
        credentials
            .into_iter()
            .find_map(|credential| match credential.data {
                CredentialData::Password(hash) => Some(hash),
                _ => None,
            })
            .unwrap()
    }

    async fn send_on(app: &Router, request: Request<Body>) -> Answer {
        let response = app.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let location = response
            .headers()
            .get(LOCATION)
            .map(|value| value.to_str().unwrap().to_owned());
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        Answer {
            status,
            location,
            body: serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        }
    }

    async fn call(&self, method: Method, path: &str, body: Option<Value>) -> Answer {
        let request = Request::builder()
            .method(method)
            .uri(path)
            .header(AUTHORIZATION, format!("Bearer {}", self.token))
            .header(CONTENT_TYPE, MediaType::Json.as_str())
            .body(body.map_or_else(Body::empty, |body| Body::from(body.to_string())))
            .unwrap();
        Self::send_on(&self.app, request).await
    }
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "one user's lifecycle as a Keycloak client sees it"
)]
async fn keycloak_clients_manage_users_through_the_compatible_api() {
    let server = Server::new().await;
    let group = server
        .call(
            Method::POST,
            &format!("{NATIVE}/groups"),
            Some(json!({"name": "root"})),
        )
        .await;
    assert_eq!(group.status, StatusCode::CREATED, "{}", group.body);

    let created = server
        .call(
            Method::POST,
            &format!("{KEYCLOAK}/users"),
            Some(json!({
                "username": "jane",
                "email": "jane@example.com",
                "firstName": "Jane",
                "enabled": true,
                "requiredActions": [],
                "groups": ["/root"],
                "credentials": [{"type": "password", "value": "Correct-horse-1", "temporary": false}],
                "access": {"manage": true},
            })),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    let location = created.location.unwrap();
    assert!(
        location.starts_with(&format!("{KEYCLOAK}/users/")),
        "{location}"
    );
    let id = location.rsplit('/').next().unwrap().to_owned();
    let user = format!("{KEYCLOAK}/users/{id}");

    let found = server
        .call(
            Method::GET,
            &format!("{KEYCLOAK}/users?username=jane&exact=true&first=0&max=2147483647"),
            None,
        )
        .await;
    assert_eq!(found.status, StatusCode::OK);
    assert_eq!(found.body[0]["id"], id.as_str());
    assert_eq!(found.body[0]["firstName"], "Jane");
    assert!(found.body[0]["createdTimestamp"].is_i64());
    let counted = server
        .call(Method::GET, &format!("{KEYCLOAK}/users/count"), None)
        .await;
    assert!(counted.body.as_u64().unwrap() >= 1);

    let renamed = server
        .call(Method::PUT, &user, Some(json!({"lastName": "Doe"})))
        .await;
    assert_eq!(renamed.status, StatusCode::NO_CONTENT, "{}", renamed.body);
    let read = server.call(Method::GET, &user, None).await;
    assert_eq!(
        (&read.body["firstName"], &read.body["lastName"]),
        (&json!("Jane"), &json!("Doe"))
    );
    let cleared = server
        .call(Method::PUT, &user, Some(json!({"email": ""})))
        .await;
    assert_eq!(cleared.status, StatusCode::NO_CONTENT, "{}", cleared.body);
    assert_eq!(
        server
            .call(Method::GET, &user, None)
            .await
            .body
            .get("email"),
        None
    );

    let groups = server
        .call(Method::GET, &format!("{user}/groups"), None)
        .await;
    assert_eq!(
        groups.body,
        json!([{"id": group.body["id"], "name": "root", "path": "/root"}])
    );
    let credentials = server
        .call(Method::GET, &format!("{user}/credentials"), None)
        .await;
    assert_eq!(credentials.body[0]["type"], "password");

    server
        .call(
            Method::PUT,
            &format!("{NATIVE}/settings/password-policy"),
            Some(json!({"minLength": 12})),
        )
        .await;
    let weak = server
        .call(
            Method::PUT,
            &format!("{user}/reset-password"),
            Some(json!({"type": "password", "value": "short", "temporary": false})),
        )
        .await;
    assert_eq!(weak.status, StatusCode::BAD_REQUEST);
    assert_eq!(weak.body["error"], "invalidPasswordMinLengthMessage");

    let removed = server.call(Method::DELETE, &user, None).await;
    assert_eq!(removed.status, StatusCode::NO_CONTENT);
    let gone = server.call(Method::GET, &user, None).await;
    assert_eq!(gone.status, StatusCode::NOT_FOUND);
    assert!(gone.body["errorMessage"].is_string());
}

fn id_of(location: Option<String>) -> String {
    location.unwrap().rsplit('/').next().unwrap().to_owned()
}

fn names(listed: &Value) -> Vec<&str> {
    listed
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|item| item.get("name").or_else(|| item.get("username")))
        .filter_map(Value::as_str)
        .collect()
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "roles, mappings and groups as a Keycloak client uses them"
)]
async fn keycloak_clients_manage_roles_mappings_and_groups() {
    let server = Server::new().await;
    let client = server
        .call(
            Method::POST,
            &format!("{NATIVE}/clients"),
            Some(json!({"clientId": "app", "oidc": {"redirectUris": ["https://app.example/cb"]}})),
        )
        .await;
    assert_eq!(client.status, StatusCode::CREATED, "{}", client.body);
    let client = client.body["id"].as_str().unwrap().to_owned();
    let client_roles = format!("{KEYCLOAK}/clients/{client}/roles");

    let viewer = server
        .call(
            Method::POST,
            &client_roles,
            Some(json!({"name": "viewer", "attributes": {"kind": ["read"]}})),
        )
        .await;
    assert_eq!(viewer.status, StatusCode::CREATED, "{}", viewer.body);
    assert!(viewer.location.unwrap().ends_with("/roles/viewer"));
    let described = server
        .call(
            Method::PUT,
            &format!("{client_roles}/viewer"),
            Some(json!({"description": "Reads"})),
        )
        .await;
    assert_eq!(
        described.status,
        StatusCode::NO_CONTENT,
        "{}",
        described.body
    );
    let read = server
        .call(Method::GET, &format!("{client_roles}/viewer"), None)
        .await;
    assert_eq!(read.body["description"], "Reads");
    assert_eq!(read.body["attributes"], json!({"kind": ["read"]}));
    assert_eq!(read.body["clientRole"], true);

    let operator = server
        .call(
            Method::POST,
            &format!("{KEYCLOAK}/roles"),
            Some(json!({"name": "operator"})),
        )
        .await;
    assert_eq!(operator.status, StatusCode::CREATED, "{}", operator.body);
    let composed = server
        .call(
            Method::POST,
            &format!("{KEYCLOAK}/roles/operator/composites"),
            Some(json!([{"name": "viewer", "clientRole": true, "containerId": client}])),
        )
        .await;
    assert_eq!(composed.status, StatusCode::NO_CONTENT, "{}", composed.body);
    let of_client = server
        .call(
            Method::GET,
            &format!("{KEYCLOAK}/roles/operator/composites/clients/{client}"),
            None,
        )
        .await;
    assert_eq!(names(&of_client.body), ["viewer"]);
    let of_realm = server
        .call(
            Method::GET,
            &format!("{KEYCLOAK}/roles/operator/composites/realm"),
            None,
        )
        .await;
    assert_eq!(of_realm.body, json!([]));

    let bob = id_of(
        server
            .call(
                Method::POST,
                &format!("{KEYCLOAK}/users"),
                Some(json!({"username": "bob"})),
            )
            .await
            .location,
    );
    let mappings = format!("{KEYCLOAK}/users/{bob}/role-mappings");
    let granted = server
        .call(
            Method::POST,
            &format!("{mappings}/clients/{client}"),
            Some(json!([{"name": "viewer"}])),
        )
        .await;
    assert_eq!(granted.status, StatusCode::NO_CONTENT, "{}", granted.body);
    let all = server.call(Method::GET, &mappings, None).await;
    assert_eq!(all.body["clientMappings"]["app"]["id"], client.as_str());
    assert_eq!(
        names(&all.body["clientMappings"]["app"]["mappings"]),
        ["viewer"]
    );
    let holders = server
        .call(Method::GET, &format!("{client_roles}/viewer/users"), None)
        .await;
    assert_eq!(names(&holders.body), ["bob"]);

    let revoked = server
        .call(
            Method::DELETE,
            &format!("{mappings}/clients/{client}"),
            Some(json!([{"name": "viewer"}])),
        )
        .await;
    assert_eq!(revoked.status, StatusCode::NO_CONTENT, "{}", revoked.body);
    let realm_granted = server
        .call(
            Method::POST,
            &format!("{mappings}/realm"),
            Some(json!([{"name": "operator"}])),
        )
        .await;
    assert_eq!(realm_granted.status, StatusCode::NO_CONTENT);
    let direct = server
        .call(Method::GET, &format!("{mappings}/clients/{client}"), None)
        .await;
    assert_eq!(direct.body, json!([]));
    let effective = server
        .call(
            Method::GET,
            &format!("{mappings}/clients/{client}/composite"),
            None,
        )
        .await;
    assert_eq!(names(&effective.body), ["viewer"]);

    let root = id_of(
        server
            .call(
                Method::POST,
                &format!("{KEYCLOAK}/groups"),
                Some(json!({"name": "root"})),
            )
            .await
            .location,
    );
    let eu = id_of(
        server
            .call(
                Method::POST,
                &format!("{KEYCLOAK}/groups/{root}/children"),
                Some(json!({"name": "eu"})),
            )
            .await
            .location,
    );
    let by_path = server
        .call(
            Method::GET,
            &format!("{KEYCLOAK}/group-by-path/root/eu"),
            None,
        )
        .await;
    assert_eq!(
        (&by_path.body["id"], &by_path.body["path"]),
        (&json!(eu), &json!("/root/eu"))
    );
    let parent = server
        .call(Method::GET, &format!("{KEYCLOAK}/groups/{root}"), None)
        .await;
    assert_eq!(parent.body["subGroupCount"], 1);
    let joined = server
        .call(
            Method::PUT,
            &format!("{KEYCLOAK}/users/{bob}/groups/{eu}"),
            None,
        )
        .await;
    assert_eq!(joined.status, StatusCode::NO_CONTENT);
    let members = server
        .call(
            Method::GET,
            &format!("{KEYCLOAK}/groups/{eu}/members"),
            None,
        )
        .await;
    assert_eq!(names(&members.body), ["bob"]);
    let top = server
        .call(Method::GET, &format!("{KEYCLOAK}/groups"), None)
        .await;
    assert_eq!(names(&top.body), ["root"]);
}

const EXCHANGE: &str = "standard.token.exchange.enabled";
const EXCHANGED_REFRESH: &str = "standard.token.exchange.enableRefreshRequestedTokenType";
const SAME_SESSION: &str = "SAME_SESSION";

#[tokio::test]
async fn keycloak_clients_let_exchanges_issue_refresh_tokens() {
    let server = Server::new().await;
    let created = server
        .call(
            Method::POST,
            &format!("{KEYCLOAK}/clients"),
            Some(json!({
                "clientId": "exchanger",
                "publicClient": false,
                "attributes": {EXCHANGE: "true", EXCHANGED_REFRESH: SAME_SESSION},
            })),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    let read = server
        .call(
            Method::GET,
            &format!("{KEYCLOAK}/clients/{}", id_of(created.location)),
            None,
        )
        .await;
    assert_eq!(read.body["attributes"][EXCHANGE], "true");
    assert_eq!(read.body["attributes"][EXCHANGED_REFRESH], SAME_SESSION);
}

const DPOP_BOUND: &str = "dpop.bound.access.tokens";
const TRUE: &str = "true";
const DPOP_CLIENT: &str = "bound";

#[tokio::test]
async fn keycloak_clients_require_dpop_bound_tokens() {
    let server = Server::new().await;
    let created = server
        .call(
            Method::POST,
            &format!("{KEYCLOAK}/clients"),
            Some(json!({"clientId": DPOP_CLIENT, "attributes": {DPOP_BOUND: TRUE}})),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    let id = id_of(created.location);
    let read = server
        .call(Method::GET, &format!("{KEYCLOAK}/clients/{id}"), None)
        .await;
    assert_eq!(read.body["attributes"][DPOP_BOUND], TRUE);
    let native = server
        .call(Method::GET, &format!("{NATIVE}/clients/{id}"), None)
        .await;
    assert_eq!(native.body["oidc"]["requireDpop"], true);
}

const JWT_GRANT: &str = "oauth2.jwt.authorization.grant.enabled";
const JWT_GRANT_PROVIDERS: &str = "oauth2.jwt.authorization.grant.idp";
const ASSERTING_CLIENT: &str = "asserting";
const CORP_IDP: &str = "corp";
const PARTNER_IDP: &str = "partner";
/// Between the values of Keycloak's multivalued attributes.
const VALUE_SEPARATOR: &str = "##";

#[tokio::test]
async fn keycloak_clients_exchange_assertions_of_listed_providers() {
    let server = Server::new().await;
    let providers = [CORP_IDP, PARTNER_IDP].join(VALUE_SEPARATOR);
    let created = server
        .call(
            Method::POST,
            &format!("{KEYCLOAK}/clients"),
            Some(json!({
                "clientId": ASSERTING_CLIENT,
                "publicClient": false,
                "attributes": {JWT_GRANT: TRUE, JWT_GRANT_PROVIDERS: providers},
            })),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    let id = id_of(created.location);
    let read = server
        .call(Method::GET, &format!("{KEYCLOAK}/clients/{id}"), None)
        .await;
    assert_eq!(read.body["attributes"][JWT_GRANT], TRUE);
    assert_eq!(read.body["attributes"][JWT_GRANT_PROVIDERS], providers);
    let native = server
        .call(Method::GET, &format!("{NATIVE}/clients/{id}"), None)
        .await;
    assert_eq!(
        native.body["oidc"]["assertionProviders"],
        json!([CORP_IDP, PARTNER_IDP])
    );
    assert!(
        native.body["oidc"]["grantTypes"]
            .as_array()
            .unwrap()
            .contains(&json!(GrantType::JwtBearer.as_str()))
    );
}

#[tokio::test]
async fn keycloak_clients_manage_clients_and_read_admin_events() {
    let server = Server::new().await;
    let events = server
        .call(
            Method::PUT,
            &format!("{NATIVE}/settings/events"),
            Some(json!({"adminEvents": {"includeRepresentation": false}})),
        )
        .await;
    assert_eq!(events.status, StatusCode::OK, "{}", events.body);

    let created = server
        .call(
            Method::POST,
            &format!("{KEYCLOAK}/clients"),
            Some(json!({
                "clientId": "svc",
                "publicClient": false,
                "serviceAccountsEnabled": true,
                "standardFlowEnabled": false,
                "directAccessGrantsEnabled": false,
                "fullScopeAllowed": true,
                "defaultClientScopes": ["profile"],
                "attributes": {"access.token.lifespan": "600"},
            })),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    let id = id_of(created.location);

    let found = server
        .call(
            Method::GET,
            &format!("{KEYCLOAK}/clients?clientId=svc"),
            None,
        )
        .await;
    let svc = &found.body[0];
    assert_eq!(svc["id"], id.as_str());
    assert_eq!(
        (
            &svc["publicClient"],
            &svc["serviceAccountsEnabled"],
            &svc["standardFlowEnabled"]
        ),
        (&json!(false), &json!(true), &json!(false))
    );
    assert_eq!(svc["attributes"]["access.token.lifespan"], "600");
    assert_eq!(svc["defaultClientScopes"], json!(["profile"]));

    let client = format!("{KEYCLOAK}/clients/{id}");
    let updated = server
        .call(
            Method::PUT,
            &client,
            Some(json!({"standardFlowEnabled": true, "redirectUris": ["https://svc.example/cb"]})),
        )
        .await;
    assert_eq!(updated.status, StatusCode::NO_CONTENT, "{}", updated.body);
    let read = server.call(Method::GET, &client, None).await;
    assert_eq!(read.body["standardFlowEnabled"], true);
    assert_eq!(read.body["serviceAccountsEnabled"], true);
    assert_eq!(read.body["redirectUris"], json!(["https://svc.example/cb"]));

    let account = server
        .call(Method::GET, &format!("{client}/service-account-user"), None)
        .await;
    assert_eq!(account.body["username"], "service-account-svc");

    let hidden = server
        .call(Method::GET, &format!("{client}/client-secret"), None)
        .await;
    assert_eq!(hidden.status, StatusCode::NOT_IMPLEMENTED);
    let regenerated = server
        .call(Method::POST, &format!("{client}/client-secret"), None)
        .await;
    assert_eq!(regenerated.body["type"], "secret");
    let secret = regenerated.body["value"].as_str().unwrap().to_owned();
    let token = Server::send_on(
        &server.app,
        Request::post(format!("{REALM}/token"))
            .header(CONTENT_TYPE, MediaType::FormUrlEncoded.as_str())
            .body(Body::from(format!(
                "grant_type=client_credentials&client_id=svc&client_secret={secret}"
            )))
            .unwrap(),
    )
    .await;
    assert_eq!(token.status, StatusCode::OK, "{}", token.body);

    let realm = server.call(Method::GET, KEYCLOAK, None).await;
    assert_eq!(realm.body["realm"], "master");
    let audit = server
        .call(
            Method::GET,
            &format!("{KEYCLOAK}/admin-events?operationTypes=UPDATE&resourceTypes=CLIENT"),
            None,
        )
        .await;
    assert_eq!(audit.status, StatusCode::OK, "{}", audit.body);
    let entry = &audit.body[0];
    assert_eq!(
        (&entry["operationType"], &entry["resourceType"]),
        (&json!("UPDATE"), &json!("CLIENT"))
    );
    assert_eq!(entry["resourcePath"], format!("clients/{id}"));
    assert!(entry["time"].as_i64().unwrap() > 0);
}

#[tokio::test]
async fn keycloak_clients_configure_the_user_profile() {
    let server = Server::new().await;
    let path = format!("{KEYCLOAK}/users/profile");
    let config = server.call(Method::GET, &path, None).await;
    assert_eq!(config.status, StatusCode::OK, "{}", config.body);
    let username = &config.body["attributes"][0];
    assert_eq!(username["name"], "username");
    assert!(username["validations"]["length"]["min"].is_number());
    assert!(username["validations"]["username-prohibited-characters"].is_object());
    assert_eq!(config.body.get("unmanagedAttributePolicy"), None);

    let attributes: Vec<Value> = config.body["attributes"]
        .as_array()
        .unwrap()
        .iter()
        .cloned()
        .chain([json!({
            "name": "phoneNumber",
            "displayName": "Phone",
            "validations": {"pattern": {"pattern": "^[0-9+ ]+$", "error-message": "phone"}, "length": {"max": "20"}},
            "annotations": {
                "inputType": "html5-tel",
                "inputTypePlaceholder": "+48 600 000 000",
                "inputHelperTextAfter": "${phoneHelp}",
                "themeHint": "compact",
            },
            "permissions": {"view": ["admin", "user"], "edit": ["admin"]},
        })])
        .collect();
    let replaced = server
        .call(
            Method::PUT,
            &path,
            Some(json!({
                "attributes": attributes,
                "groups": config.body["groups"],
                "unmanagedAttributePolicy": "ADMIN_EDIT",
            })),
        )
        .await;
    assert_eq!(replaced.status, StatusCode::OK, "{}", replaced.body);
    assert_eq!(replaced.body["unmanagedAttributePolicy"], "ADMIN_EDIT");
    let phone = replaced.body["attributes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|attribute| attribute["name"] == "phoneNumber")
        .unwrap();
    assert_eq!(phone["validations"]["pattern"]["error-message"], "phone");
    assert_eq!(phone["validations"]["length"]["max"], 20);
    assert_eq!(
        phone["annotations"],
        json!({
            "inputType": "html5-tel",
            "inputTypePlaceholder": "+48 600 000 000",
            "inputHelperTextAfter": "${phoneHelp}",
            "themeHint": "compact",
        }),
        "input annotations round-trip through the native input hints"
    );
    let native = server
        .call(
            Method::GET,
            &format!("{NATIVE}/settings/user-profile"),
            None,
        )
        .await;
    let native_phone = native.body["attributes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|attribute| attribute["name"] == "phoneNumber")
        .unwrap();
    assert_eq!(native_phone["input"]["kind"], "tel");
    assert_eq!(native_phone["annotations"], json!({"themeHint": "compact"}));

    let user = id_of(
        server
            .call(
                Method::POST,
                &format!("{KEYCLOAK}/users"),
                Some(json!({"username": "jane", "attributes": {"phoneNumber": ["+48 1"]}})),
            )
            .await
            .location,
    );
    let read = server
        .call(
            Method::GET,
            &format!("{KEYCLOAK}/users/{user}?userProfileMetadata=true"),
            None,
        )
        .await;
    let metadata = read.body["userProfileMetadata"]["attributes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|attribute| attribute["name"] == "phoneNumber")
        .unwrap();
    assert_eq!(metadata["readOnly"], false);
    assert_eq!(read.body["attributes"]["phoneNumber"], json!(["+48 1"]));
}

#[tokio::test]
async fn keycloak_exports_move_in_with_their_secrets_and_password_hashes() {
    let server = Server::new().await;
    let secret = "a-keycloak-client-secret-of-40-characters";
    let client = server
        .call(
            Method::POST,
            &format!("{KEYCLOAK}/clients"),
            Some(json!({
                "clientId": "moved",
                "publicClient": false,
                "secret": secret,
                "serviceAccountsEnabled": true,
                "standardFlowEnabled": false,
            })),
        )
        .await;
    assert_eq!(client.status, StatusCode::CREATED, "{}", client.body);
    let token = server.client_credentials("moved", secret).await;
    assert_eq!(token.status, StatusCode::OK, "{}", token.body);
    let id = client
        .location
        .unwrap()
        .rsplit('/')
        .next()
        .unwrap()
        .to_owned();
    let read = server
        .call(Method::GET, &format!("{KEYCLOAK}/clients/{id}"), None)
        .await;
    assert_eq!(read.body.get("secret"), None);
    let short = server
        .call(
            Method::POST,
            &format!("{KEYCLOAK}/clients"),
            Some(json!({"clientId": "short", "publicClient": false, "secret": "short"})),
        )
        .await;
    assert_eq!(short.status, StatusCode::BAD_REQUEST);

    let pbkdf2 = json!({
        "type": "password",
        "secretData": json!({
            "value": "DjBpxqMC4ZP7orLp1w4mtxMnr4DjXCdhKt7BwSr1ncMlI4YqJMpzOWaLkgkX+ht8ONv4DZ5Wmog5VnKVmD9eHA==",
            "salt": "a2V5Y2xvYWstc2FsdC0xNg==",
            "additionalParameters": {},
        })
        .to_string(),
        "credentialData": json!({
            "hashIterations": 27500,
            "algorithm": "pbkdf2-sha256",
            "additionalParameters": {},
        })
        .to_string(),
    });
    let created = server
        .call(
            Method::POST,
            &format!("{KEYCLOAK}/users"),
            Some(json!({"username": "moved", "enabled": true, "credentials": [pbkdf2]})),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    let user = created
        .location
        .unwrap()
        .rsplit('/')
        .next()
        .unwrap()
        .to_owned();
    let hash = server.stored_password(&user).await;
    assert!(HashVerifiers::built_in().verify(&hash, "Imported-horse-1"));
    assert!(!HashVerifiers::built_in().verify(&hash, "Imported-horse-2"));

    let sha1 = json!({
        "type": "password",
        "secretData": json!({"value": "AAAA", "salt": "AAAA"}).to_string(),
        "credentialData": json!({"hashIterations": 1, "algorithm": "pbkdf2"}).to_string(),
    });
    let refused = server
        .call(
            Method::POST,
            &format!("{KEYCLOAK}/users"),
            Some(json!({"username": "legacy", "credentials": [sha1]})),
        )
        .await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST);
    let missing = server
        .call(
            Method::GET,
            &format!("{KEYCLOAK}/users?username=legacy"),
            None,
        )
        .await;
    assert_eq!(missing.body, json!([]));
}

/// A trimmed realm export of Keycloak 26 with its built-in clients, roles and scopes.
fn keycloak_export(realm: &str, client_secret: &str) -> Value {
    json!({
        "realm": realm,
        "displayName": "Imported",
        "enabled": true,
        "sslRequired": "external",
        "clientScopes": [
            {"name": "email", "protocol": "openid-connect", "attributes": {"include.in.token.scope": "true"}},
            {"name": "orders", "description": "Order access", "protocol": "openid-connect",
             "attributes": {"display.on.consent.screen": "true", "consent.screen.text": "Your orders"},
             "protocolMappers": [{"name": "audience", "protocolMapper": "oidc-audience-mapper",
                                  "config": {"included.custom.audience": "https://orders.example",
                                             "access.token.claim": "true"}}]},
            {"name": "role_list", "protocol": "saml", "attributes": {}},
            {"name": "act-for:user", "protocol": "openid-connect",
             "attributes": {"is.parameterized.scope": "true", "parameterized.scope.type": "user-delegation"}},
        ],
        "roles": {
            "realm": [
                {"name": "offline_access", "composite": false},
                {"name": "uma_authorization", "composite": false},
                {"name": format!("default-roles-{realm}"), "composite": true, "composites": {
                    "realm": ["offline_access", "uma_authorization"],
                    "client": {"account": ["view-profile", "manage-account"]},
                }},
                {"name": "operator", "description": "Operates", "attributes": {"tier": ["2"]}},
                {"name": "admin", "composite": true, "composites": {
                    "realm": ["operator"],
                    "client": {"backend": ["reader"]},
                }},
            ],
            "client": {
                "backend": [{"name": "reader"}, {"name": "writer"}],
                "account": [{"name": "view-profile"}, {"name": "manage-account"}],
                "realm-management": [{"name": "realm-admin", "composite": true,
                    "composites": {"client": {"realm-management": ["view-users"]}}}],
            },
        },
        "clients": [
            {"clientId": "backend", "publicClient": false, "secret": client_secret,
             "serviceAccountsEnabled": true, "standardFlowEnabled": false,
             "defaultClientScopes": ["orders"], "protocol": "openid-connect"},
            {"clientId": "web", "publicClient": true, "redirectUris": ["https://app.example.com/cb"]},
            {"clientId": "account", "publicClient": true},
            {"clientId": "broker", "publicClient": false},
            {"clientId": "realm-management", "bearerOnly": true, "publicClient": false},
            {"clientId": "admin-cli", "publicClient": true},
            {"clientId": "security-admin-console", "publicClient": true},
        ],
        "groups": [{
            "name": "staff",
            "path": "/staff",
            "attributes": {"site": ["krk"]},
            "realmRoles": ["operator"],
            "clientRoles": {"backend": ["reader"]},
            "subGroups": [{"name": "leads", "path": "/staff/leads", "realmRoles": ["admin"]}],
        }],
        "users": [
            {"username": "alice", "email": "alice@example.com", "enabled": true,
             "credentials": [{"type": "password", "value": "Alice-horse-1"}],
             "groups": ["/staff/leads"],
             "realmRoles": [format!("default-roles-{realm}")],
             "clientRoles": {"backend": ["writer"], "account": ["manage-account"]}},
            {"username": "service-account-backend", "serviceAccountClientId": "backend",
             "realmRoles": ["operator"], "clientRoles": {"realm-management": ["view-users"]}},
        ],
    })
}

fn role_names(roles: &Value) -> Vec<&str> {
    let mut names: Vec<&str> = roles
        .as_array()
        .unwrap()
        .iter()
        .map(|role| role["name"].as_str().unwrap())
        .collect();
    names.sort_unstable();
    names
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "one realm export moved in and checked as a Keycloak client sees it"
)]
async fn keycloak_realm_exports_are_imported() {
    let server = Server::new().await;
    let realms = "/t/system/admin/realms";
    let imported = format!("{realms}/imported");
    let secret = "backend-secret-from-keycloak-with-40-chars";

    let created = server
        .call(
            Method::POST,
            realms,
            Some(keycloak_export("imported", secret)),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    assert_eq!(created.location.as_deref(), Some(imported.as_str()));
    let listed = server.call(Method::GET, realms, None).await;
    assert!(
        listed
            .body
            .as_array()
            .unwrap()
            .iter()
            .any(|realm| realm["realm"] == "imported"),
        "{}",
        listed.body
    );

    let token = Server::send_on(
        &server.app,
        Request::post("/t/system/realms/imported/protocol/openid-connect/token")
            .header(CONTENT_TYPE, MediaType::FormUrlEncoded.as_str())
            .body(Body::from(format!(
                "grant_type=client_credentials&client_id=backend&client_secret={secret}"
            )))
            .unwrap(),
    )
    .await;
    assert_eq!(token.status, StatusCode::OK, "{}", token.body);

    let clients = server
        .call(Method::GET, &format!("{imported}/clients"), None)
        .await;
    let client_ids: Vec<&str> = clients
        .body
        .as_array()
        .unwrap()
        .iter()
        .map(|client| client["clientId"].as_str().unwrap())
        .collect();
    assert!(client_ids.contains(&"web"), "{client_ids:?}");
    for skipped in ["broker", "security-admin-console"] {
        assert!(!client_ids.contains(&skipped), "{client_ids:?}");
    }
    let backend = clients
        .body
        .as_array()
        .unwrap()
        .iter()
        .find(|client| client["clientId"] == "backend")
        .unwrap();
    assert!(
        backend["defaultClientScopes"]
            .as_array()
            .unwrap()
            .contains(&json!("orders"))
    );
    let backend_id = backend["id"].as_str().unwrap();
    let scopes = server
        .call(
            Method::GET,
            "/t/system/admin/v1/realms/imported/client-scopes",
            None,
        )
        .await;
    let delegation = scopes.body["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|scope| scope["name"] == "act-for:user")
        .unwrap_or_else(|| panic!("{}", scopes.body));
    assert_eq!(delegation["parameter"], "user_delegation");

    let admin = server
        .call(
            Method::GET,
            &format!("{imported}/roles/admin/composites"),
            None,
        )
        .await;
    assert_eq!(role_names(&admin.body), ["operator", "reader"]);
    let operator = server
        .call(Method::GET, &format!("{imported}/roles/operator"), None)
        .await;
    assert_eq!(operator.body["attributes"], json!({"tier": ["2"]}));

    let staff = server
        .call(
            Method::GET,
            &format!("{imported}/group-by-path/staff"),
            None,
        )
        .await;
    assert_eq!(staff.body["attributes"], json!({"site": ["krk"]}));
    let leads = server
        .call(
            Method::GET,
            &format!("{imported}/group-by-path/staff/leads"),
            None,
        )
        .await;
    assert_eq!(leads.status, StatusCode::OK, "{}", leads.body);

    let alice = server
        .call(
            Method::GET,
            &format!("{imported}/users?username=alice&exact=true"),
            None,
        )
        .await;
    let alice_id = alice.body[0]["id"].as_str().unwrap().to_owned();
    let mappings = server
        .call(
            Method::GET,
            &format!("{imported}/users/{alice_id}/role-mappings"),
            None,
        )
        .await;
    assert_eq!(
        role_names(&mappings.body["realmMappings"]),
        ["default-roles-imported"]
    );
    assert_eq!(
        role_names(&mappings.body["clientMappings"]["backend"]["mappings"]),
        ["writer"]
    );
    let groups = server
        .call(
            Method::GET,
            &format!("{imported}/users/{alice_id}/groups"),
            None,
        )
        .await;
    assert_eq!(groups.body[0]["path"], "/staff/leads");
    let credentials = server
        .call(
            Method::GET,
            &format!("{imported}/users/{alice_id}/credentials"),
            None,
        )
        .await;
    assert_eq!(credentials.body[0]["type"], "password");

    let account = server
        .call(
            Method::GET,
            &format!("{imported}/clients/{backend_id}/service-account-user"),
            None,
        )
        .await;
    let account_id = account.body["id"].as_str().unwrap();
    let account_mappings = server
        .call(
            Method::GET,
            &format!("{imported}/users/{account_id}/role-mappings"),
            None,
        )
        .await;
    assert!(
        role_names(&account_mappings.body["realmMappings"]).contains(&"operator"),
        "{}",
        account_mappings.body
    );
    assert_eq!(
        role_names(&account_mappings.body["clientMappings"]["realm-management"]["mappings"]),
        ["view-users"]
    );

    let removed = server.call(Method::DELETE, &imported, None).await;
    assert_eq!(removed.status, StatusCode::NO_CONTENT, "{}", removed.body);
    let gone = server.call(Method::GET, &imported, None).await;
    assert_eq!(gone.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn failed_realm_imports_leave_no_realm_behind() {
    let server = Server::new().await;
    let realms = "/t/system/admin/realms";
    let broken = json!({
        "realm": "broken",
        "roles": {"realm": [{"name": "admin", "composite": true,
            "composites": {"client": {"missing": ["reader"]}}}]},
    });
    let refused = server.call(Method::POST, realms, Some(broken)).await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{}", refused.body);
    let gone = server
        .call(Method::GET, &format!("{realms}/broken"), None)
        .await;
    assert_eq!(gone.status, StatusCode::NOT_FOUND, "{}", gone.body);
    let again = server
        .call(Method::POST, realms, Some(json!({"realm": "broken"})))
        .await;
    assert_eq!(again.status, StatusCode::CREATED, "{}", again.body);
}

const REQUEST_OBJECT_REQUIRED: &str = "request.object.required";
const REQUEST_OR_REQUEST_URI: &str = "request or request_uri";
const REQUEST_OBJECT_ALGORITHM: &str = "request.object.signature.alg";
const PS256: &str = "PS256";
const SIGNING_CLIENT: &str = "signing";
const AUTHORIZATION_RESPONSE_ALGORITHM: &str = "authorization.signed.response.alg";
const ES256: &str = "ES256";

#[tokio::test]
async fn keycloak_clients_require_signed_request_objects() {
    let server = Server::new().await;
    let created = server
        .call(
            Method::POST,
            &format!("{KEYCLOAK}/clients"),
            Some(json!({
                "clientId": SIGNING_CLIENT,
                "attributes": {
                    REQUEST_OBJECT_REQUIRED: REQUEST_OR_REQUEST_URI,
                    REQUEST_OBJECT_ALGORITHM: PS256,
                    AUTHORIZATION_RESPONSE_ALGORITHM: ES256,
                },
            })),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    let id = id_of(created.location);
    let read = server
        .call(Method::GET, &format!("{KEYCLOAK}/clients/{id}"), None)
        .await;
    assert_eq!(
        read.body["attributes"][REQUEST_OBJECT_REQUIRED],
        REQUEST_OR_REQUEST_URI
    );
    assert_eq!(read.body["attributes"][REQUEST_OBJECT_ALGORITHM], PS256);
    assert_eq!(
        read.body["attributes"][AUTHORIZATION_RESPONSE_ALGORITHM],
        ES256
    );
    let native = server
        .call(Method::GET, &format!("{NATIVE}/clients/{id}"), None)
        .await;
    assert_eq!(
        native.body["oidc"]["requestObjects"],
        json!({"required": true, "signingAlgorithm": PS256})
    );
    assert_eq!(native.body["oidc"]["authorizationResponseAlgorithm"], ES256);
}

const CIBA_GRANT: &str = "oidc.ciba.grant.enabled";
const CIBA_DELIVERY_MODE: &str = "ciba.backchannel.token.delivery.mode";
const CIBA_NOTIFICATION_ENDPOINT: &str = "ciba.backchannel.client.notification.endpoint";
const PING: &str = "ping";
const NOTIFICATION_ENDPOINT: &str = "https://bank.example/ciba/notify";
const CIBA_CLIENT: &str = "bank";

#[tokio::test]
async fn keycloak_clients_choose_the_ciba_ping_mode() {
    let server = Server::new().await;
    let created = server
        .call(
            Method::POST,
            &format!("{KEYCLOAK}/clients"),
            Some(json!({
                "clientId": CIBA_CLIENT,
                "publicClient": false,
                "attributes": {
                    CIBA_GRANT: TRUE,
                    CIBA_DELIVERY_MODE: PING,
                    CIBA_NOTIFICATION_ENDPOINT: NOTIFICATION_ENDPOINT,
                },
            })),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    let id = id_of(created.location);
    let read = server
        .call(Method::GET, &format!("{KEYCLOAK}/clients/{id}"), None)
        .await;
    assert_eq!(read.body["attributes"][CIBA_GRANT], TRUE);
    assert_eq!(read.body["attributes"][CIBA_DELIVERY_MODE], PING);
    assert_eq!(
        read.body["attributes"][CIBA_NOTIFICATION_ENDPOINT],
        NOTIFICATION_ENDPOINT
    );
    let native = server
        .call(Method::GET, &format!("{NATIVE}/clients/{id}"), None)
        .await;
    assert_eq!(
        native.body["oidc"]["ciba"],
        json!({"deliveryMode": PING, "notificationEndpoint": NOTIFICATION_ENDPOINT})
    );
    assert!(
        native.body["oidc"]["grantTypes"]
            .as_array()
            .unwrap()
            .contains(&json!("urn:openid:params:grant-type:ciba"))
    );

    let endpointless = server
        .call(
            Method::POST,
            &format!("{KEYCLOAK}/clients"),
            Some(json!({
                "clientId": "endpointless",
                "publicClient": false,
                "attributes": {CIBA_DELIVERY_MODE: PING, CIBA_NOTIFICATION_ENDPOINT: ""},
            })),
        )
        .await;
    assert_eq!(
        endpointless.status,
        StatusCode::BAD_REQUEST,
        "{}",
        endpointless.body
    );
}

const SAML_PROVIDER: &str = "https://sp.example/metadata";

#[tokio::test]
async fn saml_clients_are_shown_but_not_written_through_the_profile() {
    let server = Server::new().await;
    let refused = server
        .call(
            Method::POST,
            &format!("{KEYCLOAK}/clients"),
            Some(json!({"clientId": SAML_PROVIDER, "protocol": "saml"})),
        )
        .await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{}", refused.body);

    let created = server
        .call(
            Method::POST,
            &format!("{NATIVE}/clients"),
            Some(json!({
                "clientId": SAML_PROVIDER,
                "saml": {"assertionConsumers": {"post": "https://sp.example/acs"}},
            })),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    let id = created.body["id"].as_str().unwrap();
    let read = server
        .call(Method::GET, &format!("{KEYCLOAK}/clients/{id}"), None)
        .await;
    assert_eq!(read.body["protocol"], "saml");
    assert_eq!(read.body["clientId"], SAML_PROVIDER);
    assert!(read.body.get("attributes").is_none());
}
