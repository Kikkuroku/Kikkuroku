use axum::http::{Method, StatusCode};
use serde_json::{Value, json};

use super::{NAME, REALM, Server, enabled, realm_path, server};

const LABEL: &str = "tier";

fn custom(config: &Value) -> Value {
    json!({"type": "custom", "provider": NAME, "config": config})
}

async fn created(admin: &Server, suffix: &str, body: &Value) -> String {
    let (status, created) = admin.json(Method::POST, &realm_path(suffix), body).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    created["id"].as_str().unwrap().to_owned()
}

/// The fields writing a client's protocol mapper, an identity provider mapper and the user
/// profile naming the installation with `config` are refused at.
async fn written(admin: &Server, label: &str, config: &Value) -> [Vec<Value>; 3] {
    let client = created(
        admin,
        "clients",
        &json!({"oidc": {"redirectUris": ["https://app.example.com/cb"]},
                "clientId": label}),
    )
    .await;
    let provider = created(
        admin,
        "identity-providers",
        &json!({"alias": label,
                "config": {"type": "oidc", "issuer": "https://idp.example.com",
                           "clientId": "keycloak-rs",
                           "clientAuthentication": {"method": "private_key_jwt",
                                                    "algorithm": "RS256"}}}),
    )
    .await;
    let mapper = admin
        .json(
            Method::PUT,
            &realm_path(&format!("clients/{client}/protocol-mappers/{LABEL}")),
            &json!({"mapping": custom(config)}),
        )
        .await;
    let idp_mapper = admin
        .json(
            Method::POST,
            &realm_path(&format!("identity-providers/{provider}/mappers")),
            &json!({"name": LABEL, "mapping": custom(config)}),
        )
        .await;
    let profile = admin
        .json(
            Method::PUT,
            &realm_path("settings/user-profile"),
            &json!({"attributes": [
                {"name": "username"},
                {"name": "email"},
                {"name": "nickname",
                 "validations": [{"type": "custom", "validator": NAME, "config": config}]},
            ]}),
        )
        .await;
    [mapper, idp_mapper, profile].map(|(status, body)| {
        if status.is_success() {
            Vec::new()
        } else {
            assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
            body["errors"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|error| error["field"].clone())
                .collect()
        }
    })
}

#[tokio::test]
async fn settings_of_each_use_of_a_realm_s_component_are_checked_when_written() {
    let admin = server(enabled).await;
    admin.install(&json!({"prefix": "acme-"})).await;
    let accepted: [Vec<Value>; 3] = Default::default();

    let good = written(
        &admin,
        "good",
        &json!({"behaviour": "claim", "claim": "tier"}),
    )
    .await;
    assert_eq!(good, accepted);
    let refused = [
        vec![json!("mapping.config")],
        vec![json!("mapping.config")],
        vec![json!("attributes[2].validations[0].config")],
    ];
    let unknown_behaviour = written(&admin, "teleport", &json!({"behaviour": "teleport"})).await;
    assert_eq!(unknown_behaviour, refused);
    let unknown_setting = written(&admin, "colour", &json!({"colour": "red"})).await;
    assert_eq!(unknown_setting, refused);
}

/// The fields importing into the realm a client whose protocol mapper names the installation
/// with `config` is refused at; a dry run.
async fn imported(admin: &Server, config: &Value) -> (StatusCode, Vec<Value>) {
    let document = json!({"version": 1, "realm": {"name": REALM},
                          "clients": [{"clientId": "imported",
                                       "oidc": {"redirectUris": ["https://app.example.com/cb"]},
                                       "protocolMappers": {LABEL: {"mapping": custom(config)}}}]});
    let (status, body) = admin
        .json(Method::POST, &realm_path("imports?dryRun=true"), &document)
        .await;
    let fields = body["errors"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|error| error["field"].clone())
        .collect();
    (status, fields)
}

#[tokio::test]
async fn settings_of_each_use_of_a_realm_s_component_are_checked_when_imported() {
    let admin = server(enabled).await;
    admin.install(&json!({"prefix": "acme-"})).await;

    let good = imported(&admin, &json!({"behaviour": "claim", "claim": "tier"})).await;
    assert_eq!(good, (StatusCode::OK, Vec::new()));
    let refused = imported(&admin, &json!({"behaviour": "teleport"})).await;
    assert_eq!(
        refused,
        (
            StatusCode::BAD_REQUEST,
            vec![json!("clients[0].protocolMappers.tier.mapping.config")]
        )
    );
}
