use axum::http::{Method, StatusCode};
use kc_crypto::fingerprint;
use kc_media::MediaType;
use kc_server::config::{ComponentsConfig, RealmComponentsConfig};
use serde_json::json;

use super::{EXTENSIONS, MODULES, NAME, enabled, extension, fixture, installation, module, server};

const API_KEY: &str = "an api key of acme";
const AUDIT: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../kc-wasm/tests/fixtures/examples/admin_audit.wasm"
);

#[tokio::test]
async fn a_realm_installs_an_uploaded_component() {
    let server = server(enabled).await;
    let bytes = fixture().await;
    let hash = fingerprint(&bytes);

    let (status, uploaded) = server.upload(bytes.clone()).await;

    assert_eq!(status, StatusCode::CREATED, "{uploaded}");
    assert_eq!(uploaded["hash"], hash);
    assert_eq!(uploaded["size"], bytes.len());
    assert_eq!(uploaded["name"], "test-mapper");
    assert_eq!(uploaded["version"], "0.1.0");
    assert_eq!(
        uploaded["points"],
        json!([
            "protocol-mapper",
            "idp-mapper",
            "profile-validator",
            "event-sink",
            "route"
        ])
    );
    assert_eq!(uploaded["hosts"], json!(["127.0.0.1", "*.example.com"]));
    assert_eq!(uploaded["secretSettings"], json!(["apiKey"]));
    assert_eq!(
        uploaded["installationSchema"]["required"],
        json!(["prefix"])
    );
    assert_eq!(server.get(&module(&hash)).await, (StatusCode::OK, uploaded));

    let (status, created) = server
        .json(
            Method::POST,
            EXTENSIONS,
            &installation(NAME, &hash, &json!({"prefix": "acme-", "API_KEY": API_KEY})),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    assert_eq!(
        created,
        json!({
            "name": NAME,
            "module": hash,
            "enabled": true,
            "settings": {"prefix": "acme-"},
            "secretSettings": ["apiKey"],
        })
    );
    assert!(!created.to_string().contains(API_KEY));
    assert_eq!(
        server.get(EXTENSIONS).await,
        (StatusCode::OK, json!([created]))
    );

    let (status, updated) = server
        .json(
            Method::PUT,
            &extension(NAME),
            &json!({"name": NAME, "module": hash, "enabled": false, "settings": {"prefix": "eu-"}}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{updated}");
    assert_eq!(updated["settings"], json!({"prefix": "eu-"}));
    assert_eq!(updated["secretSettings"], json!(["apiKey"]));
    assert_eq!(
        server.get(&extension(NAME)).await,
        (StatusCode::OK, updated)
    );

    let (status, _) = server.call(Method::DELETE, &extension(NAME), None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(server.get(&extension(NAME)).await.0, StatusCode::NOT_FOUND);
    assert_eq!(server.get(&module(&hash)).await.0, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn installations_are_checked_against_the_component_s_schema() {
    let server = server(enabled).await;
    let (_, uploaded) = server.upload(fixture().await).await;
    let hash = uploaded["hash"].as_str().unwrap();

    let refused = [
        json!({}),
        json!({"prefix": 7}),
        json!({"prefix": "acme-", "colour": "red"}),
        json!({"prefix": "acme-", "apiKey": ["not", "text"]}),
    ];
    let answers = futures::future::join_all(refused.iter().map(|settings| async {
        server
            .json(
                Method::POST,
                EXTENSIONS,
                &installation(NAME, hash, settings),
            )
            .await
    }))
    .await;

    answers
        .iter()
        .zip(&refused)
        .for_each(|((status, body), settings)| {
            assert_eq!(*status, StatusCode::BAD_REQUEST, "{settings}: {body}");
            assert!(
                body["errors"][0]["field"]
                    .as_str()
                    .is_some_and(|field| field.starts_with("settings")),
                "{settings}: {body}"
            );
        });
    assert_eq!(server.get(EXTENSIONS).await, (StatusCode::OK, json!([])));
}

#[tokio::test]
async fn installations_set_the_hosts_their_components_name() {
    let server = server(enabled).await;
    let bytes = tokio::fs::read(AUDIT).await.unwrap();
    let (status, uploaded) = server.upload(bytes).await;
    assert_eq!(status, StatusCode::CREATED, "{uploaded}");
    assert_eq!(uploaded["hosts"], json!(["{url}"]));
    let hash = uploaded["hash"].as_str().unwrap();
    let install = |name: &'static str, url: &'static str| {
        let body = installation(name, hash, &json!({"url": url, "token": "t0ken"}));
        let server = &server;
        async move { server.json(Method::POST, EXTENSIONS, &body).await }
    };

    let (status, body) = install("audit", "https://audit.acme.example/events").await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let (status, body) = install("broken", "https://").await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["errors"][0]["field"], "settings", "{body}");
    assert!(
        body["errors"][0]["parameters"].to_string().contains("/url"),
        "{body}"
    );
}

#[tokio::test]
async fn realms_cannot_take_the_names_of_the_server_s_providers() {
    let server = server(enabled).await;
    let (_, uploaded) = server.upload(fixture().await).await;
    let hash = uploaded["hash"].as_str().unwrap();

    for name in ["log", "email", "webhook", "auth-otp-form"] {
        let (status, body) = server
            .json(
                Method::POST,
                EXTENSIONS,
                &installation(name, hash, &json!({"prefix": "acme-"})),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{name}: {body}");
        assert_eq!(body["errors"][0]["field"], "name", "{name}: {body}");
    }
}

#[tokio::test]
async fn modules_that_are_no_components_or_too_large_are_refused() {
    let server = server(|config| {
        let config = enabled(config);
        ComponentsConfig {
            realms: RealmComponentsConfig {
                module_max_bytes: 4096,
                ..config.realms
            },
            ..config
        }
    })
    .await;

    let (status, body) = server.upload(fixture().await).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(body.to_string().contains("4096"), "{body}");
    let (status, body) = server.upload(b"\0asm\x0d\0\x01\0garbage".to_vec()).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["errors"][0]["field"], "module", "{body}");
    let (status, _) = server
        .call(
            Method::POST,
            MODULES,
            Some((MediaType::Json, b"{}".to_vec())),
        )
        .await;
    assert_eq!(status, StatusCode::UNSUPPORTED_MEDIA_TYPE);
}

#[tokio::test]
async fn servers_run_no_components_of_realms_unless_enabled() {
    let server = server(|config| config).await;

    let (status, body) = server.upload(fixture().await).await;

    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(
        body.to_string().contains("no components of realms"),
        "{body}"
    );
    assert_eq!(server.get(EXTENSIONS).await, (StatusCode::OK, json!([])));
}
