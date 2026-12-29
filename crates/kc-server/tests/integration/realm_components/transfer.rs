use std::sync::Arc;

use axum::Router;
use axum::http::StatusCode;
use kc_admin_api::transfer::{ExportOptions, ImportStrategy, Run, Secrets, Users};
use kc_crypto::UnverifiedJws;
use kc_model::Timestamp;
use kc_server::components::{self, DefaultShares};
use kc_server::config::StorageConfig;
use kc_server::extension::configure;
use kc_server::open_store;
use kc_server::transfer::{Existing, ImportMode, export_tenant_document, import_tenant_document};
use serde_json::{Value, json};

use super::mappers::{BACKEND, BACKEND_SECRET, backend};
use super::{TENANT, administered, config, enabled, instance, provision, token_response};

const API_KEY: &str = "an api key of acme";

async fn claims(app: &Router) -> Value {
    let (status, body) = token_response(app, TENANT, BACKEND, BACKEND_SECRET).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    serde_json::from_slice(
        UnverifiedJws::parse(body["access_token"].as_str().unwrap())
            .unwrap()
            .untrusted_payload(),
    )
    .unwrap()
}

#[tokio::test]
async fn a_tenant_moves_to_another_installation_with_its_components() {
    let config = config(enabled);
    let source = open_store(&StorageConfig::Memory, None).await.unwrap();
    let realm = provision(source.as_ref(), TENANT).await;
    backend(source.as_ref(), &realm, "claim").await;
    administered(instance(Arc::clone(&source), config.clone()))
        .await
        .install(&json!({"prefix": "acme-", "apiKey": API_KEY}))
        .await;
    let options = ExportOptions {
        users: Users::Included,
        secrets: Secrets::Included,
    };
    let document = export_tenant_document(source.as_ref(), &config, TENANT, options)
        .await
        .unwrap();

    let target = open_store(&StorageConfig::Memory, None).await.unwrap();
    let extensions = configure(&config, &[]).unwrap();
    let shares = Arc::new(DefaultShares(config.limits));
    let providers = components::realms(&config, &extensions, shares)
        .unwrap()
        .imports(extensions.import_providers());
    let mode = ImportMode {
        existing: Existing::Skip,
        strategy: ImportStrategy::Fail,
        run: Run::Write,
    };
    import_tenant_document(
        target.as_ref(),
        &config,
        &document,
        mode,
        &providers,
        Timestamp::now(),
    )
    .await
    .unwrap();

    let moved = claims(&instance(target, config)).await;
    assert!(
        moved["team"]
            .as_str()
            .is_some_and(|team| team.starts_with("acme-")),
        "{moved}"
    );
    assert_eq!(moved["keyed"], true, "the secret setting moved too");
    assert!(
        moved["aud"].to_string().contains("test-audience"),
        "{moved}"
    );
}
