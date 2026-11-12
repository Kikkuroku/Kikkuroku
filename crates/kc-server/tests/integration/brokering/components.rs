#![cfg(feature = "wasm")]

use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use chrono::Utc;
use kc_crypto::fingerprint;
use kc_model::{
    CustomMapping, ExtensionModule, ExtensionSettings, IdentityProviderMapper,
    IdentityProviderMapperId, IdpMapping, RealmExtension, RealmExtensionId, StringMap,
};
use kc_oidc::vocabulary::param;
use kc_server::components::{ComponentCalls, DefaultShares};
use kc_server::config::{ComponentsConfig, RealmComponentsConfig};
use kc_server::extension::configure;
use kc_server::{AppState, Extension, ServerConfig, components};
use serde_json::{Map, Value, json};

use super::{
    CORP, FakeIdp, PROTOCOL, authorization, cookies, location, returned_from, send,
    server_configured, server_with_realm_components, upstream,
};
use crate::components::{COMPONENT, Directory, FIXTURE};

const INSTALLED: &str = "corp-team";

#[tokio::test]
async fn a_component_shapes_the_accounts_of_brokered_logins() {
    let idp = upstream().await;
    let directory = Directory::new().await;
    let config = directory.config(json!({"prefix": "corp-"}));
    let loaded = components::load(&config, &ComponentCalls::default())
        .await
        .unwrap();
    let all: Vec<&dyn Extension> = loaded.iter().map(AsRef::as_ref).collect();
    let extensions = configure(&config, &all).unwrap();
    let (app, state) = server_configured(
        &idp,
        async |tx, realm| {
            tx.identity_provider_mappers()
                .create(IdentityProviderMapper::new(
                    IdentityProviderMapperId::generate(),
                    realm.context(),
                    CORP.parse().unwrap(),
                    "team".parse().unwrap(),
                    IdpMapping::Custom(CustomMapping {
                        provider: COMPONENT.parse().unwrap(),
                        config: StringMap::new(),
                    }),
                ))
                .await
                .unwrap();
        },
        config,
        extensions,
    )
    .await;

    assert_eq!(
        team_after_login(&app, &state, &idp).await,
        Some(vec!["corp-none".to_owned()]),
        "the component set the attribute from its installation settings"
    );
}

/// The `team` attribute of the account a login through [`CORP`] made.
async fn team_after_login(app: &Router, state: &AppState, idp: &FakeIdp) -> Option<Vec<String>> {
    let query = authorization(&[(param::IDP_HINT, CORP)]);
    let (status, headers, _) = send(
        app,
        Request::get(format!("{PROTOCOL}/auth?{query}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    returned_from(
        app,
        idp,
        (CORP, "u-1"),
        &location(&headers),
        cookies(&headers),
    )
    .await;

    let sys = state.store().begin_system().await.unwrap();
    let tenant = sys
        .tenants()
        .get_by_name(&"acme".parse().unwrap())
        .await
        .unwrap()
        .unwrap();
    sys.rollback().await.unwrap();
    let tx = state.store().begin(tenant.context()).await.unwrap();
    let realm = tx
        .realms()
        .get_by_name(&"main".parse().unwrap())
        .await
        .unwrap()
        .unwrap();
    tx.users()
        .get_by_username(realm.context(), &"max".parse().unwrap())
        .await
        .unwrap()
        .unwrap()
        .attributes
        .get("team")
        .cloned()
}

#[tokio::test]
async fn a_realm_s_component_shapes_the_accounts_its_providers_bring() {
    let idp = upstream().await;
    let config = ServerConfig {
        outbound: crate::common::loopback(),
        components: ComponentsConfig {
            realms: RealmComponentsConfig {
                enabled: true,
                ..RealmComponentsConfig::default()
            },
            ..ComponentsConfig::default()
        },
        ..ServerConfig::default()
    };
    let extensions = configure(&config, &[]).unwrap();
    let shares = Arc::new(DefaultShares(config.limits));
    let realms = components::realms(&config, &extensions, shares).unwrap();
    let bytes = tokio::fs::read(FIXTURE).await.unwrap();
    let (app, state) = server_with_realm_components(
        &idp,
        async |tx, realm| {
            let hash = fingerprint(&bytes).parse().unwrap();
            let now = Utc::now();
            tx.extensions()
                .put_module(ExtensionModule::new(
                    realm.context(),
                    hash,
                    bytes.clone(),
                    now,
                ))
                .await
                .unwrap();
            let values = Map::from_iter([("prefix".to_owned(), Value::from("realm-"))]);
            tx.extensions()
                .create(RealmExtension {
                    settings: ExtensionSettings {
                        values,
                        ..ExtensionSettings::default()
                    },
                    ..RealmExtension::new(
                        RealmExtensionId::generate(),
                        realm.context(),
                        INSTALLED.parse().unwrap(),
                        fingerprint(&bytes).parse().unwrap(),
                        now,
                    )
                })
                .await
                .unwrap();
            tx.identity_provider_mappers()
                .create(IdentityProviderMapper::new(
                    IdentityProviderMapperId::generate(),
                    realm.context(),
                    CORP.parse().unwrap(),
                    "team".parse().unwrap(),
                    IdpMapping::Custom(CustomMapping {
                        provider: INSTALLED.parse().unwrap(),
                        config: StringMap::new(),
                    }),
                ))
                .await
                .unwrap();
        },
        config,
        extensions,
        realms,
    )
    .await;

    assert_eq!(
        team_after_login(&app, &state, &idp).await,
        Some(vec!["realm-none".to_owned()]),
        "the realm's installation set the attribute from its settings"
    );
}
