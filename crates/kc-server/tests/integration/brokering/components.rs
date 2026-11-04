#![cfg(feature = "wasm")]

use axum::body::Body;
use axum::http::{Request, StatusCode};
use kc_model::{
    CustomMapping, IdentityProviderMapper, IdentityProviderMapperId, IdpMapping, StringMap,
};
use kc_oidc::vocabulary::param;
use kc_server::extension::configure;
use kc_server::{Extension, components};
use serde_json::json;

use super::{
    CORP, PROTOCOL, authorization, cookies, location, returned_from, send, server_configured,
    upstream,
};
use crate::components::{COMPONENT, Directory};

#[tokio::test]
async fn a_component_shapes_the_accounts_of_brokered_logins() {
    let idp = upstream().await;
    let directory = Directory::new().await;
    let config = directory.config(json!({"prefix": "corp-"}));
    let loaded = components::load(&config.components).await.unwrap();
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

    let query = authorization(&[(param::IDP_HINT, CORP)]);
    let (status, headers, _) = send(
        &app,
        Request::get(format!("{PROTOCOL}/auth?{query}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::FOUND);
    returned_from(
        &app,
        &idp,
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
    let user = tx
        .users()
        .get_by_username(realm.context(), &"max".parse().unwrap())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        user.attributes.get("team"),
        Some(&vec!["corp-none".to_owned()]),
        "the component set the attribute from its installation settings"
    );
}
