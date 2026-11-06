use std::sync::Arc;

use kc_broker::{BrokerErrorKind, BrokeredIdentity, CustomIdpMapper, MappedUser};
use kc_model::{RealmId, StringMap, TenantContext, TenantId};
use kc_wasm::{ComponentIdpMapper, Runtime};
use serde_json::json;

use crate::support::{component, limits, settings};

fn identity() -> BrokeredIdentity {
    let claims = json!({
        "sub": "248289761001",
        "preferred_username": "Jane.Doe",
        "email": "jane@example.com",
        "team": "blue"
    });
    BrokeredIdentity::from_claims("corp".parse().unwrap(), claims.as_object().unwrap().clone())
        .unwrap()
}

async fn mapper(runtime: &Arc<Runtime>) -> ComponentIdpMapper {
    ComponentIdpMapper::new(
        Arc::clone(runtime),
        component(runtime).await,
        &json!({"prefix": "corp-"}),
    )
    .unwrap()
}

async fn map(
    mapper: &ComponentIdpMapper,
    settings: &StringMap,
) -> kc_broker::BrokerResult<MappedUser> {
    let identity = identity();
    let realm = TenantContext::new(TenantId::generate()).realm(RealmId::generate());
    let user = MappedUser::from_identity(&identity, true);
    mapper.map(realm, settings, user, &identity).await
}

#[tokio::test]
async fn one_component_implements_several_extension_points() {
    let runtime = Runtime::new(limits()).unwrap();
    let component = component(&runtime).await;
    assert!(component.maps_claims());
    assert!(component.maps_identities());
    let declared: Vec<_> = kc_wasm::ExtensionPoint::ALL
        .into_iter()
        .filter(|point| {
            !matches!(
                point,
                kc_wasm::ExtensionPoint::Authenticator | kc_wasm::ExtensionPoint::RequiredAction
            )
        })
        .collect();
    assert_eq!(
        component.points().iter().copied().collect::<Vec<_>>(),
        declared,
        "the points it declared"
    );
}

#[tokio::test]
async fn a_component_shapes_the_account_of_a_brokered_login() {
    let runtime = Runtime::new(limits()).unwrap();
    let mapper = mapper(&runtime).await;
    let user = map(&mapper, &StringMap::new()).await.unwrap();
    assert_eq!(user.username.as_deref(), Some("jane.doe"));
    assert_eq!(
        user.attributes.get("team"),
        Some(&vec!["corp-blue".to_owned()])
    );
    assert_eq!(
        user.email.as_ref().map(kc_model::Email::as_str),
        Some("jane@example.com"),
        "what the component leaves alone stays"
    );
    assert!(user.granted.is_empty() && user.joined.is_empty());
}

#[tokio::test]
async fn failures_of_an_identity_mapper_fail_the_login() {
    let runtime = Runtime::new(limits()).unwrap();
    let mapper = mapper(&runtime).await;
    let kind = |behaviour: &'static str| {
        let mapper = &mapper;
        async move {
            map(mapper, &settings(&[("behaviour", behaviour)]))
                .await
                .unwrap_err()
                .kind()
        }
    };
    assert_eq!(kind("garbage").await, BrokerErrorKind::Misconfigured);
    assert_eq!(kind("panic").await, BrokerErrorKind::Misconfigured);
    assert_eq!(kind("fail").await, BrokerErrorKind::Unavailable);
    assert_eq!(kind("dance").await, BrokerErrorKind::Misconfigured);
}
