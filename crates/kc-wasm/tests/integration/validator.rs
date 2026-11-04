use std::sync::Arc;

use kc_core::user_profile::{AsyncValidator, CustomViolation};
use kc_model::{RealmContext, RealmId, StringMap, TenantContext, TenantId};
use kc_wasm::{ComponentValidator, Runtime};
use serde_json::json;

use crate::support::{component, limits, settings};

fn realm() -> RealmContext {
    TenantContext::new(TenantId::generate()).realm(RealmId::generate())
}

async fn validator(runtime: &Arc<Runtime>) -> ComponentValidator {
    ComponentValidator::new(
        Arc::clone(runtime),
        component(runtime).await,
        &json!({"prefix": "unused"}),
    )
    .unwrap()
}

#[tokio::test]
async fn a_component_checks_values_with_the_settings_of_the_validation() {
    let runtime = Runtime::new(limits()).unwrap();
    assert!(component(&runtime).await.validates_values());
    let validator = validator(&runtime).await;
    let forbidding = settings(&[("forbidden", "admin")]);
    assert_eq!(validator.check(realm(), &forbidding, "jane").await, Ok(()));
    assert_eq!(
        validator.check(realm(), &forbidding, "superadmin").await,
        Err(CustomViolation::new("error-forbidden-word").with_parameters(["admin".to_owned()]))
    );
    assert_eq!(
        validator
            .check(realm(), &StringMap::new(), "forbidden fruit")
            .await,
        Err(CustomViolation::new("error-forbidden-word").with_parameters(["forbidden".to_owned()])),
        "without settings the component's default applies"
    );
}

#[tokio::test]
async fn a_failing_component_refuses_the_value() {
    let runtime = Runtime::new(limits()).unwrap();
    let validator = validator(&runtime).await;
    for behaviour in ["panic", "fail", "dance"] {
        assert_eq!(
            validator
                .check(realm(), &settings(&[("behaviour", behaviour)]), "jane")
                .await,
            Err(CustomViolation::invalid_value()),
            "{behaviour}"
        );
    }
}
