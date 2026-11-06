use std::sync::Arc;

use async_trait::async_trait;
use kc_authn::component::{RealmSteps, StepComponent};
use kc_authn::{AuthErrorKind, AuthResult, FlowEngine, FlowResult, Page, builtin};
use kc_model::Requirement::Required;
use kc_model::vocabulary::authenticator as auth;
use kc_model::{ProviderId, RealmContext};
use kc_storage::TenantTransaction;

use crate::common::{Fixture, PASSWORD, configured, credentials, step};
use crate::component_steps::{RIGHT, Riddle, answer, page};

const INSTALLED: &str = "acme-riddle";

/// A realm that installed a riddle under every name but those starting with `missing`.
struct Installed;

#[async_trait]
impl RealmSteps for Installed {
    async fn step(
        &self,
        _: &dyn TenantTransaction,
        _: RealmContext,
        name: &ProviderId,
    ) -> AuthResult<Option<Arc<dyn StepComponent>>> {
        Ok((!name.as_str().starts_with("missing"))
            .then(|| Arc::new(Riddle) as Arc<dyn StepComponent>))
    }
}

fn with_realm_steps(f: Fixture, name: &str) -> Fixture {
    Fixture {
        engine: FlowEngine::new(builtin::built_in()).with_realm_steps(Arc::new(Installed)),
        ..f
    }
    .with_flow(vec![
        step(auth::USERNAME_PASSWORD_FORM, Required),
        configured(name, Required, &[]),
    ])
}

#[tokio::test]
async fn flows_run_the_steps_their_realm_installed_after_the_server_s_own() {
    let f = with_realm_steps(Fixture::new(|realm| realm).await, INSTALLED);
    let user = f.user(false).await;
    let first = f.run(f.session(&[]), None, None).await;
    assert!(
        matches!(first.result, FlowResult::Challenge(Page::Login { .. })),
        "the server's own password form is not replaced: {:?}",
        first.result
    );
    let asked = f
        .run(first.session, Some(credentials(PASSWORD)), None)
        .await;
    assert_eq!(
        asked.result,
        FlowResult::Challenge(Page::Component(page(false)))
    );
    let right = f.run(asked.session, Some(answer(RIGHT)), None).await;
    assert!(
        matches!(&right.result, FlowResult::Authenticated(signed_in) if signed_in.id == user.id),
        "{:?}",
        right.result
    );
}

#[tokio::test]
async fn steps_their_realm_did_not_install_fail_the_login() {
    let f = with_realm_steps(Fixture::new(|realm| realm).await, "missing-riddle");
    f.user(false).await;
    let first = f.run(f.session(&[]), None, None).await;
    let failed = f
        .try_run(first.session, Some(credentials(PASSWORD)), None)
        .await;
    assert_eq!(
        failed.err().map(|error| error.kind()),
        Some(AuthErrorKind::UnknownProvider)
    );
}
