mod common;

use common::{Fixture, configured, login_message};
use kc_authn::{FlowResult, Redirect};
use kc_model::vocabulary::authenticator::{self, config};
use kc_model::{
    AuthenticationSession, AuthorizationRequest, IdentityProvider, IdentityProviderId,
    LoginVisibility, OidcProviderConfig, ProviderClientAuthentication, Requirement, Secret,
};
use kc_storage::Store;

const ALIAS: &str = "corp";

async fn with_provider(visibility: LoginVisibility) -> Fixture {
    let f = Fixture::new(|realm| realm).await;
    let tx = f.store.begin(f.tenant.context()).await.unwrap();
    tx.identity_providers()
        .create(IdentityProvider {
            visibility,
            ..IdentityProvider::new(
                IdentityProviderId::generate(),
                f.realm.context(),
                ALIAS.parse().unwrap(),
                OidcProviderConfig::new(
                    "https://idp.example",
                    "main".parse().unwrap(),
                    ProviderClientAuthentication::ClientSecretBasic {
                        secret: Secret::new("secret"),
                    },
                )
                .into(),
            )
        })
        .await
        .unwrap();
    tx.commit().await.unwrap();
    f
}

fn hinted(session: AuthenticationSession, alias: &str) -> AuthenticationSession {
    AuthenticationSession {
        request: AuthorizationRequest {
            idp_hint: Some(alias.parse().unwrap()),
            ..session.request.clone()
        },
        ..session
    }
}

fn redirected() -> FlowResult {
    FlowResult::Redirect(Redirect::IdentityProvider(ALIAS.parse().unwrap()))
}

#[tokio::test]
async fn a_hint_sends_the_browser_to_the_provider() {
    let f = with_provider(LoginVisibility::Hidden).await;
    let run = f.run(hinted(f.session(&[]), ALIAS), None, None).await;
    assert_eq!(run.result, redirected());
    assert!(run.session.progress.current.is_some());
}

#[tokio::test]
async fn without_a_usable_provider_the_forms_are_shown() {
    let f = with_provider(LoginVisibility::LinkOnly).await;
    let link_only = f.run(hinted(f.session(&[]), ALIAS), None, None).await;
    assert_eq!(login_message(&link_only), None);
    let unknown = f.run(hinted(f.session(&[]), "other"), None, None).await;
    assert_eq!(login_message(&unknown), None);
    let unhinted = f.run(f.session(&[]), None, None).await;
    assert_eq!(login_message(&unhinted), None);
}

#[tokio::test]
async fn the_default_provider_applies_without_a_hint() {
    let f = with_provider(LoginVisibility::Shown)
        .await
        .with_flow(vec![configured(
            authenticator::IDENTITY_PROVIDER_REDIRECTOR,
            Requirement::Alternative,
            &[(config::DEFAULT_PROVIDER, ALIAS)],
        )]);
    let run = f.run(f.session(&[]), None, None).await;
    assert_eq!(run.result, redirected());
}
