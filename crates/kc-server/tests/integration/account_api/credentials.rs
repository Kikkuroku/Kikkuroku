//! Listing, relabelling and removing credentials.

use std::time::Duration;

use axum::http::header::WWW_AUTHENTICATE;
use axum::http::{Method, StatusCode};
use kc_model::realm::{FlowBindings, OtpAlgorithm, OtpDigits};
use kc_model::vocabulary::authenticator::{self as auth, config};
use kc_model::vocabulary::{credential_kind, required_action};
use kc_model::{
    AcrLevels, Alias, AuthenticationFlow, AuthenticationFlowId, AuthenticationLevel, Client,
    Credential, CredentialData, CredentialId, CredentialKind, EventKind, FlowKind, FlowStep,
    FlowStepId, OtpCredential, OtpMode, ProviderId, Realm, RequestedAction, Requirement, Secret,
    StepAction, StringMap, SubFlow, Timestamp, UserId, Username,
};
use serde_json::{Value, json};

use super::{JANE, Response, SPA, Server, server};

pub(super) const CREDENTIALS: &str = "/t/acme/realms/main/account/v1/credentials";
const SEPARATOR: &str = "/";
pub(super) const LABEL: &str = "label";
const KIND_QUERY: &str = "?kind=";
const MAX: &str = "max";
pub(super) const PHONE: &str = "phone";
pub(super) const TABLET: &str = "tablet";
const BLANK: &str = " ";
const OTP_SECRET: &str = "JBSWY3DPEHPK3PXP";
const OTP_PERIOD: Duration = Duration::from_secs(30);
const STEP_UP: &str = "step-up";
const PASSWORD_ONLY: &str = "password-only";
const LEVELS: &str = "levels";
const GOLD: &str = "gold";
const GOLD_LEVEL: u32 = 2;
const PASSWORD_LEVEL: u32 = 1;
const GOLD_CHALLENGE: &str =
    r#"Bearer error="insufficient_user_authentication", max_age="300", acr_values="gold""#;

pub(super) fn credential(id: CredentialId, rest: &[&str]) -> String {
    [CREDENTIALS, SEPARATOR, &id.to_string()]
        .into_iter()
        .chain(rest.iter().flat_map(|segment| [SEPARATOR, segment]))
        .collect()
}

/// The listed kind named `name`, or null.
pub(super) fn kind(listed: &Response, name: &str) -> Value {
    listed
        .json()
        .as_array()
        .into_iter()
        .flatten()
        .find(|kind| kind["kind"] == name)
        .cloned()
        .unwrap_or(Value::Null)
}

fn kinds(listed: &Response) -> Vec<String> {
    listed
        .json()
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|kind| kind["kind"].as_str().map(str::to_owned))
        .collect()
}

/// A conditional sub-flow that `authenticator` guards `level` with.
fn guarded(level: u32, authenticator: &str) -> FlowStep {
    let config: StringMap = [(config::LEVEL.to_owned(), level.to_string())].into();
    let condition = FlowStep::new(
        FlowStepId::generate(),
        Requirement::Required,
        StepAction::Authenticator {
            provider: ProviderId::parse(auth::CONDITIONAL_LEVEL_OF_AUTHENTICATION).unwrap(),
            config: Some(config),
        },
    );
    FlowStep::sub_flow(
        FlowStepId::generate(),
        Requirement::Conditional,
        SubFlow::new(
            LEVELS,
            [
                condition,
                FlowStep::authenticator(
                    FlowStepId::generate(),
                    Requirement::Required,
                    ProviderId::parse(authenticator).unwrap(),
                ),
            ],
        ),
    )
}

impl Server {
    async fn user_id(&self, username: &str) -> UserId {
        let tx = self.store.begin(self.tenant.context()).await.unwrap();
        let user = tx
            .users()
            .get_by_username(self.realm.context(), &Username::parse(username).unwrap())
            .await
            .unwrap()
            .unwrap();
        tx.rollback().await.unwrap();
        user.id
    }

    pub(super) async fn give(
        &self,
        username: &str,
        data: CredentialData,
        label: &str,
    ) -> CredentialId {
        let user = self.user_id(username).await;
        let tx = self.store.begin(self.tenant.context()).await.unwrap();
        let created = tx
            .credentials()
            .create(
                Credential::new(
                    CredentialId::generate(),
                    self.realm.context(),
                    user,
                    data,
                    Timestamp::now(),
                )
                .with_label(label),
            )
            .await
            .unwrap();
        tx.commit().await.unwrap();
        created.id
    }

    async fn give_otp(&self, username: &str) -> CredentialId {
        let otp = CredentialData::Otp(OtpCredential {
            secret: Secret::new(OTP_SECRET),
            algorithm: OtpAlgorithm::Sha1,
            digits: OtpDigits::Six,
            mode: OtpMode::Totp {
                period: OTP_PERIOD,
                last_used_step: None,
            },
        });
        self.give(username, otp, PHONE).await
    }

    /// Password at level 1, OTP at level 2 (`gold`).
    async fn check_otp_at_gold(&self) {
        let tx = self.store.begin(self.tenant.context()).await.unwrap();
        let flow = tx
            .authentication_flows()
            .create(
                AuthenticationFlow::new(
                    AuthenticationFlowId::generate(),
                    self.realm.context(),
                    Alias::parse(STEP_UP).unwrap(),
                    FlowKind::User,
                )
                .with_steps([
                    FlowStep::authenticator(
                        FlowStepId::generate(),
                        Requirement::Alternative,
                        ProviderId::parse(auth::COOKIE).unwrap(),
                    ),
                    FlowStep::sub_flow(
                        FlowStepId::generate(),
                        Requirement::Alternative,
                        SubFlow::new(
                            LEVELS,
                            [
                                guarded(PASSWORD_LEVEL, auth::USERNAME_PASSWORD_FORM),
                                guarded(GOLD_LEVEL, auth::OTP_FORM),
                            ],
                        ),
                    ),
                ]),
            )
            .await
            .unwrap();
        let realm = tx
            .realms()
            .get(self.realm.context())
            .await
            .unwrap()
            .unwrap();
        let acr_levels: AcrLevels = [(GOLD.parse().unwrap(), AuthenticationLevel::new(GOLD_LEVEL))]
            .into_iter()
            .collect();
        tx.realms()
            .update(Realm {
                acr_levels,
                flows: FlowBindings {
                    browser: Some(flow.id),
                    ..realm.flows.clone()
                },
                ..realm
            })
            .await
            .unwrap();
        tx.commit().await.unwrap();
    }

    /// Gives `client` a browser flow of its own that checks the password only.
    async fn check_only_the_password_for(&self, client: &str) {
        let tx = self.store.begin(self.tenant.context()).await.unwrap();
        let flow = tx
            .authentication_flows()
            .create(
                AuthenticationFlow::new(
                    AuthenticationFlowId::generate(),
                    self.realm.context(),
                    Alias::parse(PASSWORD_ONLY).unwrap(),
                    FlowKind::User,
                )
                .with_steps([FlowStep::authenticator(
                    FlowStepId::generate(),
                    Requirement::Required,
                    ProviderId::parse(auth::USERNAME_PASSWORD_FORM).unwrap(),
                )]),
            )
            .await
            .unwrap();
        let found = tx
            .clients()
            .get_by_client_id(self.realm.context(), &client.parse().unwrap())
            .await
            .unwrap()
            .unwrap();
        tx.clients()
            .update(Client {
                browser_flow: Some(flow.id),
                ..found
            })
            .await
            .unwrap();
        tx.commit().await.unwrap();
    }

    async fn credential_exists(&self, id: CredentialId) -> bool {
        let tx = self.store.begin(self.tenant.context()).await.unwrap();
        let credential = tx
            .credentials()
            .get(self.realm.context(), id)
            .await
            .unwrap();
        tx.rollback().await.unwrap();
        credential.is_some()
    }
}

#[tokio::test]
async fn users_list_their_credentials_by_kind_with_the_actions_that_change_them() {
    let server = server().await;
    let token = server.token(SPA).await;
    let otp = server.give_otp(JANE).await;
    server
        .give(JANE, CredentialData::PasswordHistory(Vec::new()), PHONE)
        .await;

    let listed = server.call(Method::GET, CREDENTIALS, &token, None).await;

    assert_eq!(listed.status, StatusCode::OK, "{}", listed.body);
    let password = kind(&listed, credential_kind::PASSWORD);
    assert_eq!(password["category"], "basic_authentication");
    assert_eq!(password["removable"], false);
    assert_eq!(password["updateAction"], required_action::UPDATE_PASSWORD);
    assert!(password["createAction"].is_null());
    assert!(password["credentials"][0]["deleteAction"].is_null());
    let otps = kind(&listed, credential_kind::OTP);
    assert_eq!(otps["category"], "two_factor");
    assert_eq!(otps["removable"], true);
    assert_eq!(otps["createAction"], required_action::CONFIGURE_TOTP);
    let removal = RequestedAction::new(Alias::parse(required_action::DELETE_CREDENTIAL).unwrap())
        .with_parameter(otp.to_string());
    assert_eq!(
        otps["credentials"],
        json!([{
            "id": otp,
            "label": PHONE,
            "createdAt": otps["credentials"][0]["createdAt"],
            "deleteAction": removal.to_string(),
        }])
    );
    assert!(kind(&listed, credential_kind::PASSWORD_HISTORY).is_null());

    let filtered = server
        .call(
            Method::GET,
            &[CREDENTIALS, KIND_QUERY, CredentialKind::Otp.as_str()].concat(),
            &token,
            None,
        )
        .await;
    assert_eq!(filtered.status, StatusCode::OK, "{}", filtered.body);
    assert_eq!(kinds(&filtered), [credential_kind::OTP]);
}

#[tokio::test]
async fn users_relabel_and_remove_their_own_credentials() {
    let server = server().await;
    let token = server.token(SPA).await;
    let otp = server.give_otp(JANE).await;
    let others = server.give_otp(MAX).await;
    let password = kind(
        &server.call(Method::GET, CREDENTIALS, &token, None).await,
        credential_kind::PASSWORD,
    )["credentials"][0]["id"]
        .as_str()
        .unwrap()
        .parse::<CredentialId>()
        .unwrap();

    let relabelled = server
        .call(
            Method::PUT,
            &credential(otp, &[LABEL]),
            &token,
            Some(json!({ "label": TABLET })),
        )
        .await;
    let blank = server
        .call(
            Method::PUT,
            &credential(otp, &[LABEL]),
            &token,
            Some(json!({ "label": BLANK })),
        )
        .await;
    let foreign = server
        .call(
            Method::PUT,
            &credential(others, &[LABEL]),
            &token,
            Some(json!({ "label": TABLET })),
        )
        .await;
    assert_eq!(relabelled.status, StatusCode::OK, "{}", relabelled.body);
    assert_eq!(relabelled.json()["label"], TABLET);
    assert_eq!(blank.status, StatusCode::BAD_REQUEST, "{}", blank.body);
    assert_eq!(blank.fields(), [LABEL]);
    assert_eq!(foreign.status, StatusCode::NOT_FOUND, "{}", foreign.body);

    let kept = server
        .call(Method::DELETE, &credential(password, &[]), &token, None)
        .await;
    let removed = server
        .call(Method::DELETE, &credential(otp, &[]), &token, None)
        .await;
    let again = server
        .call(Method::DELETE, &credential(otp, &[]), &token, None)
        .await;
    assert_eq!(kept.status, StatusCode::FORBIDDEN, "{}", kept.body);
    assert_eq!(removed.status, StatusCode::NO_CONTENT, "{}", removed.body);
    assert_eq!(again.status, StatusCode::NOT_FOUND, "{}", again.body);
    assert!(server.credential_exists(password).await);
    assert!(!server.credential_exists(otp).await);
    assert!(server.credential_exists(others).await);
    assert_eq!(server.login_events(EventKind::RemoveCredential).await, 1);
}

#[tokio::test]
async fn removing_a_credential_needs_the_level_its_kind_is_checked_at() {
    let server = server().await;
    server.check_otp_at_gold().await;
    let otp = server.give_otp(JANE).await;
    let token = server.token(SPA).await;

    let refused = server
        .call(Method::DELETE, &credential(otp, &[]), &token, None)
        .await;

    assert_eq!(refused.status, StatusCode::UNAUTHORIZED, "{}", refused.body);
    assert_eq!(refused.headers[WWW_AUTHENTICATE], GOLD_CHALLENGE);
    assert!(server.credential_exists(otp).await);
}

#[tokio::test]
async fn a_client_s_own_flow_does_not_lower_the_level_a_removal_needs() {
    let server = server().await;
    server.check_otp_at_gold().await;
    server.check_only_the_password_for(SPA).await;
    let otp = server.give_otp(JANE).await;
    let token = server.token(SPA).await;

    let refused = server
        .call(Method::DELETE, &credential(otp, &[]), &token, None)
        .await;

    assert_eq!(refused.status, StatusCode::UNAUTHORIZED, "{}", refused.body);
    assert_eq!(refused.headers[WWW_AUTHENTICATE], GOLD_CHALLENGE);
    assert!(server.credential_exists(otp).await);
}
