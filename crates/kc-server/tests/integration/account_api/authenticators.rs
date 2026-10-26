//! Passkeys, security keys and recovery codes in the credential list.

use axum::http::{Method, StatusCode};
use kc_authn::vocabulary::action_config;
use kc_model::vocabulary::{credential_kind, required_action};
use kc_model::{
    Alias, AttestationFormat, AuthenticatorTransport, BackupState, CredentialData, RequiredAction,
    SecretHash, WebAuthnCredential,
};
use serde_json::json;
use uuid::Uuid;

use super::credentials::{CREDENTIALS, LABEL, PHONE, TABLET, credential, kind};
use super::{JANE, SPA, Server, server};

const KEY_ID: &str = "cGFzc2tleS1jcmVkZW50aWFs";
const PUBLIC_KEY: &str = "pQECAyYgASFYIC1rZXk";
const AAGUID: Uuid = Uuid::from_u128(0x0ea2_42b4_43c4_4a1b_8b17_dd6d_0b6b_aec6);
const CODE_HASHES: [&str; 3] = ["$sha256$first", "$sha256$second", "$sha256$third"];
/// Below the three codes Jane keeps.
const LOW_THRESHOLD: &str = "2";

fn passkey() -> CredentialData {
    CredentialData::WebAuthn(WebAuthnCredential {
        credential_id: KEY_ID.to_owned(),
        public_key: PUBLIC_KEY.to_owned(),
        aaguid: Some(AAGUID),
        sign_count: 0,
        transports: [
            AuthenticatorTransport::Internal,
            AuthenticatorTransport::Hybrid,
        ]
        .into(),
        backup: BackupState::BackedUp,
        attestation: AttestationFormat::None,
        passkey: true,
    })
}

fn recovery_codes() -> CredentialData {
    CredentialData::RecoveryCodes(
        CODE_HASHES
            .iter()
            .map(|hash| SecretHash::from_phc(*hash).unwrap())
            .collect(),
    )
}

impl Server {
    /// Sets the `configure-recovery-codes` action's warning threshold.
    async fn warn_below(&self, threshold: &str) {
        let tx = self.store.begin(self.tenant.context()).await.unwrap();
        let action = tx
            .required_actions()
            .get_by_alias(
                self.realm.context(),
                &Alias::parse(required_action::CONFIGURE_RECOVERY_CODES).unwrap(),
            )
            .await
            .unwrap()
            .unwrap();
        tx.required_actions()
            .update(RequiredAction {
                config: [(
                    action_config::WARNING_THRESHOLD.to_owned(),
                    threshold.to_owned(),
                )]
                .into(),
                ..action
            })
            .await
            .unwrap();
        tx.commit().await.unwrap();
    }
}

#[tokio::test]
async fn passkeys_and_recovery_codes_tell_about_themselves() {
    let server = server().await;
    let token = server.token(SPA).await;
    let key = server.give(JANE, passkey(), PHONE).await;
    server.give(JANE, recovery_codes(), PHONE).await;

    let listed = server.call(Method::GET, CREDENTIALS, &token, None).await;

    assert_eq!(listed.status, StatusCode::OK, "{}", listed.body);
    let passkeys = kind(&listed, credential_kind::PASSKEY);
    assert_eq!(passkeys["category"], "passwordless");
    assert_eq!(
        passkeys["createAction"],
        required_action::WEBAUTHN_REGISTER_PASSWORDLESS
    );
    assert_eq!(
        passkeys["credentials"][0]["details"],
        json!({ "authenticator": {
            "aaguid": AAGUID,
            "transports": ["hybrid", "internal"],
            "backup": "backed_up",
        }})
    );
    let codes = kind(&listed, credential_kind::RECOVERY_CODES);
    assert_eq!(
        codes["updateAction"],
        required_action::CONFIGURE_RECOVERY_CODES
    );
    assert_eq!(
        codes["credentials"][0]["details"],
        json!({ "recoveryCodes": { "remaining": 3, "runningLow": true } })
    );

    server.warn_below(LOW_THRESHOLD).await;
    let relisted = server.call(Method::GET, CREDENTIALS, &token, None).await;
    assert_eq!(
        kind(&relisted, credential_kind::RECOVERY_CODES)["credentials"][0]["details"]["recoveryCodes"]
            ["runningLow"],
        false
    );

    let renamed = server
        .call(
            Method::PUT,
            &credential(key, &[LABEL]),
            &token,
            Some(json!({ "label": TABLET })),
        )
        .await;
    let removed = server
        .call(Method::DELETE, &credential(key, &[]), &token, None)
        .await;
    assert_eq!(renamed.status, StatusCode::OK, "{}", renamed.body);
    assert_eq!(renamed.json()["label"], TABLET);
    assert_eq!(removed.status, StatusCode::NO_CONTENT, "{}", removed.body);
}
