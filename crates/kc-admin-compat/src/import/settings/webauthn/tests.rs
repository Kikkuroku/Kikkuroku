use kc_admin_api::representation::settings::WebAuthnPolicyRepresentation;
use kc_model::realm::{
    AttestationConveyance, AuthenticatorAttachment, CoseAlgorithm, WebAuthnRequirement,
};
use serde_json::{Value, json};

use super::*;
use crate::vocabulary::realm_setting::webauthn;

const AAGUID: &str = "ee882879-721c-4913-9775-3dfcce97072a";

fn group(export: Value) -> Result<Option<WebAuthnSettingsRepresentation>, Unsettled> {
    serde_json::from_value::<KcWebAuthn>(export)
        .unwrap()
        .group()
}

fn second_factor(export: Value) -> WebAuthnPolicyRepresentation {
    group(export).unwrap().unwrap().second_factor
}

#[test]
fn both_policies_carry_over() {
    let read = group(json!({
        "webAuthnPolicyRpEntityName": "Shop", "webAuthnPolicySignatureAlgorithms": ["ES256"],
        "webAuthnPolicyRpId": "shop.example.com",
        "webAuthnPolicyAttestationConveyancePreference": "direct",
        "webAuthnPolicyAuthenticatorAttachment": "cross-platform",
        "webAuthnPolicyResidentKey": "Discouraged",
        "webAuthnPolicyUserVerificationRequirement": "preferred",
        "webAuthnPolicyCreateTimeout": 120, "webAuthnPolicyAvoidSameAuthenticatorRegister": true,
        "webAuthnPolicyAcceptableAaguids": [AAGUID],
        "webAuthnPolicyExtraOrigins": ["https://app.shop.example.com"],
        "webAuthnPolicyPasswordlessRpEntityName": "Shop passkeys",
        "webAuthnPolicyPasswordlessResidentKey": "required",
        "webAuthnPolicyPasswordlessUserVerificationRequirement": "required",
        "webAuthnPolicyPasswordlessPasskeysEnabled": true,
    }))
    .unwrap()
    .unwrap();
    let keys = &read.second_factor;
    assert_eq!(keys.relying_party_name, "Shop");
    assert_eq!(keys.algorithms, [CoseAlgorithm::Es256]);
    assert_eq!(
        keys.relying_party_id.as_ref().map(ToString::to_string),
        Some("shop.example.com".to_owned())
    );
    assert_eq!(keys.attestation, Some(AttestationConveyance::Direct));
    assert_eq!(
        keys.authenticator_attachment,
        Some(AuthenticatorAttachment::CrossPlatform)
    );
    assert_eq!(keys.resident_key, Some(WebAuthnRequirement::Discouraged));
    assert_eq!(keys.user_verification, Some(WebAuthnRequirement::Preferred));
    assert_eq!(keys.timeout_seconds, Some(120));
    assert!(keys.avoid_same_authenticator);
    assert_eq!(keys.acceptable_aaguids.len(), 1);
    assert_eq!(keys.extra_origins.len(), 1);
    assert_eq!(read.passwordless.relying_party_name, "Shop passkeys");
    assert_eq!(
        read.passwordless.resident_key,
        Some(WebAuthnRequirement::Required)
    );
    assert!(read.passkeys_enabled);
}

#[test]
fn unspecified_choices_are_the_browser_s() {
    let read = second_factor(json!({
        "webAuthnPolicyAttestationConveyancePreference": "not specified",
        "webAuthnPolicyAuthenticatorAttachment": "not specified",
        "webAuthnPolicyRequireResidentKey": "not specified",
        "webAuthnPolicyResidentKey": "not specified",
        "webAuthnPolicyUserVerificationRequirement": "not specified",
        "webAuthnPolicyRpId": "", "webAuthnPolicyCreateTimeout": 0,
    }));
    assert_eq!(
        read,
        WebAuthnSettingsRepresentation::default().second_factor
    );
    assert_eq!(group(json!({})), Ok(None));
}

#[test]
fn the_former_resident_key_switch_still_counts() {
    let resident = |value: &str| {
        second_factor(json!({"webAuthnPolicyRequireResidentKey": value})).resident_key
    };
    assert_eq!(resident("Yes"), Some(WebAuthnRequirement::Required));
    assert_eq!(resident("No"), Some(WebAuthnRequirement::Discouraged));
    let both = second_factor(json!({"webAuthnPolicyRequireResidentKey": "Yes",
                                   "webAuthnPolicyResidentKey": "preferred"}));
    assert_eq!(both.resident_key, Some(WebAuthnRequirement::Preferred));
}

#[test]
fn algorithms_without_a_verifier_are_left_out() {
    let read =
        second_factor(json!({"webAuthnPolicySignatureAlgorithms": ["RS1", "ES256", "RS384"]}));
    assert_eq!(read.algorithms, [CoseAlgorithm::Es256]);
    let none_left = second_factor(json!({"webAuthnPolicySignatureAlgorithms": ["RS1"]}));
    assert_eq!(
        none_left.algorithms,
        WebAuthnSettingsRepresentation::default()
            .second_factor
            .algorithms
    );
}

#[test]
fn unreadable_values_are_refused() {
    for (export, setting) in [
        (
            json!({"webAuthnPolicyAttestationConveyancePreference": "maybe"}),
            webauthn::ATTESTATION,
        ),
        (
            json!({"webAuthnPolicyPasswordlessAuthenticatorAttachment": "usb"}),
            webauthn::AUTHENTICATOR_ATTACHMENT,
        ),
        (
            json!({"webAuthnPolicyRequireResidentKey": "Sometimes"}),
            webauthn::REQUIRE_RESIDENT_KEY,
        ),
        (
            json!({"webAuthnPolicyAcceptableAaguids": ["not-a-uuid"]}),
            webauthn::ACCEPTABLE_AAGUIDS,
        ),
        (
            json!({"webAuthnPolicyExtraOrigins": ["no origin"]}),
            webauthn::EXTRA_ORIGINS,
        ),
        (
            json!({"webAuthnPolicyRpId": "not a domain"}),
            webauthn::RP_ID,
        ),
    ] {
        assert!(
            matches!(group(export), Err(Unsettled::Invalid { setting: refused, .. }) if refused == setting),
            "{setting}"
        );
    }
}
