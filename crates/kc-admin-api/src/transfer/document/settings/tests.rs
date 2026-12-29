use std::collections::BTreeSet;

use kc_model::{ImageDigest, RealmId, TenantContext, TenantId, Timestamp};
use serde_json::{Value, json};

use super::*;
use crate::representation::RealmRepresentation;

const DIGEST: &str = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";

fn realm() -> Realm {
    Realm::new(
        RealmId::generate(),
        TenantContext::new(TenantId::generate()),
        "main".parse().unwrap(),
    )
}

fn settings(groups: &Value) -> SettingsDocument {
    serde_json::from_value(groups.clone()).unwrap()
}

fn custom() -> SettingsDocument {
    settings(&json!({
        "passwordPolicy": {"minLength": 12, "notUsername": true},
        "bruteForce": {"protection": "enabled"},
        "events": {"listeners": ["webhook"], "loginEvents": {"expirationSeconds": 3600}},
        "theme": {"layout": "centered", "seed": "#336699"},
    }))
}

fn paths(refused: &[kc_model::validation::Refused]) -> Vec<String> {
    refused
        .iter()
        .map(|refused| refused.at().to_string())
        .collect()
}

fn revoking(at: Option<i64>) -> Realm {
    let realm = realm();
    let tokens = kc_model::realm::TokenSettings {
        revoked_before: at.map(|seconds| Timestamp::from_unix_seconds(seconds).unwrap()),
        ..realm.tokens.clone()
    };
    Realm { tokens, ..realm }
}

fn revoked_before(document: Option<i64>, held: Option<i64>) -> Option<i64> {
    let tokens = TokenSettingsRepresentation {
        revoked_before: document.map(|seconds| Timestamp::from_unix_seconds(seconds).unwrap()),
        ..TokenSettingsRepresentation::read(&realm())
    };
    let document = SettingsDocument {
        tokens: Some(tokens),
        ..SettingsDocument::default()
    };
    let applied = document.apply(revoking(held)).unwrap();
    applied.tokens.revoked_before.map(Timestamp::unix_seconds)
}

fn changed(realm: &Realm) -> SettingsDocument {
    SettingsDocument::changed(realm, &self::realm())
}

#[test]
fn changed_groups_apply_to_another_realm_alike() {
    let source = custom().apply(realm()).unwrap();
    let shown = changed(&source);
    assert_eq!(
        shown,
        custom()
            .apply(realm())
            .map(|realm| changed(&realm))
            .unwrap()
    );
    let copied = shown.clone().apply(realm()).unwrap();
    assert_eq!(changed(&copied), shown);
    let members = serde_json::to_value(&shown).unwrap();
    let names: Vec<&str> = members
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(names, ["bruteForce", "events", "passwordPolicy", "theme"]);
    assert!(changed(&realm()).is_empty());
}

#[test]
fn groups_left_out_keep_the_realm_s() {
    let source = custom().apply(realm()).unwrap();
    let password_only = settings(&json!({"passwordPolicy": {"minLength": 8}}));
    let applied = password_only.apply(source.clone()).unwrap();
    assert_eq!(applied.brute_force, source.brute_force);
    assert_eq!(applied.events, source.events);
    assert_eq!(applied.theme, source.theme);
    assert_ne!(applied.credentials, source.credentials);
    assert_eq!(
        SettingsDocument::default().apply(source.clone()),
        Ok(source)
    );
}

#[test]
fn every_group_s_refusals_are_reported_at_once() {
    let refused = settings(&json!({
        "events": {"loginEvents": {"expirationSeconds": 0}},
        "theme": {"seed": "blue"},
    }))
    .apply(realm())
    .unwrap_err();
    assert_eq!(
        paths(&refused),
        ["events.loginEvents.expirationSeconds", "theme.seed"]
    );
}

#[test]
fn revocation_never_moves_back() {
    assert_eq!(revoked_before(Some(100), Some(200)), Some(200));
    assert_eq!(revoked_before(Some(300), Some(200)), Some(300));
    assert_eq!(revoked_before(None, Some(200)), Some(200));
    assert_eq!(revoked_before(Some(100), None), Some(100));
}

#[test]
fn images_stay_the_realm_s() {
    let digest = ImageDigest::parse(DIGEST).unwrap();
    let source = realm();
    let theme = kc_model::realm::ThemeSettings {
        logo: Some(digest.clone()),
        panel: Some(digest),
        ..source.theme.clone()
    };
    let source = Realm { theme, ..source };
    assert!(changed(&source).is_empty(), "images alone are no change");
    let seeded = settings(&json!({"theme": {"seed": "#336699"}}))
        .apply(source)
        .unwrap();
    let shown = changed(&seeded);
    let theme = shown.theme.clone().unwrap();
    assert_eq!((theme.logo, theme.panel), (None, None));
    assert_eq!(shown.apply(seeded.clone()).unwrap().theme, seeded.theme);
}

#[test]
fn members_are_named_as_the_vocabulary_names_them() {
    let realm = realm();
    let every = SettingsDocument {
        login: Some(LoginSettingsRepresentation::read(&realm)),
        sessions: Some(SessionSettingsRepresentation::read(&realm)),
        tokens: Some(TokenSettingsRepresentation::read(&realm)),
        brute_force: Some(BruteForceRepresentation::read(&realm)),
        password_policy: Some(PasswordPolicyRepresentation::read(&realm)),
        otp_policy: Some(OtpPolicyRepresentation::read(&realm)),
        webauthn: Some(WebAuthnSettingsRepresentation::read(&realm)),
        events: Some(EventSettingsRepresentation::read(&realm)),
        acr_levels: Some(AcrLevelsRepresentation::read(&realm)),
        account: Some(AccountSettingsRepresentation::read(&realm)),
        admin: Some(AdminSettingsRepresentation::read(&realm)),
        locales: Some(LocaleSettingsRepresentation::read(&realm)),
        security_headers: Some(SecurityHeadersRepresentation::read(&realm)),
        oauth: Some(OAuthPoliciesRepresentation::read(&realm)),
        client_policies: Some(ClientPoliciesRepresentation::read(&realm)),
        theme: Some(shown_theme(&realm)),
        user_profile: Some(UserProfileRepresentation::read(&realm)),
    };
    let shown = serde_json::to_value(&every).unwrap();
    let members: BTreeSet<&str> = shown
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    let named = BTreeSet::from([
        group::LOGIN,
        group::SESSIONS,
        group::TOKENS,
        group::BRUTE_FORCE,
        group::PASSWORD_POLICY,
        group::OTP_POLICY,
        group::WEBAUTHN,
        group::EVENTS,
        group::ACR_LEVELS,
        group::ACCOUNT,
        group::ADMIN,
        group::LOCALES,
        group::SECURITY_HEADERS,
        group::OAUTH,
        group::CLIENT_POLICIES,
        group::THEME,
        group::USER_PROFILE,
    ]);
    assert_eq!(members, named);
    assert!(SettingsDocument::default().is_empty());
}

#[test]
fn admin_step_ups_travel_and_are_checked_as_their_endpoint_checks_them() {
    let document = settings(&json!({"admin": {"stepUp": {"reauthenticationSeconds": 900}}}));
    let source = document.clone().apply(realm()).unwrap();
    assert_eq!(changed(&source).admin, document.admin);
    let refused = settings(&json!({"admin": {"stepUp": {"reauthenticationSeconds": 0}}}))
        .apply(realm())
        .unwrap_err();
    assert_eq!(paths(&refused), ["admin.stepUp.reauthenticationSeconds"]);
}

#[test]
fn documents_refuse_the_realm_and_its_settings_together() {
    let realm = realm();
    let document = RealmDocument {
        realm: RealmRepresentation {
            name: Some("other".parse().unwrap()),
            ..RealmRepresentation::from(&realm)
        },
        settings: settings(&json!({"theme": {"seed": "blue"}})),
        ..RealmDocument::naming(&RealmRepresentation::from(&realm))
    };
    let refused = document.configured(realm).unwrap_err();
    assert_eq!(paths(&refused), ["realm.name", "settings.theme.seed"]);
}

fn with_department(realm: &Realm) -> UserProfileRepresentation {
    let mut shown = serde_json::to_value(UserProfileRepresentation::read(realm)).unwrap();
    shown["attributes"]
        .as_array_mut()
        .unwrap()
        .push(json!({"name": "department"}));
    serde_json::from_value(shown).unwrap()
}

#[test]
fn user_profiles_travel_and_are_checked_as_their_endpoint_checks_them() {
    let profile = with_department(&realm());
    let document = SettingsDocument {
        user_profile: Some(profile.clone()),
        ..SettingsDocument::default()
    };
    let source = document.apply(realm()).unwrap();
    assert_eq!(changed(&source).user_profile, Some(profile));
    let doubled = settings(&json!({"userProfile": {"attributes": [
        {"name": "department"}, {"name": "department"},
    ]}}));
    let refused = doubled.apply(realm()).unwrap_err();
    assert!(
        paths(&refused)
            .iter()
            .all(|path| path.starts_with("userProfile.attributes")),
        "{:?}",
        paths(&refused)
    );
}
