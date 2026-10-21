use kc_model::{Alias, ProviderId, RealmContext, RequiredAction, RequiredActionId};

const ACTIONS: &[(&str, &str, i32, bool)] = &[
    ("terms-and-conditions", "Terms and Conditions", 20, false),
    ("update-profile", "Update Profile", 40, true),
    ("verify-email", "Verify Email", 50, true),
    ("configure-totp", "Configure OTP", 54, true),
    ("update-password", "Update Password", 57, true),
    ("delete-account", "Delete Account", 60, false),
    ("update-email", "Update Email", 70, false),
    ("webauthn-register", "Register Security Key", 80, true),
    (
        "webauthn-register-passwordless",
        "Register Passkey",
        90,
        true,
    ),
    ("verify-profile", "Verify Profile", 100, true),
    ("delete-credential", "Delete Credential", 110, true),
    ("idp-link", "Link Identity Provider", 120, true),
    (
        "configure-recovery-codes",
        "Recovery Authentication Codes",
        130,
        true,
    ),
    ("update-locale", "Update User Locale", 1000, true),
];

pub(super) fn built_in_actions(realm: RealmContext) -> Vec<RequiredAction> {
    ACTIONS
        .iter()
        .map(|&(alias, name, priority, enabled)| {
            let action = RequiredAction::new(
                RequiredActionId::derived(realm.realm_id(), &format!("required-action:{alias}")),
                realm,
                Alias::parse(alias).expect("built-in aliases are valid"),
                name,
                ProviderId::parse(alias).expect("built-in provider ids are valid"),
            )
            .with_priority(priority);
            if enabled { action } else { action.disabled() }
        })
        .collect()
}
