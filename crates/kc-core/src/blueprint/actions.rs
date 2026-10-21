use kc_model::vocabulary::required_action::{
    CONFIGURE_RECOVERY_CODES, CONFIGURE_TOTP, DELETE_ACCOUNT, DELETE_CREDENTIAL, IDP_LINK,
    TERMS_AND_CONDITIONS, UPDATE_EMAIL, UPDATE_LOCALE, UPDATE_PASSWORD, UPDATE_PROFILE,
    VERIFY_EMAIL, VERIFY_PROFILE, WEBAUTHN_REGISTER, WEBAUTHN_REGISTER_PASSWORDLESS,
};
use kc_model::{Alias, ProviderId, RealmContext, RequiredAction, RequiredActionId};

use super::derivation_name;
use crate::vocabulary::id_namespace;

const ACTIONS: &[(&str, &str, i32, bool)] = &[
    (TERMS_AND_CONDITIONS, "Terms and Conditions", 20, false),
    (UPDATE_PROFILE, "Update Profile", 40, true),
    (VERIFY_EMAIL, "Verify Email", 50, true),
    (CONFIGURE_TOTP, "Configure OTP", 54, true),
    (UPDATE_PASSWORD, "Update Password", 57, true),
    (DELETE_ACCOUNT, "Delete Account", 60, false),
    (UPDATE_EMAIL, "Update Email", 70, false),
    (WEBAUTHN_REGISTER, "Register Security Key", 80, true),
    (WEBAUTHN_REGISTER_PASSWORDLESS, "Register Passkey", 90, true),
    (VERIFY_PROFILE, "Verify Profile", 100, true),
    (DELETE_CREDENTIAL, "Delete Credential", 110, true),
    (IDP_LINK, "Link Identity Provider", 120, true),
    (
        CONFIGURE_RECOVERY_CODES,
        "Recovery Authentication Codes",
        130,
        true,
    ),
    (UPDATE_LOCALE, "Update User Locale", 1000, true),
];

pub(super) fn built_in_actions(realm: RealmContext) -> Vec<RequiredAction> {
    ACTIONS
        .iter()
        .map(|&(alias, name, priority, enabled)| {
            let action = RequiredAction::new(
                RequiredActionId::derived(
                    realm.realm_id(),
                    &derivation_name(id_namespace::REQUIRED_ACTION, alias),
                ),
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
