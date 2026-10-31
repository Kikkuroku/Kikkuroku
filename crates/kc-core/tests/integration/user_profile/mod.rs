mod access;
mod identity;
mod properties;
mod unmanaged;
mod validations;

use std::collections::BTreeSet;

use chrono::{TimeZone, Utc};
use kc_core::user_profile::{
    AttributeChanges, FieldError, FieldErrorKind, NewUser, ProfileContext, ProfileTarget,
    ProfileUpdate, UserProfile,
};
use kc_model::realm::{
    AttributeDefinition, AttributePermissions, EmailUsage, LoginSettings, ProfileRole,
    UserProfileConfig,
};
use kc_model::vocabulary::attribute::{EMAIL, FIRST_NAME, LAST_NAME, USERNAME};
use kc_model::{RealmContext, RealmId, ScopeName, TenantContext, TenantId, User, UserId};

pub(crate) const ALL_CONTEXTS: [ProfileContext; 5] = [
    ProfileContext::Registration,
    ProfileContext::UpdateProfile,
    ProfileContext::Account,
    ProfileContext::Admin,
    ProfileContext::IdentityProviderFirstLogin,
];

pub(crate) fn realm() -> RealmContext {
    TenantContext::new(TenantId::generate()).realm(RealmId::generate())
}

pub(crate) fn new_user() -> ProfileTarget<'static> {
    ProfileTarget::New(NewUser {
        id: UserId::generate(),
        realm: realm(),
        created_at: Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap(),
    })
}

pub(crate) fn jane() -> User {
    User::new(
        UserId::generate(),
        realm(),
        "jane".parse().unwrap(),
        Utc.with_ymd_and_hms(2025, 1, 1, 0, 0, 0).unwrap(),
    )
    .with_email("jane@example.com".parse().unwrap(), true)
    .with_name("Jane", "Doe")
}

pub(crate) fn login() -> LoginSettings {
    LoginSettings::default()
}

pub(crate) fn email_as_username(edit_username: bool) -> LoginSettings {
    LoginSettings {
        email: EmailUsage::AsUsername,
        edit_username,
        ..LoginSettings::default()
    }
}

pub(crate) fn editable_username() -> LoginSettings {
    LoginSettings {
        edit_username: true,
        ..LoginSettings::default()
    }
}

/// The default profile followed by `extra`.
pub(crate) fn config_with(
    extra: impl IntoIterator<Item = AttributeDefinition>,
) -> UserProfileConfig {
    let config = UserProfileConfig::default();
    UserProfileConfig {
        attributes: config.attributes.into_iter().chain(extra).collect(),
        ..config
    }
}

pub(crate) fn attribute(name: &'static str) -> AttributeDefinition {
    AttributeDefinition::new(name, name)
}

pub(crate) fn permissions(view: &[ProfileRole], edit: &[ProfileRole]) -> AttributePermissions {
    AttributePermissions {
        view: view.iter().copied().collect(),
        edit: edit.iter().copied().collect(),
    }
}

pub(crate) fn scopes(names: &[&str]) -> BTreeSet<ScopeName> {
    names.iter().map(|name| name.parse().unwrap()).collect()
}

pub(crate) fn changes(entries: &[(&str, &[&str])]) -> AttributeChanges {
    entries
        .iter()
        .fold(AttributeChanges::new(), |changes, (name, values)| {
            changes.with(*name, values.iter().copied())
        })
}

/// Complete registration data for the default profile.
pub(crate) fn registration() -> AttributeChanges {
    changes(&[
        (USERNAME, &["jane"]),
        (EMAIL, &["jane@example.com"]),
        (FIRST_NAME, &["Jane"]),
        (LAST_NAME, &["Doe"]),
    ])
}

pub(crate) fn errors_of(
    result: Result<ProfileUpdate, Vec<FieldError>>,
) -> Vec<(String, FieldErrorKind)> {
    result
        .expect_err("validation should fail")
        .into_iter()
        .map(|error| (error.attribute().to_owned(), error.kind().clone()))
        .collect()
}

pub(crate) fn error(attribute: &str, kind: FieldErrorKind) -> (String, FieldErrorKind) {
    (attribute.to_owned(), kind)
}

pub(crate) fn validate(
    config: &UserProfileConfig,
    login: &LoginSettings,
    context: ProfileContext,
    target: ProfileTarget<'_>,
    changes: &AttributeChanges,
) -> Result<ProfileUpdate, Vec<FieldError>> {
    UserProfile::new(config, login, context).validate(target, changes)
}
