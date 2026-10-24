use kc_core::user_profile::{
    AttributeChanges, FieldErrorKind, ProfileContext, ProfileTarget, UserProfile, validate_profile,
};
use kc_model::realm::{AttributeDefinition, ProfileRole, UserProfileConfig};
use kc_model::vocabulary::attribute::{EMAIL, FIRST_NAME, LAST_NAME, USERNAME};
use kc_model::{Email, Realm, RealmId, TenantContext, TenantId, User, Username, Violation};

use crate::{
    attribute, changes, config_with, editable_username, email_as_username, error, errors_of, jane,
    login, new_user, permissions, registration, validate,
};

fn default_config() -> UserProfileConfig {
    UserProfileConfig::default()
}

fn email_of(user: &User) -> Option<(&str, bool)> {
    user.email
        .as_ref()
        .map(|email| (email.address.as_str(), email.verified))
}

#[test]
fn registration_creates_a_user() {
    let target = new_user();
    let update = validate(
        &default_config(),
        &login(),
        ProfileContext::Registration,
        target,
        &changes(&[
            (USERNAME, &[" Jane.Doe "]),
            (EMAIL, &["Jane@Example.COM"]),
            (FIRST_NAME, &["Jane"]),
            (LAST_NAME, &["Doe"]),
        ]),
    )
    .unwrap();
    let ProfileTarget::New(new) = target else {
        unreachable!()
    };
    let user = update.user();
    assert_eq!(user.id, new.id);
    assert_eq!(
        (user.tenant_id, user.realm_id),
        (new.realm.tenant_id(), new.realm.realm_id())
    );
    assert_eq!(user.created_at, new.created_at);
    assert_eq!(user.username, "jane.doe");
    assert_eq!(email_of(user), Some(("jane@example.com", false)));
    assert_eq!(user.first_name.as_deref(), Some("Jane"));
    assert_eq!(user.last_name.as_deref(), Some("Doe"));
    assert!(user.attributes.is_empty());
    assert!(user.enabled);
    assert_eq!(
        update
            .changed()
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>(),
        [EMAIL, FIRST_NAME, LAST_NAME, USERNAME]
    );
}

#[test]
fn registration_reports_every_missing_attribute() {
    let result = validate(
        &default_config(),
        &login(),
        ProfileContext::Registration,
        new_user(),
        &changes(&[(USERNAME, &["  "]), (FIRST_NAME, &[""])]),
    );
    assert_eq!(
        errors_of(result),
        [
            error(USERNAME, FieldErrorKind::Required),
            error(EMAIL, FieldErrorKind::Required),
            error(FIRST_NAME, FieldErrorKind::Required),
            error(LAST_NAME, FieldErrorKind::Required),
        ]
    );
}

#[test]
fn admins_create_users_with_a_username_only() {
    let update = validate(
        &default_config(),
        &login(),
        ProfileContext::Admin,
        new_user(),
        &changes(&[(USERNAME, &["service-desk"])]),
    )
    .unwrap();
    assert_eq!(update.user().username, "service-desk");
    assert_eq!(update.user().email, None);
    assert_eq!(update.user().first_name, None);
}

#[test]
fn unchanged_submissions_change_nothing() {
    let user = jane();
    for (context, login) in [
        (ProfileContext::UpdateProfile, login()),
        (ProfileContext::Account, login()),
        (ProfileContext::Admin, login()),
        (ProfileContext::Account, editable_username()),
    ] {
        let update = validate(
            &default_config(),
            &login,
            context,
            ProfileTarget::Existing(&user),
            &registration(),
        )
        .unwrap();
        assert_eq!(update.user(), &user, "{context:?}");
        assert!(update.changed().is_empty(), "{context:?}");
    }
}

#[test]
fn updates_apply_to_the_current_user() {
    let user = jane().with_attribute("legacy", ["kept".to_owned()]);
    let update = validate(
        &default_config(),
        &login(),
        ProfileContext::UpdateProfile,
        ProfileTarget::Existing(&user),
        &changes(&[(FIRST_NAME, &["Janet"])]),
    )
    .unwrap();
    assert_eq!(
        update.user(),
        &User {
            first_name: Some("Janet".to_owned()),
            ..user.clone()
        }
    );
    assert!(update.is_changed(FIRST_NAME));
    assert!(!update.is_changed(LAST_NAME));
    assert_eq!(update.into_user().attribute("legacy"), Some("kept"));
}

#[test]
fn self_service_updates_reset_email_verification() {
    let user = jane();
    let new_email = changes(&[(EMAIL, &["janet@example.com"])]);
    let verified_after = |context| {
        validate(
            &default_config(),
            &login(),
            context,
            ProfileTarget::Existing(&user),
            &new_email,
        )
        .unwrap()
        .user()
        .email
        .as_ref()
        .map(|email| email.verified)
    };
    assert_eq!(verified_after(ProfileContext::UpdateProfile), Some(false));
    assert_eq!(verified_after(ProfileContext::Account), Some(false));
    assert_eq!(verified_after(ProfileContext::Admin), Some(true));
    let same_email = validate(
        &default_config(),
        &login(),
        ProfileContext::Account,
        ProfileTarget::Existing(&user),
        &changes(&[(EMAIL, &[" JANE@example.com"])]),
    )
    .unwrap();
    assert_eq!(
        email_of(same_email.user()),
        Some(("jane@example.com", true))
    );
}

#[test]
fn required_attributes_cannot_be_cleared_but_optional_ones_can() {
    let user = jane();
    let clear = changes(&[(LAST_NAME, &[]), (EMAIL, &[""])]);
    assert_eq!(
        errors_of(validate(
            &default_config(),
            &login(),
            ProfileContext::Account,
            ProfileTarget::Existing(&user),
            &clear,
        )),
        [
            error(EMAIL, FieldErrorKind::Required),
            error(LAST_NAME, FieldErrorKind::Required)
        ]
    );
    let cleared = validate(
        &default_config(),
        &login(),
        ProfileContext::Admin,
        ProfileTarget::Existing(&user),
        &clear,
    )
    .unwrap();
    assert_eq!(cleared.user().last_name, None);
    assert_eq!(cleared.user().email, None);
    assert_eq!(
        cleared
            .changed()
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>(),
        [EMAIL, LAST_NAME]
    );
}

#[test]
fn incomplete_profiles_must_be_completed_in_self_service() {
    let user = User {
        last_name: None,
        ..jane()
    };
    let target = ProfileTarget::Existing(&user);
    assert_eq!(
        errors_of(validate(
            &default_config(),
            &login(),
            ProfileContext::UpdateProfile,
            target,
            &AttributeChanges::new(),
        )),
        [error(LAST_NAME, FieldErrorKind::Required)]
    );
    assert!(
        validate(
            &default_config(),
            &login(),
            ProfileContext::Admin,
            target,
            &AttributeChanges::new(),
        )
        .is_ok()
    );
}

#[test]
fn usernames_change_only_where_allowed() {
    let user = jane();
    let rename = changes(&[(USERNAME, &["Janet"])]);
    let (fixed, editable) = (login(), editable_username());
    let result = |login, context| {
        validate(
            &default_config(),
            login,
            context,
            ProfileTarget::Existing(&user),
            &rename,
        )
    };
    for context in [
        ProfileContext::UpdateProfile,
        ProfileContext::Account,
        ProfileContext::Admin,
    ] {
        let errors = result(&fixed, context).unwrap_err();
        assert_eq!(errors.len(), 1);
        assert_eq!(errors[0].kind(), &FieldErrorKind::ReadOnly);
        assert_eq!(errors[0].key(), "readOnlyUsernameMessage");
        let renamed = result(&editable, context).unwrap();
        assert_eq!(renamed.user().username, "janet");
        assert!(renamed.is_changed(USERNAME));
    }
}

#[test]
fn email_as_username_derives_the_username() {
    let registered = validate(
        &default_config(),
        &email_as_username(false),
        ProfileContext::Registration,
        new_user(),
        &changes(&[
            (EMAIL, &["Jane@Example.com"]),
            (FIRST_NAME, &["Jane"]),
            (LAST_NAME, &["Doe"]),
        ]),
    )
    .unwrap();
    assert_eq!(registered.user().username, "jane@example.com");
    assert_eq!(
        email_of(registered.user()),
        Some(("jane@example.com", false))
    );

    let user = registered.into_user();
    let moved = validate(
        &default_config(),
        &email_as_username(true),
        ProfileContext::Account,
        ProfileTarget::Existing(&user),
        &changes(&[
            (EMAIL, &["janet@example.com"]),
            (USERNAME, &["jane@example.com"]),
        ]),
    )
    .unwrap();
    assert_eq!(moved.user().username, "janet@example.com");
    assert!(moved.is_changed(USERNAME) && moved.is_changed(EMAIL));

    assert_eq!(
        errors_of(validate(
            &default_config(),
            &email_as_username(true),
            ProfileContext::Account,
            ProfileTarget::Existing(&user),
            &changes(&[(USERNAME, &["someone"])]),
        )),
        [error(USERNAME, FieldErrorKind::ReadOnly)]
    );
    assert_eq!(
        errors_of(validate(
            &default_config(),
            &email_as_username(false),
            ProfileContext::Account,
            ProfileTarget::Existing(&user),
            &changes(&[(EMAIL, &["janet@example.com"])]),
        )),
        [error(EMAIL, FieldErrorKind::ReadOnly)]
    );
}

#[test]
fn email_as_username_requires_an_email() {
    assert_eq!(
        errors_of(validate(
            &default_config(),
            &email_as_username(false),
            ProfileContext::Admin,
            new_user(),
            &AttributeChanges::new(),
        )),
        [error(EMAIL, FieldErrorKind::Required)]
    );
}

#[test]
fn identity_values_must_fit_their_types() {
    let config = UserProfileConfig {
        attributes: vec![attribute(USERNAME), attribute(EMAIL)],
        ..default_config()
    };
    assert_eq!(
        errors_of(validate(
            &config,
            &login(),
            ProfileContext::Admin,
            new_user(),
            &changes(&[(USERNAME, &["new\u{7}user"]), (EMAIL, &["not-an-email"])]),
        )),
        [
            error(USERNAME, FieldErrorKind::UsernameCharacters),
            error(EMAIL, FieldErrorKind::Email)
        ]
    );
    let long_local_part = format!("{}@example.com", "a".repeat(64));
    let long_address = format!("{}@{}.com", "a".repeat(64), "b".repeat(190));
    assert!(
        validate(
            &config,
            &login(),
            ProfileContext::Admin,
            new_user(),
            &changes(&[(USERNAME, &["ok"]), (EMAIL, &[&long_local_part])]),
        )
        .is_ok()
    );
    assert_eq!(
        errors_of(validate(
            &config,
            &login(),
            ProfileContext::Admin,
            new_user(),
            &changes(&[(USERNAME, &["ok"]), (EMAIL, &[&long_address])]),
        )),
        [error(EMAIL, FieldErrorKind::Email)]
    );
}

#[test]
fn realms_supply_their_profile() {
    let realm = Realm::new(
        RealmId::generate(),
        TenantContext::new(TenantId::generate()),
        "acme".parse().unwrap(),
    );
    let realm = Realm {
        user_profile: config_with([AttributeDefinition {
            permissions: permissions(&[ProfileRole::Admin], &[ProfileRole::Admin]),
            ..attribute("employeeNumber")
        }]),
        ..realm
    };
    let profile = UserProfile::for_realm(&realm, ProfileContext::Registration);
    assert_eq!(profile.context(), ProfileContext::Registration);
    let update = validate_profile(&profile, new_user(), &registration()).unwrap();
    assert_eq!(update.user().username, Username::parse("jane").unwrap());
    assert_eq!(
        update.user().email_address(),
        Some(&Email::parse("jane@example.com").unwrap())
    );
    assert_eq!(
        errors_of(validate_profile(
            &profile,
            new_user(),
            &registration().with("employeeNumber", ["42"]),
        )),
        [error("employeeNumber", FieldErrorKind::ReadOnly)]
    );
}
