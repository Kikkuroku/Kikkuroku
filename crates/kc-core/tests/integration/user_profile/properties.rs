use std::collections::BTreeSet;

use chrono::{TimeZone, Utc};
use kc_core::user_profile::{
    AttributeChanges, FieldErrorKind, NewUser, ProfileContext, ProfileTarget, ProfileUpdate,
    UserProfile,
};
use kc_model::realm::{
    AttributeDefinition, EmailUsage, LoginSettings, UserProfileConfig, Validation,
};
use kc_model::vocabulary::attribute::{EMAIL, FIRST_NAME, LAST_NAME, LOCALE, USERNAME};
use kc_model::{User, UserId};
use proptest::prelude::*;

use super::{attribute, changes, config_with, error, errors_of, jane, realm, validate};

const UNMANAGED: &str = "nickname";

fn username() -> impl Strategy<Value = String> {
    "[a-z][a-z0-9._-]{2,20}"
}

fn email() -> impl Strategy<Value = String> {
    r"[a-z]{1,10}(\.[a-z]{1,5})?@[a-z]{1,10}\.(com|org|pl)"
}

fn person_name() -> impl Strategy<Value = String> {
    "[A-Z][a-z]{1,15}"
}

/// Valid and invalid values alike.
fn any_value() -> impl Strategy<Value = String> {
    prop_oneof![
        username(),
        email(),
        person_name(),
        r"\PC{0,8}",
        Just(String::new()),
        Just("  ".to_owned()),
    ]
}

fn existing_context() -> impl Strategy<Value = ProfileContext> {
    prop::sample::select(vec![
        ProfileContext::UpdateProfile,
        ProfileContext::Account,
        ProfileContext::Admin,
    ])
}

fn login_settings() -> impl Strategy<Value = LoginSettings> {
    let usage = prop::sample::select(vec![
        EmailUsage::AsUsername,
        EmailUsage::Shared,
        EmailUsage::default(),
    ]);
    (any::<bool>(), usage).prop_map(|(edit_username, email)| LoginSettings {
        edit_username,
        email,
        ..LoginSettings::default()
    })
}

fn any_changes() -> impl Strategy<Value = AttributeChanges> {
    let names = prop::sample::select(vec![USERNAME, EMAIL, FIRST_NAME, LAST_NAME, UNMANAGED]);
    prop::collection::btree_map(names, prop::collection::vec(any_value(), 0..3), 0..5).prop_map(
        |entries| {
            entries
                .into_iter()
                .map(|(name, values)| (name.to_owned(), values))
                .collect()
        },
    )
}

fn is_email_username(login: &LoginSettings) -> bool {
    login.email == EmailUsage::AsUsername
}

/// A complete user consistent with `login`.
fn user(login: &LoginSettings, username: &str, email: &str, first: &str, last: &str) -> User {
    let username = if is_email_username(login) {
        email
    } else {
        username
    };
    User::new(
        UserId::generate(),
        realm(),
        username.parse().unwrap(),
        Utc.with_ymd_and_hms(2025, 1, 1, 0, 0, 0).unwrap(),
    )
    .with_email(email.parse().unwrap(), true)
    .with_name(first, last)
}

fn submitted_profile(user: &User) -> AttributeChanges {
    let email = user
        .email_address()
        .map(ToString::to_string)
        .unwrap_or_default();
    changes(&[
        (USERNAME, &[user.username.as_str()]),
        (EMAIL, &[&email]),
        (
            FIRST_NAME,
            &[user.first_name.as_deref().unwrap_or_default()],
        ),
        (LAST_NAME, &[user.last_name.as_deref().unwrap_or_default()]),
    ])
}

fn without(changes: &AttributeChanges, excluded: &str) -> AttributeChanges {
    changes
        .names()
        .filter(|name| *name != excluded)
        .map(|name| {
            (
                name.to_owned(),
                changes.get(name).unwrap_or_default().to_vec(),
            )
        })
        .collect()
}

fn admin_errors(definition: AttributeDefinition, value: &str) -> Vec<(String, FieldErrorKind)> {
    let name = definition.name.to_string();
    let config = config_with([definition]);
    let user = jane();
    validate(
        &config,
        &LoginSettings::default(),
        ProfileContext::Admin,
        ProfileTarget::Existing(&user),
        &changes(&[(name.as_str(), &[value])]),
    )
    .err()
    .unwrap_or_default()
    .into_iter()
    .map(|error| (error.attribute().to_owned(), error.kind().clone()))
    .collect()
}

proptest! {
    #[test]
    fn resubmitting_the_current_profile_changes_nothing(
        login in login_settings(),
        context in existing_context(),
        username in username(),
        email in email(),
        first in person_name(),
        last in person_name(),
    ) {
        let user = user(&login, &username, &email, &first, &last);
        let update = validate(
            &UserProfileConfig::default(),
            &login,
            context,
            ProfileTarget::Existing(&user),
            &submitted_profile(&user),
        );
        prop_assert!(update.is_ok(), "{:?}", update);
        let update = update.unwrap();
        prop_assert_eq!(update.user(), &user);
        prop_assert!(update.changed().is_empty());
    }

    #[test]
    fn updates_are_idempotent(
        login in login_settings(),
        context in existing_context(),
        submitted in any_changes(),
    ) {
        let submitted = if is_email_username(&login) {
            without(&submitted, USERNAME)
        } else {
            submitted
        };
        let user = user(&login, "jane", "jane@example.com", "Jane", "Doe");
        let config = UserProfileConfig::default();
        if let Ok(first) = validate(&config, &login, context, ProfileTarget::Existing(&user), &submitted) {
            let again = validate(
                &config,
                &login,
                context,
                ProfileTarget::Existing(first.user()),
                &submitted,
            );
            prop_assert!(again.is_ok(), "{:?}", again);
            let again = again.unwrap();
            prop_assert_eq!(again.user(), first.user());
            prop_assert!(again.changed().is_empty());
        }
    }

    #[test]
    fn outcomes_only_concern_submitted_or_editable_attributes(
        login in login_settings(),
        context in existing_context(),
        submitted in any_changes(),
    ) {
        let user = user(&login, "jane", "jane@example.com", "Jane", "Doe");
        let config = UserProfileConfig::default();
        let profile = UserProfile::new(&config, &login, context);
        let target = ProfileTarget::Existing(&user);
        let editable: BTreeSet<String> = profile
            .attributes(target)
            .into_iter()
            .filter(|attribute| attribute.access.is_editable())
            .map(|attribute| attribute.name().to_owned())
            .collect();
        match profile.validate(target, &submitted) {
            Ok(update) => {
                for name in update.changed() {
                    let derived = is_email_username(&login) && name == USERNAME;
                    prop_assert!(submitted.get(name).is_some() || derived, "{name} changed");
                }
            }
            Err(errors) => {
                for error in errors {
                    let name = error.attribute();
                    prop_assert!(submitted.get(name).is_some() || editable.contains(name));
                    if !editable.contains(name) {
                        prop_assert!(matches!(
                            error.kind(),
                            FieldErrorKind::ReadOnly | FieldErrorKind::UnknownAttribute
                        ));
                    }
                }
            }
        }
    }

    #[test]
    fn identities_ignore_case_and_surrounding_whitespace(
        username in username(),
        email in email(),
        first in person_name(),
        last in person_name(),
    ) {
        let target = ProfileTarget::New(NewUser {
            id: UserId::generate(),
            realm: realm(),
            created_at: Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap(),
        });
        let register = |username: &str, email: &str| {
            validate(
                &UserProfileConfig::default(),
                &LoginSettings::default(),
                ProfileContext::Registration,
                target,
                &changes(&[
                    (USERNAME, &[username]),
                    (EMAIL, &[email]),
                    (FIRST_NAME, &[&first]),
                    (LAST_NAME, &[&last]),
                ]),
            )
            .map(ProfileUpdate::into_user)
        };
        let noisy_username = format!(" {}\t", username.to_uppercase());
        let noisy_email = format!("  {} ", email.to_uppercase());
        let plain = register(&username, &email);
        prop_assert!(plain.is_ok(), "{:?}", plain);
        prop_assert_eq!(register(&noisy_username, &noisy_email), plain);
    }

    #[test]
    fn lengths_count_trimmed_characters(value in r"\PC{1,12}", min in 0u32..6, extra in 0u32..6) {
        prop_assume!(!value.trim().is_empty());
        let max = min + extra;
        let length = u32::try_from(value.trim().chars().count()).unwrap();
        let errors = admin_errors(
            attribute("code").validated_by([Validation::Length { min: Some(min), max: Some(max) }]),
            &value,
        );
        prop_assert_eq!(errors.is_empty(), (min..=max).contains(&length), "{:?}", errors);
    }

    #[test]
    fn integers_respect_their_bounds(number in any::<i64>(), a in any::<i64>(), b in any::<i64>()) {
        let (min, max) = (a.min(b), a.max(b));
        let errors = admin_errors(
            attribute("age").validated_by([Validation::Integer { min: Some(min), max: Some(max) }]),
            &number.to_string(),
        );
        prop_assert_eq!(errors.is_empty(), (min..=max).contains(&number), "{:?}", errors);
    }

    #[test]
    fn unknown_attributes_are_rejected(
        name in "[a-z][a-zA-Z0-9]{0,10}",
        value in "[a-z]{1,5}",
        context in existing_context(),
    ) {
        prop_assume!(![USERNAME, EMAIL, FIRST_NAME, LAST_NAME, LOCALE].contains(&name.as_str()));
        let user = jane();
        let result = validate(
            &UserProfileConfig::default(),
            &LoginSettings::default(),
            context,
            ProfileTarget::Existing(&user),
            &changes(&[(name.as_str(), &[value.as_str()])]),
        );
        prop_assert_eq!(errors_of(result), [error(&name, FieldErrorKind::UnknownAttribute)]);
    }
}
