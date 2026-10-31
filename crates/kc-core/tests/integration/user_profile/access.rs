use std::collections::BTreeSet;

use kc_core::user_profile::{Access, FieldErrorKind, ProfileContext, ProfileTarget, UserProfile};
use kc_model::realm::{
    AttributeDefinition, AttributeRequirement, Localization, LoginSettings, ProfileRole,
    UnmanagedAttributes, UserProfileConfig,
};
use kc_model::vocabulary::attribute::{EMAIL, FIRST_NAME, LAST_NAME, LOCALE, USERNAME};
use kc_model::{ClientId, UserOrigin};

use super::{
    ALL_CONTEXTS, attribute, changes, config_with, editable_username, email_as_username, error,
    errors_of, jane, login, new_user, permissions, scopes,
};

fn access_map(
    config: &UserProfileConfig,
    login: &LoginSettings,
    context: ProfileContext,
    target: ProfileTarget<'_>,
) -> Vec<(String, Access)> {
    UserProfile::new(config, login, context)
        .attributes(target)
        .into_iter()
        .map(|attribute| (attribute.name().to_owned(), attribute.access))
        .collect()
}

fn access_of(
    config: &UserProfileConfig,
    login: &LoginSettings,
    context: ProfileContext,
    target: ProfileTarget<'_>,
    name: &str,
) -> Option<Access> {
    access_map(config, login, context, target)
        .into_iter()
        .find(|(attribute, _)| attribute == name)
        .map(|(_, access)| access)
}

fn identity_access(
    login: &LoginSettings,
    context: ProfileContext,
    target: ProfileTarget<'_>,
) -> [Option<Access>; 4] {
    let config = UserProfileConfig::default();
    [USERNAME, EMAIL, FIRST_NAME, LAST_NAME]
        .map(|name| access_of(&config, login, context, target, name))
}

#[test]
fn default_profile_per_context() {
    use Access::{Hidden, Optional, ReadOnly, Required};
    let user = jane();
    let existing = ProfileTarget::Existing(&user);
    let expected = [
        (ProfileContext::Registration, new_user(), [Required; 4]),
        (
            ProfileContext::IdentityProviderFirstLogin,
            new_user(),
            [Required; 4],
        ),
        (
            ProfileContext::UpdateProfile,
            existing,
            [Hidden, Required, Required, Required],
        ),
        (
            ProfileContext::Account,
            existing,
            [ReadOnly, Required, Required, Required],
        ),
        (
            ProfileContext::Admin,
            existing,
            [ReadOnly, Optional, Optional, Optional],
        ),
        (
            ProfileContext::Admin,
            new_user(),
            [Required, Optional, Optional, Optional],
        ),
    ];
    for (context, target, access) in expected {
        assert_eq!(
            identity_access(&login(), context, target),
            access.map(Some),
            "{context:?}"
        );
    }
}

#[test]
fn attributes_keep_the_configured_order() {
    let config = config_with([attribute("department"), attribute("phone")]);
    let names: Vec<String> = access_map(&config, &login(), ProfileContext::Admin, new_user())
        .into_iter()
        .map(|(name, _)| name)
        .collect();
    assert_eq!(
        names,
        [
            USERNAME,
            EMAIL,
            FIRST_NAME,
            LAST_NAME,
            "department",
            "phone"
        ]
    );
}

#[test]
fn editable_usernames() {
    use Access::Required;
    let user = jane();
    let existing = ProfileTarget::Existing(&user);
    for context in [
        ProfileContext::UpdateProfile,
        ProfileContext::Account,
        ProfileContext::Admin,
    ] {
        assert_eq!(
            identity_access(&editable_username(), context, existing)[0],
            Some(Required),
            "{context:?}"
        );
    }
}

#[test]
fn email_as_username_hides_or_fixes_the_username() {
    use Access::{Hidden, Optional, ReadOnly, Required};
    let user = jane();
    let existing = ProfileTarget::Existing(&user);
    let fixed = email_as_username(false);
    let editable = email_as_username(true);
    let expected = [
        (
            &fixed,
            ProfileContext::Registration,
            new_user(),
            [Hidden, Required],
        ),
        (
            &fixed,
            ProfileContext::IdentityProviderFirstLogin,
            new_user(),
            [Hidden, Required],
        ),
        (
            &fixed,
            ProfileContext::UpdateProfile,
            existing,
            [Hidden, Hidden],
        ),
        (
            &fixed,
            ProfileContext::Account,
            existing,
            [ReadOnly, ReadOnly],
        ),
        (
            &fixed,
            ProfileContext::Admin,
            existing,
            [ReadOnly, Required],
        ),
        (
            &editable,
            ProfileContext::UpdateProfile,
            existing,
            [Hidden, Required],
        ),
        (
            &editable,
            ProfileContext::Account,
            existing,
            [ReadOnly, Required],
        ),
    ];
    for (login, context, target, [username, email]) in expected {
        let access = identity_access(login, context, target);
        assert_eq!(
            [access[0], access[1]],
            [Some(username), Some(email)],
            "{context:?} {login:?}"
        );
    }
    assert_eq!(
        identity_access(&login(), ProfileContext::Admin, existing)[1],
        Some(Optional)
    );
}

#[test]
fn permissions_decide_visibility_and_editing() {
    use Access::{Hidden, Optional, ReadOnly};
    use ProfileRole::{Admin, User};
    let config = config_with([
        AttributeDefinition {
            permissions: permissions(&[Admin], &[Admin]),
            ..attribute("internal")
        },
        AttributeDefinition {
            permissions: permissions(&[User, Admin], &[Admin]),
            ..attribute("badge")
        },
        AttributeDefinition {
            permissions: permissions(&[], &[User]),
            ..attribute("nickname")
        },
        AttributeDefinition {
            permissions: permissions(&[], &[]),
            ..attribute("nobody")
        },
    ]);
    let user = jane();
    let existing = ProfileTarget::Existing(&user);
    let of = |context, name| access_of(&config, &login(), context, existing, name);
    let expected = [
        ("internal", Hidden, Optional),
        ("badge", ReadOnly, Optional),
        ("nickname", Optional, Hidden),
        ("nobody", Hidden, Hidden),
    ];
    for (name, account, admin) in expected {
        assert_eq!(of(ProfileContext::Account, name), Some(account), "{name}");
        assert_eq!(of(ProfileContext::Admin, name), Some(admin), "{name}");
    }
}

#[test]
fn identity_attributes_without_permissions_are_open() {
    let config = UserProfileConfig {
        attributes: UserProfileConfig::default()
            .attributes
            .into_iter()
            .map(|definition| AttributeDefinition {
                permissions: permissions(&[], &[]),
                ..definition
            })
            .collect(),
        ..UserProfileConfig::default()
    };
    let user = jane();
    let of = |name| {
        access_of(
            &config,
            &editable_username(),
            ProfileContext::Account,
            ProfileTarget::Existing(&user),
            name,
        )
    };
    assert_eq!(of(USERNAME), Some(Access::Required));
    assert_eq!(of(EMAIL), Some(Access::Required));
    assert_eq!(of(FIRST_NAME), Some(Access::Hidden));
}

#[test]
fn new_users_can_always_set_their_username() {
    use ProfileRole::Admin;
    let config = UserProfileConfig {
        attributes: UserProfileConfig::default()
            .attributes
            .into_iter()
            .map(|definition| AttributeDefinition {
                permissions: permissions(&[Admin], &[Admin]),
                ..definition
            })
            .collect(),
        ..UserProfileConfig::default()
    };
    let of = |login: &LoginSettings, name| {
        access_of(
            &config,
            login,
            ProfileContext::Registration,
            new_user(),
            name,
        )
    };
    assert_eq!(of(&login(), USERNAME), Some(Access::Required));
    assert_eq!(of(&login(), EMAIL), Some(Access::Hidden));
    assert_eq!(of(&email_as_username(false), EMAIL), Some(Access::Required));
}

#[test]
fn scope_selectors_hide_attributes_outside_the_admin_context() {
    let config = config_with([AttributeDefinition {
        selector: Some(scopes(&["phone"])),
        ..attribute("phoneNumber")
    }]);
    let with_phone = scopes(&["openid", "phone"]);
    let without_phone = scopes(&["openid"]);
    let present = |context, scopes| {
        UserProfile::new(&config, &login(), context)
            .with_requested_scopes(scopes)
            .attributes(new_user())
            .iter()
            .any(|attribute| attribute.name() == "phoneNumber")
    };
    for context in ALL_CONTEXTS {
        assert!(present(context, &with_phone), "{context:?}");
        assert_eq!(
            present(context, &without_phone),
            context == ProfileContext::Admin,
            "{context:?}"
        );
    }
}

#[test]
fn scope_requirements_apply_outside_the_admin_context() {
    let config = config_with([AttributeDefinition {
        required: Some(AttributeRequirement {
            roles: [ProfileRole::Admin].into(),
            scopes: scopes(&["profile"]),
        }),
        ..attribute("nickname")
    }]);
    let requested = scopes(&["profile"]);
    let none = scopes(&[]);
    let of = |context, scopes| {
        UserProfile::new(&config, &login(), context)
            .with_requested_scopes(scopes)
            .attributes(new_user())
            .into_iter()
            .find(|attribute| attribute.name() == "nickname")
            .map(|attribute| attribute.access)
    };
    assert_eq!(
        of(ProfileContext::Registration, &requested),
        Some(Access::Required)
    );
    assert_eq!(
        of(ProfileContext::Registration, &none),
        Some(Access::Optional)
    );
    assert_eq!(
        of(ProfileContext::Account, &requested),
        Some(Access::Required)
    );
    assert_eq!(
        of(ProfileContext::Admin, &requested),
        Some(Access::Optional)
    );
}

#[test]
fn role_requirements() {
    let required = |roles: &[ProfileRole]| {
        config_with([AttributeDefinition {
            required: Some(AttributeRequirement {
                roles: roles.iter().copied().collect(),
                scopes: scopes(&[]),
            }),
            ..attribute("nickname")
        }])
    };
    let of = |config: &UserProfileConfig, context| {
        access_of(config, &login(), context, new_user(), "nickname")
    };
    let always = required(&[]);
    let admins = required(&[ProfileRole::Admin]);
    assert_eq!(
        of(&always, ProfileContext::Registration),
        Some(Access::Required)
    );
    assert_eq!(of(&always, ProfileContext::Admin), Some(Access::Required));
    assert_eq!(
        of(&admins, ProfileContext::Registration),
        Some(Access::Optional)
    );
    assert_eq!(of(&admins, ProfileContext::Admin), Some(Access::Required));
}

#[test]
fn read_only_attributes_are_never_required() {
    let config = config_with([AttributeDefinition {
        permissions: permissions(&[ProfileRole::User], &[ProfileRole::Admin]),
        ..attribute("badge").required_for([ProfileRole::User])
    }]);
    assert_eq!(
        access_of(
            &config,
            &login(),
            ProfileContext::Registration,
            new_user(),
            "badge"
        ),
        Some(Access::ReadOnly)
    );
}

#[test]
fn service_accounts_need_no_profile_data() {
    let account = jane().with_origin(UserOrigin::ServiceAccount(ClientId::generate()));
    let access = identity_access(
        &login(),
        ProfileContext::UpdateProfile,
        ProfileTarget::Existing(&account),
    );
    assert_eq!(
        access,
        [
            Some(Access::Hidden),
            Some(Access::Optional),
            Some(Access::Optional),
            Some(Access::Optional)
        ]
    );
}

#[test]
fn localized_realms_offer_a_locale() {
    let localization = Localization::new("en".parse().unwrap(), ["pl".parse().unwrap()]);
    let config = UserProfileConfig::default();
    let user = jane();
    let has_locale = |context, target| {
        UserProfile::new(&config, &login(), context)
            .with_localization(&localization)
            .attributes(target)
            .into_iter()
            .find(|attribute| attribute.name() == LOCALE)
            .map(|attribute| attribute.access)
    };
    assert_eq!(
        has_locale(ProfileContext::Registration, new_user()),
        Some(Access::Optional)
    );
    assert_eq!(
        has_locale(ProfileContext::Account, ProfileTarget::Existing(&user)),
        Some(Access::Optional)
    );
    assert_eq!(
        has_locale(ProfileContext::Admin, ProfileTarget::Existing(&user)),
        Some(Access::Optional)
    );
    assert_eq!(
        has_locale(
            ProfileContext::UpdateProfile,
            ProfileTarget::Existing(&user)
        ),
        None
    );
    assert_eq!(
        access_of(
            &config,
            &login(),
            ProfileContext::Account,
            new_user(),
            LOCALE
        ),
        None
    );
}

#[test]
fn username_and_email_are_always_part_of_the_profile() {
    let config = UserProfileConfig {
        attributes: vec![attribute("department")],
        ..UserProfileConfig::default()
    };
    let names: Vec<String> =
        access_map(&config, &login(), ProfileContext::Registration, new_user())
            .into_iter()
            .map(|(name, _)| name)
            .collect();
    assert_eq!(names, [USERNAME, EMAIL, "department"]);
}

#[test]
fn access_helpers() {
    assert!(!Access::Hidden.is_visible());
    assert!(Access::ReadOnly.is_visible() && !Access::ReadOnly.is_editable());
    assert!(Access::Optional.is_editable() && Access::Required.is_editable());
}

#[test]
fn locked_attributes_are_read_only_everywhere() {
    let config = UserProfileConfig {
        unmanaged_attributes: UnmanagedAttributes::Enabled,
        ..UserProfileConfig::default()
    };
    let login = login();
    let user = jane().with_attribute("department", ["it".to_owned()]);
    let locked: BTreeSet<String> = [EMAIL, FIRST_NAME, "department"].map(str::to_owned).into();
    let existing = ProfileTarget::Existing(&user);
    for context in [
        ProfileContext::Admin,
        ProfileContext::Account,
        ProfileContext::UpdateProfile,
    ] {
        let profile = UserProfile::new(&config, &login, context).with_locked(&locked);
        let access: Vec<(String, Access)> = profile
            .attributes(existing)
            .into_iter()
            .chain(profile.unmanaged(existing))
            .map(|attribute| (attribute.name().to_owned(), attribute.access))
            .collect();
        let of = |name: &str| {
            access
                .iter()
                .find(|(attribute, _)| attribute == name)
                .map(|(_, access)| *access)
        };
        for name in &locked {
            assert_eq!(of(name), Some(Access::ReadOnly), "{name} in {context:?}");
        }
        assert!(
            of(LAST_NAME).is_some_and(Access::is_editable),
            "{context:?}"
        );
        let submitted = changes(&[
            (FIRST_NAME, &["Janet"]),
            ("department", &["ops"]),
            (LAST_NAME, &["Roe"]),
        ]);
        let mut refused = errors_of(profile.validate(existing, &submitted));
        refused.sort_by(|a, b| a.0.cmp(&b.0));
        assert_eq!(
            refused,
            [
                error("department", FieldErrorKind::ReadOnly),
                error(FIRST_NAME, FieldErrorKind::ReadOnly),
            ],
            "{context:?}"
        );
    }
}
