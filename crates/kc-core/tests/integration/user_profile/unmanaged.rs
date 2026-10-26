use kc_core::user_profile::{
    Access, AttributeChanges, FieldErrorKind, ProfileContext, ProfileTarget, UserProfile,
};
use kc_model::realm::{AttributeDefinition, UnmanagedAttributes, UserProfileConfig};
use kc_model::vocabulary::attribute::{FIRST_NAME, USERNAME};

use super::{attribute, changes, config_with, error, jane, login, new_user, scopes, validate};

fn policy(unmanaged_attributes: UnmanagedAttributes) -> UserProfileConfig {
    UserProfileConfig {
        unmanaged_attributes,
        ..UserProfileConfig::default()
    }
}

fn outcome(
    config: &UserProfileConfig,
    context: ProfileContext,
    changes: &AttributeChanges,
) -> Result<Option<String>, Vec<(String, FieldErrorKind)>> {
    let user = jane().with_attribute("legacy", ["old".to_owned()]);
    validate(
        config,
        &login(),
        context,
        ProfileTarget::Existing(&user),
        changes,
    )
    .map(|update| update.user().attribute("legacy").map(str::to_owned))
    .map_err(|errors| {
        errors
            .into_iter()
            .map(|error| (error.attribute().to_owned(), error.kind().clone()))
            .collect()
    })
}

#[test]
fn policies_decide_who_may_change_unmanaged_attributes() {
    use FieldErrorKind::{ReadOnly, UnknownAttribute};
    use UnmanagedAttributes::{AdminEdit, AdminView, Disabled, Enabled};
    let change = changes(&[("legacy", &["new"])]);
    let rejected = |kind| Err(vec![error("legacy", kind)]);
    let expected = [
        (
            Disabled,
            ProfileContext::Account,
            rejected(UnknownAttribute),
        ),
        (Disabled, ProfileContext::Admin, rejected(UnknownAttribute)),
        (Enabled, ProfileContext::Account, Ok(Some("new".to_owned()))),
        (Enabled, ProfileContext::Admin, Ok(Some("new".to_owned()))),
        (
            AdminView,
            ProfileContext::Account,
            rejected(UnknownAttribute),
        ),
        (AdminView, ProfileContext::Admin, rejected(ReadOnly)),
        (
            AdminEdit,
            ProfileContext::Account,
            rejected(UnknownAttribute),
        ),
        (AdminEdit, ProfileContext::Admin, Ok(Some("new".to_owned()))),
    ];
    for (unmanaged, context, result) in expected {
        assert_eq!(
            outcome(&policy(unmanaged), context, &change),
            result,
            "{unmanaged:?} {context:?}"
        );
    }
}

#[test]
fn unmanaged_attributes_survive_untouched() {
    for unmanaged in [
        UnmanagedAttributes::Disabled,
        UnmanagedAttributes::Enabled,
        UnmanagedAttributes::AdminView,
        UnmanagedAttributes::AdminEdit,
    ] {
        let config = policy(unmanaged);
        assert_eq!(
            outcome(&config, ProfileContext::Account, &AttributeChanges::new()),
            Ok(Some("old".to_owned()))
        );
        assert_eq!(
            outcome(
                &config,
                ProfileContext::Account,
                &changes(&[("legacy", &["old"])])
            ),
            Ok(Some("old".to_owned())),
            "{unmanaged:?}"
        );
    }
}

#[test]
fn unmanaged_attributes_can_be_added_and_removed() {
    let config = policy(UnmanagedAttributes::Enabled);
    assert_eq!(
        outcome(
            &config,
            ProfileContext::Account,
            &changes(&[("legacy", &[])])
        ),
        Ok(None)
    );
    let user = jane();
    let added = validate(
        &config,
        &login(),
        ProfileContext::Account,
        ProfileTarget::Existing(&user),
        &changes(&[("hobbies", &["chess", "go"])]),
    )
    .unwrap();
    assert_eq!(
        added.user().attributes.get("hobbies"),
        Some(&vec!["chess".to_owned(), "go".to_owned()])
    );
    assert!(added.is_changed("hobbies"));
}

#[test]
fn unmanaged_values_are_length_limited_and_names_validated() {
    let config = policy(UnmanagedAttributes::Enabled);
    let long = "a".repeat(2049);
    assert_eq!(
        outcome(
            &config,
            ProfileContext::Account,
            &changes(&[("legacy", &[&long])])
        ),
        Err(vec![error(
            "legacy",
            FieldErrorKind::Length {
                min: None,
                max: Some(2048)
            }
        )])
    );
    assert_eq!(
        outcome(
            &config,
            ProfileContext::Account,
            &changes(&[("not valid", &["x"])])
        ),
        Err(vec![error("not valid", FieldErrorKind::UnknownAttribute)])
    );
}

#[test]
fn profile_attributes_are_never_unmanaged() {
    let without_names = UserProfileConfig {
        attributes: vec![attribute(USERNAME)],
        unmanaged_attributes: UnmanagedAttributes::Enabled,
        ..UserProfileConfig::default()
    };
    assert_eq!(
        outcome(
            &without_names,
            ProfileContext::Account,
            &changes(&[(FIRST_NAME, &["Janet"])])
        ),
        Err(vec![error(FIRST_NAME, FieldErrorKind::UnknownAttribute)])
    );
    let scoped = UserProfileConfig {
        unmanaged_attributes: UnmanagedAttributes::Enabled,
        ..config_with([AttributeDefinition {
            selector: Some(scopes(&["phone"])),
            ..attribute("phoneNumber")
        }])
    };
    assert_eq!(
        outcome(
            &scoped,
            ProfileContext::Account,
            &changes(&[("phoneNumber", &["+48 123"])])
        ),
        Err(vec![error("phoneNumber", FieldErrorKind::UnknownAttribute)])
    );
}

#[test]
fn policies_decide_who_sees_unmanaged_attributes() {
    use UnmanagedAttributes::{AdminEdit, AdminView, Disabled, Enabled};
    let defined = attribute("badge");
    let user = jane()
        .with_attribute("legacy", ["old".to_owned()])
        .with_attribute("badge", ["b-7".to_owned()]);
    let seen = |policy_of: UnmanagedAttributes, context| {
        let config = UserProfileConfig {
            attributes: UserProfileConfig::default()
                .attributes
                .into_iter()
                .chain([defined.clone()])
                .collect(),
            ..policy(policy_of)
        };
        let login = login();
        UserProfile::new(&config, &login, context)
            .unmanaged(ProfileTarget::Existing(&user))
            .into_iter()
            .map(|attribute| {
                assert!(attribute.definition.multivalued);
                (attribute.name().to_owned(), attribute.access)
            })
            .collect::<Vec<_>>()
    };
    let legacy = |access| vec![("legacy".to_owned(), access)];
    let expected = [
        (Disabled, ProfileContext::Account, Vec::new()),
        (Disabled, ProfileContext::Admin, Vec::new()),
        (Enabled, ProfileContext::Account, legacy(Access::Optional)),
        (Enabled, ProfileContext::Admin, legacy(Access::Optional)),
        (AdminView, ProfileContext::Account, Vec::new()),
        (AdminView, ProfileContext::Admin, legacy(Access::ReadOnly)),
        (AdminEdit, ProfileContext::Account, Vec::new()),
        (AdminEdit, ProfileContext::Admin, legacy(Access::Optional)),
    ];
    for (policy_of, context, attributes) in expected {
        assert_eq!(
            seen(policy_of, context),
            attributes,
            "{policy_of:?} {context:?}"
        );
    }
    assert_eq!(
        UserProfile::new(&policy(Enabled), &login(), ProfileContext::Admin).unmanaged(new_user()),
        [],
        "new users have nothing yet"
    );
}
