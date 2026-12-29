use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use kc_core::user_profile::{
    AsyncValidator, CustomValidator, CustomViolation, FieldErrorKind, ProfileContext,
    ProfileTarget, RealmValidators, UserProfile, ValidatorRegistry,
};
use kc_model::realm::{
    AttributeDefinition, FiniteF64, Localization, ProfileRole, UserProfileConfig, Validation,
};
use kc_model::vocabulary::attribute::{FIRST_NAME, LOCALE, USERNAME};
use kc_model::{
    ProviderId, Realm, RealmContext, RealmId, StringMap, Tenant, TenantContext, TenantId,
    Timestamp, Violation,
};
use kc_storage::{Store, TenantTransaction};
use kc_storage_memory::MemoryStore;

use super::{
    attribute, changes, config_with, error, errors_of, jane, login, new_user, permissions,
    registration, validate,
};

/// Validates `values` for an optional admin-editable attribute `name` validated by `validations`.
fn check(
    name: &'static str,
    validations: Vec<Validation>,
    values: &[&str],
) -> Vec<(String, FieldErrorKind)> {
    check_definition(attribute(name).validated_by(validations), values)
}

fn check_definition(
    definition: AttributeDefinition,
    values: &[&str],
) -> Vec<(String, FieldErrorKind)> {
    let name = definition.name.to_string();
    let config = config_with([definition]);
    let user = jane();
    validate(
        &config,
        &login(),
        ProfileContext::Admin,
        ProfileTarget::Existing(&user),
        &changes(&[(name.as_str(), values)]),
    )
    .err()
    .unwrap_or_default()
    .into_iter()
    .map(|error| (error.attribute().to_owned(), error.kind().clone()))
    .collect()
}

/// A validation, a value it accepts, one it rejects and the error.
type Case = (Validation, &'static str, &'static str, FieldErrorKind);

fn text_cases() -> Vec<Case> {
    vec![
        (
            Validation::Length {
                min: Some(2),
                max: Some(3),
            },
            "abc",
            "abcd",
            FieldErrorKind::Length {
                min: Some(2),
                max: Some(3),
            },
        ),
        (
            Validation::Pattern {
                pattern: "[A-Z]{3}".to_owned(),
                error_message: None,
            },
            "ABC",
            "ABCD",
            FieldErrorKind::Pattern {
                pattern: "[A-Z]{3}".to_owned(),
                message: None,
            },
        ),
        (
            Validation::Options(vec!["it".to_owned(), "sales".to_owned()]),
            "sales",
            "hr",
            FieldErrorKind::NotAnOption,
        ),
        (
            Validation::PersonNameProhibitedCharacters,
            "O'Neil",
            "<b>",
            FieldErrorKind::PersonNameCharacters,
        ),
        (
            Validation::UsernameProhibitedCharacters,
            "jane.doe",
            "jane doe",
            FieldErrorKind::UsernameCharacters,
        ),
        (
            Validation::UsernameNotIdnHomograph,
            "jane",
            "jаne",
            FieldErrorKind::UsernameCharacters,
        ),
    ]
}

fn format_cases() -> Vec<Case> {
    let finite = FiniteF64::new;
    vec![
        (
            Validation::Email,
            "a@example.com",
            "a@",
            FieldErrorKind::Email,
        ),
        (
            Validation::Uri,
            "https://example.com",
            "ftp://example.com",
            FieldErrorKind::UriScheme,
        ),
        (
            Validation::Integer {
                min: Some(0),
                max: Some(150),
            },
            "42",
            "151",
            FieldErrorKind::IntegerRange {
                min: Some(0),
                max: Some(150),
            },
        ),
        (
            Validation::Integer {
                min: None,
                max: None,
            },
            "-1",
            "1.0",
            FieldErrorKind::Number,
        ),
        (
            Validation::Double {
                min: finite(0.0),
                max: finite(1.0),
            },
            "0.5",
            "1.5",
            FieldErrorKind::DoubleRange {
                min: finite(0.0),
                max: finite(1.0),
            },
        ),
        (
            Validation::LocalDate,
            "2024-02-29",
            "2023-02-29",
            FieldErrorKind::Date,
        ),
    ]
}

#[test]
fn every_validation_applies() {
    for (validation, good, bad, kind) in text_cases().into_iter().chain(format_cases()) {
        assert_eq!(
            check("custom", vec![validation.clone()], &[good]),
            [],
            "{validation:?} rejected {good:?}"
        );
        assert_eq!(
            check("custom", vec![validation.clone()], &[bad]),
            [error("custom", kind)],
            "{validation:?} accepted {bad:?}"
        );
    }
}

#[test]
fn blank_values_are_not_validated() {
    assert_eq!(check("custom", vec![Validation::Email], &["", "  "]), []);
}

#[test]
fn every_value_and_every_rule_is_checked() {
    let validations = vec![
        Validation::Length {
            min: Some(3),
            max: None,
        },
        Validation::Pattern {
            pattern: "[a-z]+".to_owned(),
            error_message: Some("lowercaseOnly".to_owned()),
        },
    ];
    let tags = AttributeDefinition {
        multivalued: true,
        ..attribute("tags").validated_by(validations)
    };
    assert_eq!(
        check_definition(tags, &["ok", "fine", "NO", "Bad"]),
        [
            error(
                "tags",
                FieldErrorKind::Length {
                    min: Some(3),
                    max: None
                }
            ),
            error(
                "tags",
                FieldErrorKind::Pattern {
                    pattern: "[a-z]+".to_owned(),
                    message: Some("lowercaseOnly".to_owned())
                }
            ),
        ]
    );
}

#[test]
fn single_valued_attributes_take_one_value() {
    assert_eq!(
        check("custom", Vec::new(), &["a", "b"]),
        [error(
            "custom",
            FieldErrorKind::ValueCount { min: 0, max: 1 }
        )]
    );
    let user = jane();
    assert_eq!(
        errors_of(validate(
            &UserProfileConfig::default(),
            &login(),
            ProfileContext::Account,
            ProfileTarget::Existing(&user),
            &changes(&[(FIRST_NAME, &["Jane", "Janet"])]),
        )),
        [error(
            FIRST_NAME,
            FieldErrorKind::ValueCount { min: 1, max: 1 }
        )]
    );
    let multivalued = AttributeDefinition {
        multivalued: true,
        ..attribute("custom")
    };
    assert_eq!(check_definition(multivalued, &["a", "b", "c"]), []);
}

#[test]
fn attributes_without_a_length_validation_are_limited() {
    let long = "a".repeat(2049);
    assert_eq!(
        check("custom", Vec::new(), &[&long]),
        [error(
            "custom",
            FieldErrorKind::Length {
                min: None,
                max: Some(2048)
            }
        )]
    );
    assert_eq!(check("custom", Vec::new(), &[&"a".repeat(2048)]), []);
    let unlimited = Validation::Length {
        min: None,
        max: None,
    };
    assert_eq!(check("custom", vec![unlimited], &[&long]), []);
}

#[test]
fn default_profile_checks_names_and_usernames() {
    let cases = [
        (
            USERNAME,
            "ab",
            FieldErrorKind::Length {
                min: Some(3),
                max: Some(255),
            },
        ),
        (USERNAME, "jane doe", FieldErrorKind::UsernameCharacters),
        (USERNAME, "jаne", FieldErrorKind::UsernameCharacters),
        (FIRST_NAME, "<script>", FieldErrorKind::PersonNameCharacters),
    ];
    for (name, value, kind) in cases {
        assert_eq!(
            errors_of(validate(
                &UserProfileConfig::default(),
                &login(),
                ProfileContext::Registration,
                new_user(),
                &registration().with(name, [value]),
            )),
            [error(name, kind)],
            "{name} = {value:?}"
        );
    }
}

#[test]
fn defaults_fill_empty_attributes() {
    let config = config_with([
        AttributeDefinition {
            default_value: Some("basic".to_owned()),
            ..attribute("tier")
        },
        AttributeDefinition {
            default_value: Some("none".to_owned()),
            permissions: permissions(&[ProfileRole::User], &[ProfileRole::Admin]),
            ..attribute("clearance")
        },
    ]);
    let registered = validate(
        &config,
        &login(),
        ProfileContext::Registration,
        new_user(),
        &registration().with("tier", Vec::<String>::new()),
    )
    .unwrap();
    assert_eq!(registered.user().attribute("tier"), Some("basic"));
    assert_eq!(registered.user().attribute("clearance"), Some("none"));
    assert!(registered.is_changed("tier") && registered.is_changed("clearance"));
    assert!(
        validate(
            &config,
            &login(),
            ProfileContext::Registration,
            new_user(),
            &registration().with("clearance", ["none"]),
        )
        .is_ok()
    );
    assert_eq!(
        errors_of(validate(
            &config,
            &login(),
            ProfileContext::Registration,
            new_user(),
            &registration().with("clearance", ["top-secret"]),
        )),
        [error("clearance", FieldErrorKind::ReadOnly)]
    );
}

#[test]
fn locale_must_be_supported() {
    let localization = Localization::new("en".parse().unwrap(), ["pl".parse().unwrap()]);
    let (config, login) = (UserProfileConfig::default(), login());
    let profile = UserProfile::new(&config, &login, ProfileContext::Registration)
        .with_localization(&localization);
    let registered = profile
        .validate(new_user(), &registration().with(LOCALE, ["pl"]))
        .unwrap();
    assert_eq!(registered.user().attribute(LOCALE), Some("pl"));
    assert_eq!(
        errors_of(profile.validate(new_user(), &registration().with(LOCALE, ["de"]))),
        [error(LOCALE, FieldErrorKind::NotAnOption)]
    );
}

struct EvenLength;

impl CustomValidator for EvenLength {
    fn check(&self, config: &StringMap, value: &str) -> Result<(), CustomViolation> {
        if value.chars().count().is_multiple_of(2) {
            Ok(())
        } else {
            Err(CustomViolation::new(
                config
                    .get("message")
                    .cloned()
                    .unwrap_or_else(|| "oddLength".to_owned()),
            )
            .with_parameters([value.chars().count().to_string()]))
        }
    }
}

#[test]
fn custom_validators_come_from_the_registry() {
    let provider = ProviderId::parse("even-length").unwrap();
    let config = config_with([attribute("code").validated_by([Validation::Custom {
        validator: provider.clone(),
        config: [("message".to_owned(), "codeMustBeEven".to_owned())].into(),
    }])]);
    let registry = ValidatorRegistry::new().with_custom(provider.clone(), Arc::new(EvenLength));
    let user = jane();
    let run = |registry: &ValidatorRegistry, value: &str| {
        UserProfile::new(&config, &login(), ProfileContext::Admin)
            .with_validators(registry)
            .validate(
                ProfileTarget::Existing(&user),
                &changes(&[("code", &[value])]),
            )
    };
    assert!(run(&registry, "ab").is_ok());
    let errors = run(&registry, "abc").unwrap_err();
    assert_eq!(
        errors[0].kind(),
        &FieldErrorKind::Custom(
            CustomViolation::new("codeMustBeEven").with_parameters(["3".to_owned()])
        )
    );
    assert_eq!(errors[0].key(), "codeMustBeEven");
    assert_eq!(errors[0].arguments(), ["code", "3"]);
    assert_eq!(
        errors_of(run(&ValidatorRegistry::default(), "ab")),
        [error("code", FieldErrorKind::UnknownValidator(provider))]
    );
    assert!(format!("{registry:?}").contains("even-length"));
}

/// Refuses values containing `x` after yielding; records the values it was asked about.
struct Remote(Arc<Mutex<Vec<String>>>);

#[async_trait]
impl AsyncValidator for Remote {
    async fn check(
        &self,
        _: RealmContext,
        _: &StringMap,
        value: &str,
    ) -> Result<(), CustomViolation> {
        tokio::task::yield_now().await;
        self.0.lock().unwrap().push(value.to_owned());
        if value.contains('x') {
            Err(CustomViolation::new("noX"))
        } else {
            Ok(())
        }
    }
}

/// A transaction of a new tenant.
async fn tenant() -> (Box<dyn TenantTransaction>, TenantContext) {
    let store = MemoryStore::new();
    let system = store.begin_system().await.unwrap();
    let tenant = system
        .tenants()
        .create(Tenant::new(
            TenantId::generate(),
            "acme".parse().unwrap(),
            Timestamp::now(),
        ))
        .await
        .unwrap();
    system.commit().await.unwrap();
    (
        store.begin(tenant.context()).await.unwrap(),
        tenant.context(),
    )
}

/// A realm of `tenant` whose attribute `code` the validator `provider` checks.
fn validated_realm(tenant: TenantContext, provider: &ProviderId) -> Realm {
    Realm {
        user_profile: config_with([attribute("code").validated_by([Validation::Custom {
            validator: provider.clone(),
            config: StringMap::new(),
        }])]),
        login: login(),
        ..Realm::new(RealmId::generate(), tenant, "main".parse().unwrap())
    }
}

#[tokio::test]
async fn awaited_validators_give_their_verdicts_before_the_rules_run() {
    let provider = ProviderId::parse("remote").unwrap();
    let (tx, tenant) = tenant().await;
    let realm = validated_realm(tenant, &provider);
    let seen = Arc::new(Mutex::new(Vec::new()));
    let registry = ValidatorRegistry::new()
        .with_awaited(provider.clone(), Arc::new(Remote(Arc::clone(&seen))));
    let user = jane().with_attribute("code", ["stored".to_owned()]);
    let target = ProfileTarget::Existing(&user);
    let profile = UserProfile::for_realm(&realm, ProfileContext::Admin).with_validators(&registry);

    assert!(
        profile
            .validate_checked(tx.as_ref(), target, &changes(&[("code", &["abc"])]))
            .await
            .is_ok()
    );
    assert_eq!(
        errors_of(
            profile
                .validate_checked(tx.as_ref(), target, &changes(&[("code", &["xyz"])]))
                .await
        ),
        [error(
            "code",
            FieldErrorKind::Custom(CustomViolation::new("noX"))
        )]
    );
    assert!(
        seen.lock().unwrap().contains(&"stored".to_owned()),
        "current values are checked too"
    );
    assert_eq!(
        errors_of(profile.validate(target, &changes(&[("code", &["abc"])]))),
        [error(
            "code",
            FieldErrorKind::UnknownValidator(provider.clone())
        )],
        "without verdicts values are refused"
    );
    let realmless = UserProfile::new(&realm.user_profile, &realm.login, ProfileContext::Admin)
        .with_validators(&registry);
    assert!(
        realmless
            .validate_checked(tx.as_ref(), target, &changes(&[("code", &["abc"])]))
            .await
            .is_err(),
        "a profile without its realm asks no awaited validator"
    );
}

/// What one realm installed: `remote` refuses values containing `x`; `broken` cannot be had.
struct Installed {
    realm: RealmContext,
    seen: Arc<Mutex<Vec<String>>>,
}

#[async_trait]
impl RealmValidators for Installed {
    async fn validator(
        &self,
        _: &dyn TenantTransaction,
        realm: RealmContext,
        name: &ProviderId,
    ) -> Result<Option<Arc<dyn AsyncValidator>>, CustomViolation> {
        match name.as_str() {
            _ if realm != self.realm => Ok(None),
            "remote" => Ok(Some(Arc::new(Remote(Arc::clone(&self.seen))))),
            "broken" => Err(CustomViolation::new("unavailable")),
            _ => Ok(None),
        }
    }
}

/// Accepts every value.
struct Lenient;

#[async_trait]
impl AsyncValidator for Lenient {
    async fn check(&self, _: RealmContext, _: &StringMap, _: &str) -> Result<(), CustomViolation> {
        Ok(())
    }
}

#[tokio::test]
async fn realms_run_the_validators_they_install_but_never_instead_of_the_server_s() {
    let (tx, tenant) = tenant().await;
    let installed_in = |realm: &Realm| Installed {
        realm: realm.context(),
        seen: Arc::new(Mutex::new(Vec::new())),
    };
    let user = jane();
    let target = ProfileTarget::Existing(&user);
    let verdict = |provider: &str, registry: &dyn Fn(&Realm) -> ValidatorRegistry, value: &str| {
        let provider = ProviderId::parse(provider).unwrap();
        let realm = validated_realm(tenant, &provider);
        let registry = registry(&realm);
        let tx = tx.as_ref();
        let changes = changes(&[("code", &[value])]);
        async move {
            UserProfile::for_realm(&realm, ProfileContext::Admin)
                .with_validators(&registry)
                .validate_checked(tx, target, &changes)
                .await
        }
    };
    let realms =
        |realm: &Realm| ValidatorRegistry::new().with_realms(Arc::new(installed_in(realm)));

    assert!(verdict("remote", &realms, "abc").await.is_ok());
    assert_eq!(
        errors_of(verdict("remote", &realms, "xyz").await),
        [error(
            "code",
            FieldErrorKind::Custom(CustomViolation::new("noX"))
        )]
    );
    assert_eq!(
        errors_of(verdict("unknown", &realms, "abc").await),
        [error(
            "code",
            FieldErrorKind::UnknownValidator(ProviderId::parse("unknown").unwrap())
        )]
    );
    assert_eq!(
        errors_of(verdict("broken", &realms, "abc").await),
        [error(
            "code",
            FieldErrorKind::Custom(CustomViolation::new("unavailable"))
        )]
    );
    let elsewhere = |_: &Realm| {
        let other = tenant.realm(RealmId::generate());
        ValidatorRegistry::new().with_realms(Arc::new(Installed {
            realm: other,
            seen: Arc::new(Mutex::new(Vec::new())),
        }))
    };
    assert!(
        verdict("remote", &elsewhere, "abc").await.is_err(),
        "another realm's validator"
    );
    let server = |realm: &Realm| {
        ValidatorRegistry::new()
            .with_awaited(ProviderId::parse("remote").unwrap(), Arc::new(Lenient))
            .with_realms(Arc::new(installed_in(realm)))
    };
    assert!(
        verdict("remote", &server, "xyz").await.is_ok(),
        "the server's validator runs"
    );
}
