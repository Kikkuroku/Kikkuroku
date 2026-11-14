use std::collections::BTreeSet;

use kc_model::realm::{
    AdminSettings, AttributeDefinition, ClientPolicies, ClientPolicy, ClientProfile, Condition,
    Executor, Layout, PolicyState, ProfileRole, RealmDefaults, RegistrationPolicies,
    RegistrationPolicy, StepUpPolicy, ThemeSettings, UnmanagedAttributes, UserProfileConfig,
    Validation,
};
use kc_model::{
    AcrLevels, AcrValue, AuthenticationLevel, GroupId, Locale, LocalizedTexts, OidcSettings, Realm,
    RealmId, Role, RoleId, Secret,
};

use super::{Fixture, assert_kind, parse};
use crate::{ErrorKind, Store};

pub async fn realm_crud_and_cascade(store: &dyn Store) {
    let f = Fixture::new(store, "acme").await;
    let tx = f.tx(store).await;
    let realms = tx.realms();

    assert_kind(
        realms
            .create(Realm::new(RealmId::generate(), f.tenant, parse("main")))
            .await,
        ErrorKind::Duplicate,
    );
    let other = realms
        .create(
            Realm::new(RealmId::generate(), f.tenant, parse("other"))
                .with_identifier_secret(Secret::new("identifier-secret")),
        )
        .await
        .unwrap();
    assert_eq!(
        realms.get(other.context()).await.unwrap(),
        Some(other.clone())
    );
    let names: Vec<String> = realms
        .list()
        .await
        .unwrap()
        .into_iter()
        .map(|r| r.name.into())
        .collect();
    assert_eq!(names, ["main", "other"]);
    let premature = Realm {
        defaults: RealmDefaults {
            group_ids: BTreeSet::from([GroupId::generate()]),
            ..RealmDefaults::default()
        },
        ..Realm::new(RealmId::generate(), f.tenant, parse("premature"))
    };
    assert_kind(realms.create(premature).await, ErrorKind::InvalidReference);

    let client = tx.clients().create(f.client("app")).await.unwrap();
    let role = tx.roles().create(f.realm_role("admin")).await.unwrap();
    let group = tx.groups().create(f.group("staff")).await.unwrap();
    let user = tx.users().create(f.user("alice")).await.unwrap();
    tx.users()
        .grant_role(f.realm, user.id, role.id)
        .await
        .unwrap();
    let realm = realms.get(f.realm).await.unwrap().unwrap();
    let wired = realms
        .update(Realm {
            defaults: RealmDefaults {
                role_id: Some(role.id),
                group_ids: BTreeSet::from([group.id]),
                ..RealmDefaults::default()
            },
            client_registration: RegistrationPolicies {
                anonymous: vec![RegistrationPolicy::ClientDisabled],
                authenticated: Vec::new(),
            },
            client_policies: ClientPolicies {
                profiles: vec![ClientProfile {
                    name: parse("strict"),
                    description: None,
                    executors: vec![Executor::Pkce {
                        auto_configure: true,
                    }],
                }],
                policies: vec![ClientPolicy {
                    name: parse("everyone"),
                    description: None,
                    state: PolicyState::Enabled,
                    conditions: vec![Condition::AnyClient],
                    profiles: vec![parse("strict")],
                }],
            },
            theme: ThemeSettings {
                layout: Layout::Background,
                seed: Some(parse("#0f766e")),
                logo: Some(parse(&"a".repeat(64))),
                panel: None,
            },
            admin: AdminSettings {
                step_up: Some(StepUpPolicy {
                    reauthentication: std::time::Duration::from_secs(600),
                    level: Some(parse("2")),
                }),
            },
            ..realm
        })
        .await
        .unwrap();
    assert_eq!(realms.get(f.realm).await.unwrap().as_ref(), Some(&wired));
    let foreign = tx
        .roles()
        .create(Role::realm_role(
            RoleId::generate(),
            other.context(),
            parse("foreign"),
        ))
        .await
        .unwrap();
    let pointing_outside = Realm {
        defaults: RealmDefaults {
            role_id: Some(foreign.id),
            ..wired.defaults.clone()
        },
        ..wired.clone()
    };
    assert_kind(
        realms.update(pointing_outside).await,
        ErrorKind::InvalidReference,
    );

    assert!(realms.delete(f.realm).await.unwrap());
    assert!(!realms.delete(f.realm).await.unwrap());
    assert!(realms.get(f.realm).await.unwrap().is_none());
    assert!(
        tx.clients()
            .get(f.realm, client.id)
            .await
            .unwrap()
            .is_none()
    );
    assert!(tx.roles().get(f.realm, role.id).await.unwrap().is_none());
    assert!(tx.groups().get(f.realm, group.id).await.unwrap().is_none());
    assert!(tx.users().get(f.realm, user.id).await.unwrap().is_none());
    assert!(
        tx.roles()
            .get(other.context(), foreign.id)
            .await
            .unwrap()
            .is_some()
    );
    tx.commit().await.unwrap();
}

pub async fn user_profile_round_trips(store: &dyn Store) {
    let f = Fixture::new(store, "acme").await;
    let tx = f.tx(store).await;
    let realm = tx.realms().get(f.realm).await.unwrap().unwrap();
    let department = AttributeDefinition::new("department", "Department")
        .required_for([ProfileRole::Admin])
        .validated_by([Validation::Options(vec!["it".into(), "sales".into()])]);
    let profile = UserProfileConfig {
        attributes: UserProfileConfig::default()
            .attributes
            .into_iter()
            .chain([department])
            .collect(),
        unmanaged_attributes: UnmanagedAttributes::AdminEdit,
        ..UserProfileConfig::default()
    };
    let updated = tx
        .realms()
        .update(Realm {
            user_profile: profile.clone(),
            ..realm
        })
        .await
        .unwrap();
    tx.commit().await.unwrap();

    let tx = f.tx(store).await;
    let stored = tx.realms().get(f.realm).await.unwrap().unwrap();
    assert_eq!(stored.user_profile, profile);
    assert_eq!(stored, updated);
}

pub async fn acr_mappings_round_trip(store: &dyn Store) {
    let f = Fixture::new(store, "acme").await;
    let tx = f.tx(store).await;
    let level = AuthenticationLevel::new;
    let realm_levels: AcrLevels = [(parse("silver"), level(1)), (parse("gold"), level(2))]
        .into_iter()
        .collect();
    let realm = tx.realms().get(f.realm).await.unwrap().unwrap();
    let realm = tx
        .realms()
        .update(Realm {
            acr_levels: realm_levels.clone(),
            ..realm
        })
        .await
        .unwrap();
    let client = f.client("app").with_oidc(OidcSettings {
        acr_levels: [(parse("platinum"), level(3))].into_iter().collect(),
        default_acr_values: vec![parse("gold"), parse("platinum")],
        ..OidcSettings::default()
    });
    let client = tx.clients().create(client).await.unwrap();
    tx.commit().await.unwrap();

    let tx = f.tx(store).await;
    let stored = tx.realms().get(f.realm).await.unwrap().unwrap();
    assert_eq!(stored.acr_levels, realm_levels);
    assert_eq!(stored, realm);
    let stored_client = tx.clients().get(f.realm, client.id).await.unwrap().unwrap();
    assert_eq!(stored_client, client);
    assert_eq!(
        stored_client.default_acr_values(),
        [parse::<AcrValue>("gold"), parse("platinum")]
    );
}

pub async fn localized_texts(store: &dyn Store) {
    let f = Fixture::new(store, "acme").await;
    let tx = f.tx(store).await;
    let localizations = tx.localizations();
    let texts = |locale: &str| LocalizedTexts::new(f.realm, parse::<Locale>(locale));

    localizations
        .put(texts("en").with("welcome", "Welcome").with("bye", "Bye"))
        .await
        .unwrap();
    localizations
        .put(texts("de").with("welcome", "Willkommen"))
        .await
        .unwrap();
    assert_eq!(
        localizations.locales(f.realm).await.unwrap(),
        BTreeSet::from([parse("de"), parse("en")])
    );
    let english = localizations
        .get(f.realm, &parse("en"))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(english.text("bye"), Some("Bye"));

    localizations
        .put(texts("en").with("welcome", "Hello"))
        .await
        .unwrap();
    let replaced = localizations
        .get(f.realm, &parse("en"))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(replaced.text("welcome"), Some("Hello"));
    assert_eq!(replaced.text("bye"), None);

    assert!(localizations.delete(f.realm, &parse("de")).await.unwrap());
    assert!(!localizations.delete(f.realm, &parse("de")).await.unwrap());
    assert!(
        localizations
            .get(f.realm, &parse("de"))
            .await
            .unwrap()
            .is_none()
    );
}
