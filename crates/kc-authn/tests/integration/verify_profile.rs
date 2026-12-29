use crate::common::{EMAIL, FIRST_NAME, Fixture, LAST_NAME, checked_remotely, remote};
use kc_authn::level::Standing;
use kc_authn::vocabulary::event_detail;
use kc_authn::{ActionEvent, ActionsResult, Form, FormError, Page};
use kc_model::realm::{AttributeDefinition, AttributeRequirement};
use kc_model::vocabulary::attribute;
use kc_model::{
    AuthenticationSession, Client, ClientScope, ClientScopeId, EventKind, OidcRequest, Realm,
    ScopeBinding, ScopeName, Timestamp, User,
};
use kc_storage::Store;

const SCOPE: &str = "mobile";
const PHONE: &str = "phoneNumber";
const PHONE_DISPLAY: &str = "Phone number";
const NUMBER: &str = "+48600000000";

fn profile_page(result: &ActionsResult) -> Option<(&AuthenticationSession, Vec<&str>)> {
    match result {
        ActionsResult::Challenge {
            session,
            page: Page::UpdateProfile { attributes, .. },
            ..
        } => Some((
            session,
            attributes.iter().map(|field| field.name.as_str()).collect(),
        )),
        _ => None,
    }
}

fn answer(extra: &[(&str, &str)]) -> Form {
    Form::new(
        [
            (attribute::EMAIL, EMAIL),
            (attribute::FIRST_NAME, FIRST_NAME),
            (attribute::LAST_NAME, LAST_NAME),
        ]
        .iter()
        .chain(extra)
        .map(|(name, value)| ((*name).to_owned(), (*value).to_owned())),
    )
}

/// `realm` with a phone number that only logins requesting [`SCOPE`] show and require.
fn with_phone(realm: Realm) -> Realm {
    let scopes = [SCOPE.parse::<ScopeName>().unwrap()];
    let phone = AttributeDefinition {
        required: Some(AttributeRequirement {
            roles: [].into(),
            scopes: scopes.clone().into(),
        }),
        selector: Some(scopes.into()),
        ..AttributeDefinition::new(PHONE, PHONE_DISPLAY)
    };
    Realm {
        user_profile: kc_model::realm::UserProfileConfig {
            attributes: realm
                .user_profile
                .attributes
                .iter()
                .cloned()
                .chain([phone])
                .collect(),
            ..realm.user_profile.clone()
        },
        ..realm
    }
}

/// The fixture whose client may request [`SCOPE`].
async fn offering_scope(f: Fixture) -> Fixture {
    let tx = f.store.begin(f.tenant.context()).await.unwrap();
    let scope = tx
        .client_scopes()
        .create(ClientScope::new(
            ClientScopeId::generate(),
            f.realm.context(),
            SCOPE.parse().unwrap(),
        ))
        .await
        .unwrap();
    let client = tx
        .clients()
        .update(Client {
            client_scopes: [(scope.id, ScopeBinding::Optional)].into(),
            ..f.client.clone()
        })
        .await
        .unwrap();
    tx.commit().await.unwrap();
    Fixture { client, ..f }
}

fn requesting(session: AuthenticationSession, scope: &str) -> AuthenticationSession {
    AuthenticationSession {
        request: session.request.clone().with_oidc(|oidc| OidcRequest {
            scope: Some(scope.to_owned()),
            ..oidc
        }),
        ..session
    }
}

#[tokio::test]
async fn complete_profiles_pass_without_a_page() {
    let f = Fixture::new(|realm| realm).await;
    let user = f.user(false).await;
    assert!(matches!(
        f.actions(f.session(&[]), user, None).await,
        ActionsResult::Done { .. }
    ));
}

#[tokio::test]
async fn incomplete_profiles_are_completed_before_the_login_ends() {
    let f = Fixture::new(|realm| realm).await;
    let user = f.user(false).await;
    let user = f
        .save(User {
            last_name: None,
            ..user
        })
        .await;

    let shown = f
        .actions_run(
            f.session(&[]),
            user.clone(),
            None,
            Timestamp::now(),
            &Standing::default(),
        )
        .await;
    let (session, _) = profile_page(&shown.result).expect("the profile page");
    let ActionsResult::Challenge {
        page: Page::UpdateProfile { errors, .. },
        ..
    } = &shown.result
    else {
        unreachable!()
    };
    assert_eq!(
        errors
            .iter()
            .filter_map(|error| match error {
                FormError::Attribute(error) => Some(error.attribute()),
                _ => None,
            })
            .collect::<Vec<_>>(),
        [attribute::LAST_NAME],
        "the page tells what is missing"
    );
    let asked = ActionEvent::new(EventKind::VerifyProfile)
        .with_detail(event_detail::FIELDS_TO_UPDATE, attribute::LAST_NAME);
    assert_eq!(shown.events, [asked]);
    let completed = f.actions(session.clone(), user, Some(answer(&[]))).await;
    let ActionsResult::Done { user, .. } = completed else {
        panic!("the completed profile ends the actions, got {completed:?}");
    };
    assert_eq!(user.last_name.as_deref(), Some(LAST_NAME));
}

#[tokio::test]
async fn attributes_of_a_scope_are_required_only_when_the_login_requests_it() {
    let f = offering_scope(Fixture::new(with_phone).await).await;
    let user = f.user(false).await;
    assert!(
        matches!(
            f.actions(f.session(&[]), user.clone(), None).await,
            ActionsResult::Done { .. }
        ),
        "without the scope the phone number is not part of the profile"
    );

    let shown = f
        .actions(requesting(f.session(&[]), SCOPE), user.clone(), None)
        .await;
    let (session, fields) = profile_page(&shown).expect("the profile page");
    assert!(fields.contains(&PHONE));
    let completed = f
        .actions(session.clone(), user, Some(answer(&[(PHONE, NUMBER)])))
        .await;
    let ActionsResult::Done { user, .. } = completed else {
        panic!("the completed profile ends the actions, got {completed:?}");
    };
    assert_eq!(user.attribute(PHONE), Some(NUMBER));
}

#[tokio::test]
async fn stored_values_awaited_validators_refuse_are_completed_before_the_login_ends() {
    let f = Fixture::new(|realm| checked_remotely(realm, attribute::LAST_NAME))
        .await
        .with_validators(remote());
    let user = f.user(false).await;
    assert!(
        matches!(
            f.actions(f.session(&[]), user.clone(), None).await,
            ActionsResult::Done { .. }
        ),
        "a profile the validator accepts passes"
    );
    let user = f
        .save(User {
            last_name: Some("Abadi".to_owned()),
            ..user
        })
        .await;
    let shown = f.actions(f.session(&[]), user, None).await;
    assert!(profile_page(&shown).is_some(), "{shown:?}");
}
