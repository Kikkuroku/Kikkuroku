use crate::common::{Fixture, configured, step, sub_flow};
use kc_authn::vocabulary::note;
use kc_authn::{AuthErrorKind, AuthResult, FlowResult, Page, Run};
use kc_model::Requirement::{Alternative, Conditional, Required};
use kc_model::vocabulary::authenticator::{self as auth, check_result, config};
use kc_model::vocabulary::config_value::{FALSE, TRUE};
use kc_model::vocabulary::{attribute, scope};
use kc_model::{
    Alias, AuthenticationSession, FlowStep, MembershipType, OidcRequest, Organization,
    OrganizationId, Realm, Role, RoleContainer, RoleId, RoleName, ScopeBinding, ScopeName, User,
};
use kc_storage::Store;

const SECOND_FACTOR: &str = "second-factor";
const PROBE: &str = "probe";
const TIER: &str = "tier";
const GOLD: &str = "gold";
const SILVER: &str = "silver";
const ACME: &str = "acme";
const GLOBEX: &str = "globex";

/// Signs the user in from their SSO session, runs `before`, then asks for an OTP code when
/// `condition` matches.
fn otp_when(before: Vec<FlowStep>, condition: FlowStep) -> Vec<FlowStep> {
    [step(auth::COOKIE, Required)]
        .into_iter()
        .chain(before)
        .chain([sub_flow(
            SECOND_FACTOR,
            Conditional,
            vec![condition, step(auth::OTP_FORM, Required)],
        )])
        .collect()
}

fn condition(provider: &str, config: &[(&str, &str)]) -> FlowStep {
    configured(provider, Required, config)
}

fn asks_for_otp(run: &Run) -> bool {
    match &run.result {
        FlowResult::Challenge(Page::Otp { .. }) => true,
        FlowResult::Authenticated(_) => false,
        other => panic!("OTP page or success expected, got {other:?}"),
    }
}

async fn try_asks_for_otp(
    f: &Fixture,
    user: &User,
    session: AuthenticationSession,
    steps: Vec<FlowStep>,
) -> AuthResult<bool> {
    let f = f.clone().with_flow(steps);
    let run = Box::pin(f.try_run(session, None, Some(f.sso(user)))).await?;
    Ok(asks_for_otp(&run))
}

async fn matches(f: &Fixture, user: &User, condition: FlowStep) -> bool {
    Box::pin(try_asks_for_otp(
        f,
        user,
        f.session(&[]),
        otp_when(Vec::new(), condition),
    ))
    .await
    .unwrap()
}

/// A realm with `jane`, who has a password and an OTP credential.
async fn setup() -> (Fixture, User) {
    let f = Fixture::new(|realm| realm).await;
    let user = f.user(true).await;
    (f, user)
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
async fn user_configured_condition_needs_every_required_step_else_one_alternative() {
    let (f, user) = setup().await;
    let second_factor = |steps: Vec<FlowStep>| {
        vec![
            step(auth::COOKIE, Required),
            sub_flow(
                SECOND_FACTOR,
                Conditional,
                [step(auth::CONDITIONAL_USER_CONFIGURED, Required)]
                    .into_iter()
                    .chain(steps)
                    .collect(),
            ),
        ]
    };
    for (steps, expected) in [
        (
            vec![
                step(auth::OTP_FORM, Alternative),
                step(auth::WEBAUTHN, Alternative),
            ],
            true,
        ),
        (
            vec![
                step(auth::WEBAUTHN, Alternative),
                step(auth::RECOVERY_CODE_FORM, Alternative),
            ],
            false,
        ),
        (
            vec![
                step(auth::OTP_FORM, Required),
                step(auth::WEBAUTHN, Required),
            ],
            false,
        ),
        (
            vec![
                step(auth::OTP_FORM, Required),
                step(auth::WEBAUTHN, Alternative),
            ],
            true,
        ),
    ] {
        let flow = second_factor(steps);
        let asked = try_asks_for_otp(&f, &user, f.session(&[]), flow.clone())
            .await
            .unwrap();
        assert_eq!(asked, expected, "{flow:?}");
    }
}

#[tokio::test]
async fn credential_condition_looks_at_the_credentials_used_in_the_flow() {
    let (f, user) = setup().await;
    let verified = |kinds, included| {
        condition(
            auth::CONDITIONAL_CREDENTIAL,
            &[(config::CREDENTIALS, kinds), (config::INCLUDED, included)],
        )
    };
    for (condition, expected) in [
        (verified("password", TRUE), true),
        (verified("password", FALSE), false),
        (verified("otp", TRUE), false),
        (verified("passkey##web_authn", FALSE), true),
    ] {
        let f = f.clone().with_flow(vec![
            step(auth::USERNAME_PASSWORD_FORM, Required),
            sub_flow(
                SECOND_FACTOR,
                Conditional,
                vec![condition.clone(), step(auth::OTP_FORM, Required)],
            ),
        ]);
        let run = f.sign_in(f.session(&[])).await;
        assert_eq!(asks_for_otp(&run), expected, "{condition:?}");
    }
    assert!(!matches(&f, &user, verified("otp", TRUE)).await);
    assert!(matches(&f, &user, verified("otp", FALSE)).await);
}

#[tokio::test]
async fn role_condition_follows_realm_and_client_roles() {
    let (f, user) = setup().await;
    let realm = f.realm.context();
    let tx = f.store.begin(f.tenant.context()).await.unwrap();
    let role = |container, name| {
        Role::new(
            RoleId::generate(),
            realm,
            container,
            RoleName::parse(name).unwrap(),
        )
    };
    for (container, name, granted) in [
        (RoleContainer::Realm, "admin", true),
        (RoleContainer::Realm, "team.lead", true),
        (RoleContainer::Client(f.client.id), "manager", true),
        (RoleContainer::Realm, "auditor", false),
    ] {
        let created = tx.roles().create(role(container, name)).await.unwrap();
        if granted {
            tx.users()
                .grant_role(realm, user.id, created.id)
                .await
                .unwrap();
        }
    }
    tx.commit().await.unwrap();
    let has = |role, negate| {
        condition(
            auth::CONDITIONAL_USER_ROLE,
            &[(config::ROLE, role), (config::NEGATE, negate)],
        )
    };
    for (role, held) in [
        ("admin", true),
        ("team.lead", true),
        ("app.manager", true),
        ("auditor", false),
        ("app.admin", false),
        ("missing", false),
    ] {
        assert_eq!(matches(&f, &user, has(role, FALSE)).await, held, "{role}");
        assert_eq!(
            matches(&f, &user, has(role, TRUE)).await,
            !held,
            "not {role}"
        );
    }
}

#[tokio::test]
async fn attribute_condition_compares_or_matches_values() {
    let (f, user) = setup().await;
    let tx = f.store.begin(f.tenant.context()).await.unwrap();
    let user = tx
        .users()
        .update(
            user.with_name("Jane", "Doe")
                .with_attribute("department", ["sales".to_owned(), "support".to_owned()]),
        )
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let has = |name, value, regex, negate| {
        condition(
            auth::CONDITIONAL_USER_ATTRIBUTE,
            &[
                (config::ATTRIBUTE, name),
                (config::EXPECTED_VALUE, value),
                (config::REGEX, regex),
                (config::NEGATE, negate),
            ],
        )
    };
    for (name, value, regex, held) in [
        ("department", "support", FALSE, true),
        ("department", "sup", FALSE, false),
        ("department", "sup.*", TRUE, true),
        ("department", "upp", TRUE, false),
        (attribute::FIRST_NAME, "Jane", FALSE, true),
        (attribute::USERNAME, "j[a-z]+", TRUE, true),
        ("location", "home", FALSE, false),
    ] {
        assert_eq!(
            matches(&f, &user, has(name, value, regex, FALSE)).await,
            held,
            "{name} = {value}"
        );
        assert_eq!(
            matches(&f, &user, has(name, value, regex, TRUE)).await,
            !held,
            "{name} != {value}"
        );
    }
}

#[tokio::test]
async fn client_scope_condition_follows_the_requested_scopes() {
    let (f, user) = setup().await;
    let realm = f.realm.context();
    let tx = f.store.begin(f.tenant.context()).await.unwrap();
    let scope_id = async |name| {
        tx.client_scopes()
            .get_by_name(realm, &ScopeName::parse(name).unwrap())
            .await
            .unwrap()
            .unwrap()
            .id
    };
    let client = f
        .client
        .clone()
        .with_scope(scope_id(scope::PROFILE).await, ScopeBinding::Default)
        .with_scope(scope_id(scope::EMAIL).await, ScopeBinding::Optional);
    let client = tx.clients().update(client).await.unwrap();
    tx.commit().await.unwrap();
    let f = Fixture { client, ..f };
    let requested = |name, negate| {
        condition(
            auth::CONDITIONAL_CLIENT_SCOPE,
            &[(config::CLIENT_SCOPE, name), (config::NEGATE, negate)],
        )
    };
    for (request, name, held) in [
        ("openid", scope::PROFILE, true),
        ("openid email", scope::EMAIL, true),
        ("openid", scope::EMAIL, false),
        ("openid phone", scope::PHONE, false),
        ("openid", "unknown", false),
    ] {
        for (negate, expected) in [(FALSE, held), (TRUE, !held)] {
            let session = requesting(f.session(&[]), request);
            let steps = otp_when(Vec::new(), requested(name, negate));
            assert_eq!(
                try_asks_for_otp(&f, &user, session, steps).await.unwrap(),
                expected,
                "{name} for {request:?}, negate {negate}"
            );
        }
    }
}

#[tokio::test]
async fn sub_flow_condition_looks_at_earlier_sub_flows() {
    let (f, user) = setup().await;
    let probe = |runs: bool| {
        sub_flow(
            PROBE,
            Conditional,
            vec![
                condition(
                    auth::CONDITIONAL_USER_ROLE,
                    &[
                        (config::ROLE, "missing"),
                        (config::NEGATE, if runs { TRUE } else { FALSE }),
                    ],
                ),
                step(auth::COOKIE, Required),
            ],
        )
    };
    let executed = |name, check| {
        condition(
            auth::CONDITIONAL_SUB_FLOW_EXECUTED,
            &[(config::SUB_FLOW, name), (config::CHECK_RESULT, check)],
        )
    };
    for (runs, name, check, expected) in [
        (true, PROBE, check_result::EXECUTED, true),
        (true, PROBE, check_result::NOT_EXECUTED, false),
        (false, PROBE, check_result::EXECUTED, false),
        (false, PROBE, check_result::NOT_EXECUTED, true),
        (true, "unknown", check_result::EXECUTED, false),
        (true, "unknown", check_result::NOT_EXECUTED, true),
    ] {
        let steps = otp_when(vec![probe(runs)], executed(name, check));
        assert_eq!(
            try_asks_for_otp(&f, &user, f.session(&[]), steps)
                .await
                .unwrap(),
            expected,
            "{name} {check}, probe runs: {runs}"
        );
    }
}

/// A new organization `alias` whose `tier` is `tier`.
fn organization(f: &Fixture, alias: &str, tier: &str) -> Organization {
    Organization {
        attributes: [(TIER.to_owned(), vec![tier.to_owned()])].into(),
        ..Organization::new(
            OrganizationId::generate(),
            f.realm.context(),
            alias,
            Alias::parse(alias).unwrap(),
        )
    }
}

#[tokio::test]
async fn organization_attribute_condition_looks_at_the_users_organizations_the_login_names_one_of()
{
    let f = Fixture::new(|realm| Realm {
        organizations_enabled: true,
        ..realm
    })
    .await;
    let user = f.user(true).await;
    let tx = f.store.begin(f.tenant.context()).await.unwrap();
    let acme = tx
        .organizations()
        .create(organization(&f, ACME, GOLD))
        .await
        .unwrap();
    let globex = tx
        .organizations()
        .create(organization(&f, GLOBEX, SILVER))
        .await
        .unwrap();
    tx.organizations()
        .add_member(
            f.realm.context(),
            globex.id,
            user.id,
            MembershipType::Unmanaged,
        )
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let tier = |value: &str, negate: &str| {
        condition(
            auth::CONDITIONAL_ORGANIZATION_ATTRIBUTE,
            &[
                (config::ATTRIBUTE, TIER),
                (config::EXPECTED_VALUE, value),
                (config::NEGATE, negate),
            ],
        )
    };
    let for_acme = AuthenticationSession {
        notes: [(note::ORGANIZATION_HINT.to_owned(), ACME.to_owned())].into(),
        ..f.session(&[])
    };
    let in_acme = async |value: &str| {
        try_asks_for_otp(
            &f,
            &user,
            for_acme.clone(),
            otp_when(Vec::new(), tier(value, FALSE)),
        )
        .await
        .unwrap()
    };

    assert!(
        matches(&f, &user, tier(SILVER, FALSE)).await,
        "a member of Globex"
    );
    assert!(!matches(&f, &user, tier(GOLD, FALSE)).await);
    assert!(matches(&f, &user, tier(GOLD, TRUE)).await);
    assert!(
        !Box::pin(in_acme(GOLD)).await,
        "the browser named Acme, which the user is no member of"
    );
    assert!(Box::pin(in_acme(SILVER)).await, "the user's own decide");

    let tx = f.store.begin(f.tenant.context()).await.unwrap();
    tx.organizations()
        .add_member(
            f.realm.context(),
            acme.id,
            user.id,
            MembershipType::Unmanaged,
        )
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert!(Box::pin(in_acme(GOLD)).await, "the login is for Acme");
    assert!(!Box::pin(in_acme(SILVER)).await);
}

#[tokio::test]
async fn unreadable_condition_config_fails_the_run() {
    let (f, user) = setup().await;
    for (provider, config) in [
        (
            auth::CONDITIONAL_CREDENTIAL,
            &[(config::CREDENTIALS, "otp"), (config::INCLUDED, "yes")][..],
        ),
        (
            auth::CONDITIONAL_CREDENTIAL,
            &[(config::CREDENTIALS, "smartcard")],
        ),
        (auth::CONDITIONAL_CREDENTIAL, &[(config::INCLUDED, TRUE)]),
        (auth::CONDITIONAL_USER_ROLE, &[(config::NEGATE, TRUE)]),
        (
            auth::CONDITIONAL_USER_ATTRIBUTE,
            &[
                (config::ATTRIBUTE, "department"),
                (config::EXPECTED_VALUE, "(sales"),
                (config::REGEX, TRUE),
            ],
        ),
        (
            auth::CONDITIONAL_USER_ATTRIBUTE,
            &[(config::ATTRIBUTE, "department")],
        ),
        (
            auth::CONDITIONAL_CLIENT_SCOPE,
            &[(config::CLIENT_SCOPE, "a\"b")],
        ),
        (
            auth::CONDITIONAL_SUB_FLOW_EXECUTED,
            &[(config::SUB_FLOW, PROBE), (config::CHECK_RESULT, "maybe")],
        ),
    ] {
        let steps = otp_when(Vec::new(), condition(provider, config));
        assert_eq!(
            try_asks_for_otp(&f, &user, f.session(&[]), steps)
                .await
                .err()
                .map(|err| err.kind()),
            Some(AuthErrorKind::InvalidConfig),
            "{provider} {config:?}"
        );
    }
}
