use std::collections::BTreeSet;

use crate::application_actions::signed_in;
use crate::common::{EMAIL, Fixture, Jar, query_value};
use kc_login::Login;
use kc_model::realm::LoginSettings;
use kc_model::vocabulary::authenticator as auth;
use kc_model::vocabulary::required_action;
use kc_model::{
    Alias, AuthenticationFlow, AuthenticationFlowId, Client, FlowKind, FlowStep, FlowStepId,
    MembershipType, Organization, OrganizationId, ProviderId, Realm, Requirement, User,
};
use kc_oidc::vocabulary::{param, prompt};
use kc_storage::Store;

const OTHER: &str = "other";
const INTERACTION_REQUIRED: &str = "interaction_required";
const ACCESS_DENIED: &str = "access_denied";
const MEMBERS_ONLY: &str = "members-only";
const ACME: &str = "acme";
const GLOBEX: &str = "globex";
const ANY_ORGANIZATION: &str = "openid organization";
const GLOBEX_ONLY: &str = "openid organization:globex";

async fn silently(f: &Fixture, jar: &Jar, extra: &[(&str, &str)]) -> Login {
    let params: Vec<(&str, &str)> = [(param::PROMPT, prompt::NONE)]
        .into_iter()
        .chain(extra.iter().copied())
        .collect();
    f.authorize(jar, OTHER, &params).await
}

fn error(login: &Login) -> Option<String> {
    query_value(login, param::ERROR)
}

async fn require(f: &Fixture, actions: &[&str]) {
    let tx = f.store.begin(f.tenant.context()).await.unwrap();
    let user = tx
        .users()
        .get(f.realm.context(), f.user.id)
        .await
        .unwrap()
        .unwrap();
    tx.users()
        .update(User {
            required_actions: actions
                .iter()
                .map(|action| Alias::parse(action).unwrap())
                .collect::<BTreeSet<_>>(),
            ..user
        })
        .await
        .unwrap();
    tx.commit().await.unwrap();
}

#[tokio::test]
async fn prompt_none_asks_for_interaction_while_a_required_action_is_pending() {
    let f = Fixture::new().await;
    let jar = signed_in(&f).await;
    require(&f, &[required_action::UPDATE_PASSWORD]).await;
    let pending = silently(&f, &jar, &[]).await;
    assert_eq!(error(&pending).as_deref(), Some(INTERACTION_REQUIRED));
    assert_eq!(query_value(&pending, param::CODE), None);

    require(&f, &[]).await;
    let done = silently(&f, &jar, &[]).await;
    assert!(query_value(&done, param::CODE).is_some());
}

#[tokio::test]
async fn prompt_none_asks_for_interaction_when_the_realm_triggers_an_action() {
    let f = Fixture::new().await;
    let jar = signed_in(&f).await;
    let tx = f.store.begin(f.tenant.context()).await.unwrap();
    let realm = tx.realms().get(f.realm.context()).await.unwrap().unwrap();
    tx.realms()
        .update(Realm {
            login: LoginSettings {
                verify_email: true,
                ..realm.login.clone()
            },
            ..realm
        })
        .await
        .unwrap();
    let user = tx
        .users()
        .get(f.realm.context(), f.user.id)
        .await
        .unwrap()
        .unwrap();
    tx.users()
        .update(user.with_email(EMAIL.parse().unwrap(), false))
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let pending = silently(&f, &jar, &[]).await;
    assert_eq!(error(&pending).as_deref(), Some(INTERACTION_REQUIRED));
}

#[tokio::test]
async fn prompt_none_runs_the_flow_of_the_client() {
    let f = Fixture::new().await;
    let jar = signed_in(&f).await;
    let step = |id: &str| {
        FlowStep::authenticator(
            FlowStepId::generate(),
            Requirement::Required,
            ProviderId::parse(id).unwrap(),
        )
    };
    let tx = f.store.begin(f.tenant.context()).await.unwrap();
    let flow = tx
        .authentication_flows()
        .create(
            AuthenticationFlow::new(
                AuthenticationFlowId::generate(),
                f.realm.context(),
                Alias::parse(MEMBERS_ONLY).unwrap(),
                FlowKind::User,
            )
            .with_steps([step(auth::COOKIE), step(auth::DENY_ACCESS)]),
        )
        .await
        .unwrap();
    let client = tx
        .clients()
        .get_by_client_id(f.realm.context(), &OTHER.parse().unwrap())
        .await
        .unwrap()
        .unwrap();
    tx.clients()
        .update(Client {
            browser_flow: Some(flow.id),
            ..client
        })
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let denied = silently(&f, &jar, &[]).await;
    assert_eq!(error(&denied).as_deref(), Some(ACCESS_DENIED));
    assert_eq!(query_value(&denied, param::CODE), None);
}

/// Turns organizations on and creates `alias`, which the fixture's user joins if `member`.
async fn organization(f: &Fixture, alias: &str, member: bool) {
    let tx = f.store.begin(f.tenant.context()).await.unwrap();
    let ctx = f.realm.context();
    let realm = tx.realms().get(ctx).await.unwrap().unwrap();
    tx.realms()
        .update(Realm {
            organizations_enabled: true,
            ..realm
        })
        .await
        .unwrap();
    let created = tx
        .organizations()
        .create(Organization::new(
            OrganizationId::generate(),
            ctx,
            alias,
            alias.parse().unwrap(),
        ))
        .await
        .unwrap();
    if member {
        tx.organizations()
            .add_member(ctx, created.id, f.user.id, MembershipType::Unmanaged)
            .await
            .unwrap();
    }
    tx.commit().await.unwrap();
}

#[tokio::test]
async fn prompt_none_settles_the_organization_scope_as_a_login_does() {
    let f = Fixture::new().await;
    let jar = signed_in(&f).await;
    organization(&f, ACME, true).await;
    organization(&f, GLOBEX, false).await;

    let foreign = silently(&f, &jar, &[(param::SCOPE, GLOBEX_ONLY)]).await;
    assert_eq!(error(&foreign).as_deref(), Some(ACCESS_DENIED));
    assert_eq!(query_value(&foreign, param::CODE), None);

    let only = silently(&f, &jar, &[(param::SCOPE, ANY_ORGANIZATION)]).await;
    let code = query_value(&only, param::CODE).expect("the user's only organization");
    assert_eq!(
        f.exchange(OTHER, &code).await.claims["organization"],
        serde_json::json!([ACME])
    );
}

#[tokio::test]
async fn prompt_none_cannot_choose_among_several_organizations() {
    let f = Fixture::new().await;
    let jar = signed_in(&f).await;
    organization(&f, ACME, true).await;
    organization(&f, GLOBEX, true).await;
    let asked = silently(&f, &jar, &[(param::SCOPE, ANY_ORGANIZATION)]).await;
    assert_eq!(error(&asked).as_deref(), Some(INTERACTION_REQUIRED));
    assert_eq!(query_value(&asked, param::CODE), None);
}
