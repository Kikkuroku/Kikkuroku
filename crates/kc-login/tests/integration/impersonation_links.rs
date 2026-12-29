use std::collections::BTreeSet;

use kc_login::{Login, Navigation, Outcome};
use kc_model::vocabulary::required_action;
use kc_model::{
    ActorHome, Alias, Client, EventKind, ImpersonationExchange, OidcSettings, SessionKind,
    TenantContext, TimeDelta, Timestamp, User, UserId, UserSession, UserSessionId,
};
use kc_oidc::impersonation::{ImpersonationToken, Impersonator};
use kc_oidc::vocabulary::{action_link, param, prompt};
use kc_oidc::{Actor, Issuer};
use kc_storage::Store;
use url::Url;

use crate::application_actions::signed_in;
use crate::common::{Fixture, ISSUER, Jar, PASSWORD, query_value};

const SUPPORT: &str = "alice";
const CLIENT: &str = "spa";
const OTHER: &str = "other";
const CONSENTING: &str = "consenting";
const HOME: &str = "https://app.example/home";
const STAFF: &str = "https://id.example/realms/staff";
const LOGIN_REQUIRED: &str = "login_required";
const NO_AGE: &str = "3600";

/// jane's realm, where alice may act as her at `spa` and `consenting` but not at `other`.
struct Scene {
    f: Fixture,
    actor: UserId,
    actor_session: UserSessionId,
}

impl Scene {
    async fn new() -> Self {
        let f = Fixture::new().await;
        let now = Timestamp::now();
        let ctx = f.realm.context();
        let tx = f.store.begin(f.tenant.context()).await.unwrap();
        for client in [CLIENT, CONSENTING] {
            let client = tx
                .clients()
                .get_by_client_id(ctx, &client.parse().unwrap())
                .await
                .unwrap()
                .unwrap();
            tx.clients().update(open(client)).await.unwrap();
        }
        let actor = tx
            .users()
            .create(User::new(
                UserId::generate(),
                ctx,
                SUPPORT.parse().unwrap(),
                now,
            ))
            .await
            .unwrap();
        let session = tx
            .user_sessions()
            .create(UserSession::new(
                UserSessionId::generate(),
                ctx,
                actor.id,
                SessionKind::Online,
                now,
                now + TimeDelta::minutes(20),
            ))
            .await
            .unwrap();
        tx.commit().await.unwrap();
        f.store_login_events().await;
        Self {
            f,
            actor: actor.id,
            actor_session: session.id,
        }
    }

    /// The key of a link opening `spa` as jane, which alice's session names.
    async fn link(&self) -> String {
        let keys = self.f.keys().await;
        let issuer = Issuer {
            url: ISSUER,
            keys: &keys,
            now: Timestamp::now(),
        };
        let acting = UserSessionId::generate();
        let session = self.session(self.actor_session).await.unwrap();
        let token = ImpersonationToken::new(
            &issuer,
            (self.f.user.id, acting),
            (CLIENT.parse().unwrap(), Url::parse(HOME).unwrap()),
            Impersonator {
                sub: self.actor,
                username: SUPPORT.parse().unwrap(),
                sid: self.actor_session,
                home: ActorHome {
                    context: self.f.realm.context(),
                    tenant: self.f.tenant.name.clone(),
                    realm: self.f.realm.name.clone(),
                    issuer: STAFF.to_owned(),
                },
            },
            session.expires_at,
        )
        .unwrap();
        let tx = self.f.store.begin(self.tenant()).await.unwrap();
        tx.user_sessions()
            .update(session.with_impersonating(Some(acting)))
            .await
            .unwrap();
        tx.commit().await.unwrap();
        token
            .url(&issuer)
            .unwrap()
            .query_pairs()
            .find(|(name, _)| name == action_link::KEY)
            .unwrap()
            .1
            .into_owned()
    }

    async fn open(&self, jar: &Jar, key: &str) -> Login {
        self.open_as(jar, key, Navigation::TopLevel).await
    }

    async fn open_as(&self, jar: &Jar, key: &str, navigation: Navigation) -> Login {
        self.f
            .with_browser(jar, async |browser| {
                let browser = kc_login::Browser {
                    navigation,
                    ..browser
                };
                Box::pin(self.f.service.open_link(browser, key, false))
                    .await
                    .unwrap()
            })
            .await
    }

    /// A browser alice opened a link in.
    async fn acting(&self) -> Jar {
        let opened = self.open(&Jar::default(), &self.link().await).await;
        assert!(leads_home(&opened), "{:?}", opened.outcome);
        Jar::default().absorb(&opened)
    }

    fn tenant(&self) -> TenantContext {
        self.f.tenant.context()
    }

    async fn session(&self, id: UserSessionId) -> Option<UserSession> {
        let tx = self.f.store.begin(self.tenant()).await.unwrap();
        tx.user_sessions()
            .get(self.f.realm.context(), id, Timestamp::now())
            .await
            .unwrap()
    }

    async fn sessions(&self) -> Vec<UserSession> {
        let tx = self.f.store.begin(self.tenant()).await.unwrap();
        tx.user_sessions()
            .list_for_user(self.f.realm.context(), self.f.user.id, Timestamp::now())
            .await
            .unwrap()
    }

    async fn end(&self, id: UserSessionId) {
        let tx = self.f.store.begin(self.tenant()).await.unwrap();
        tx.user_sessions()
            .delete(self.f.realm.context(), id)
            .await
            .unwrap();
        tx.commit().await.unwrap();
    }

    async fn update_user(&self, id: UserId, change: impl FnOnce(User) -> User) {
        let tx = self.f.store.begin(self.tenant()).await.unwrap();
        let user = tx
            .users()
            .get(self.f.realm.context(), id)
            .await
            .unwrap()
            .unwrap();
        tx.users().update(change(user)).await.unwrap();
        tx.commit().await.unwrap();
    }
}

fn open(client: Client) -> Client {
    let settings = client.oidc().unwrap().clone();
    Client {
        home_url: Some(Url::parse(HOME).unwrap()),
        ..client
    }
    .with_oidc(OidcSettings {
        impersonation: ImpersonationExchange::Enabled,
        ..settings
    })
}

fn leads_home(login: &Login) -> bool {
    login.outcome == Outcome::Redirect(Url::parse(HOME).unwrap())
}

fn asks(login: &Login) -> bool {
    matches!(login.outcome, Outcome::Page { .. })
}

#[tokio::test]
async fn a_link_signs_the_browser_in_once_at_clients_that_allow_it() {
    let s = Scene::new().await;
    let key = s.link().await;
    let opened = s.open(&Jar::default(), &key).await;
    assert!(leads_home(&opened), "{:?}", opened.outcome);
    let jar = Jar::default().absorb(&opened);
    let again = s.open(&Jar::default(), &key).await;
    assert!(matches!(again.outcome, Outcome::Error(_)));

    let login = s.f.authorize(&jar, CLIENT, &[]).await;
    let code = query_value(&login, param::CODE).unwrap();
    let token = s.f.exchange(CLIENT, &code).await;
    assert_eq!(
        token.act,
        Some(Actor {
            iss: Some(STAFF.to_owned()),
            sub: s.actor,
            client_id: None,
            act: None,
        })
    );
    let [session] = s.sessions().await.try_into().unwrap();
    assert_eq!(token.sid, Some(session.id));
    assert_eq!(
        session.impersonated_by.as_ref().map(|by| by.actor),
        Some(s.actor)
    );
    assert!(session.expires_at <= s.session(s.actor_session).await.unwrap().expires_at);

    assert!(asks(&s.f.authorize(&jar, OTHER, &[]).await));
    let silent = [(param::PROMPT, prompt::NONE)];
    let refused = s.f.authorize(&jar, OTHER, &silent).await;
    assert_eq!(
        query_value(&refused, param::ERROR).as_deref(),
        Some(LOGIN_REQUIRED)
    );

    let events = s.f.login_events().await;
    let event = events
        .iter()
        .find(|event| event.kind == EventKind::Impersonate)
        .unwrap();
    assert_eq!(event.user_id, Some(s.f.user.id));
    assert!(event.details.values().any(|value| value == SUPPORT));
}

#[tokio::test]
async fn links_work_only_for_navigations_while_the_actor_acts_and_the_user_is_enabled() {
    let s = Scene::new().await;
    let refused = |login: Login| matches!(login.outcome, Outcome::Error(_));
    let jar = Jar::default();

    let key = s.link().await;
    assert!(refused(s.open_as(&jar, &key, Navigation::Embedded).await));
    let newer = s.link().await;
    assert!(
        refused(s.open(&jar, &key).await),
        "a newer link replaced it"
    );

    s.update_user(s.f.user.id, |user| User {
        enabled: false,
        ..user
    })
    .await;
    assert!(refused(s.open(&jar, &newer).await));
    s.update_user(s.f.user.id, |user| User {
        enabled: true,
        ..user
    })
    .await;
    s.end(s.actor_session).await;
    assert!(refused(s.open(&jar, &newer).await));
    assert_eq!(s.sessions().await, []);
}

#[tokio::test]
async fn an_impersonation_ends_with_the_actors_session_or_account() {
    let s = Scene::new().await;
    let jar = s.acting().await;
    s.update_user(s.actor, |user| User {
        enabled: false,
        ..user
    })
    .await;
    assert!(asks(&s.f.authorize(&jar, CLIENT, &[]).await));
    s.update_user(s.actor, |user| User {
        enabled: true,
        ..user
    })
    .await;
    assert!(query_value(&s.f.authorize(&jar, CLIENT, &[]).await, param::CODE).is_some());
    s.end(s.actor_session).await;
    assert!(asks(&s.f.authorize(&jar, CLIENT, &[]).await));
}

#[tokio::test]
async fn what_only_the_user_may_do_asks_for_their_login() {
    let s = Scene::new().await;
    let jar = s.acting().await;
    assert!(asks(&s.f.authorize(&jar, CONSENTING, &[]).await));
    let action = [(param::ACTION, required_action::UPDATE_PASSWORD)];
    assert!(asks(&s.f.authorize(&jar, CLIENT, &action).await));
    let fresh = [(param::MAX_AGE, NO_AGE)];
    assert!(asks(&s.f.authorize(&jar, CLIENT, &fresh).await));

    s.update_user(s.f.user.id, |user| User {
        required_actions: BTreeSet::from([Alias::parse(required_action::UPDATE_PASSWORD).unwrap()]),
        ..user
    })
    .await;
    let pending = s.f.authorize(&jar, CLIENT, &[]).await;
    assert!(
        matches!(
            &pending.outcome,
            Outcome::Page {
                page: kc_authn::Page::Login { .. },
                ..
            }
        ),
        "{:?}",
        pending.outcome
    );
}

#[tokio::test]
async fn the_users_own_login_never_goes_on_in_the_impersonators_session() {
    let s = Scene::new().await;
    let jar = s.acting().await;
    let page = s.f.authorize(&jar, OTHER, &[]).await;
    let jar = jar.absorb(&page);
    let done = s.f.answer(&jar, &page, PASSWORD).await;
    let code = query_value(&done, param::CODE).unwrap();
    assert_eq!(s.f.exchange(OTHER, &code).await.act, None);
    let own: Vec<bool> = s
        .sessions()
        .await
        .iter()
        .map(|session| session.impersonated_by.is_none())
        .collect();
    assert_eq!(own.len(), 2);
    assert!(own.contains(&true));
}

#[tokio::test]
async fn opening_a_link_ends_the_session_the_browser_had() {
    let s = Scene::new().await;
    let jar = signed_in(&s.f).await;
    let [before] = s.sessions().await.try_into().unwrap();
    let opened = s.open(&jar, &s.link().await).await;
    assert!(leads_home(&opened));
    assert_eq!(s.session(before.id).await, None);
    assert_eq!(opened.logged_out.sessions.len(), 1);
}
