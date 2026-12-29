use kc_model::{
    ActorHome, Alias, Assurance, AuthenticationLevel, AuthenticationMethod, BrokerSession,
    ClientId, ClientSession, Impersonation, PresentedToken, RealmId, RefreshTokenState, SecretHash,
    SessionKind, SignIn, TenantContext, TenantId, TimeDelta, UserAgent, UserId, UserSession,
    UserSessionId,
};

use super::{Fixture, assert_kind, at, pages};
use crate::{BrokerMatch, BrokerSessions, ErrorKind, Page, Position, SessionQuery, Store};

/// The hash of a browser's single sign-on secret; storage keeps it as it is.
const BROWSER_HASH: &str = "$sha256$browser";
const USER_AGENT: &str = "Mozilla/5.0 (X11; Linux x86_64) Firefox/131.0";

fn session(
    f: &Fixture,
    user: UserId,
    kind: SessionKind,
    started_minutes: i64,
    ttl_minutes: i64,
) -> UserSession {
    UserSession::new(
        UserSessionId::generate(),
        f.realm,
        user,
        kind,
        at() + TimeDelta::minutes(started_minutes),
        at() + TimeDelta::minutes(started_minutes + ttl_minutes),
    )
}

pub async fn user_sessions(store: &dyn Store) {
    let f = Fixture::new(store, "acme").await;
    let tx = f.tx(store).await;
    let sessions = tx.user_sessions();
    let alice = tx.users().create(f.user("alice")).await.unwrap();
    let bob = tx.users().create(f.user("bob")).await.unwrap();

    let password = Assurance::default()
        .with_level(AuthenticationLevel::new(1), at())
        .with_method(AuthenticationMethod::Password);
    let first = sessions
        .create(
            session(&f, alice.id, SessionKind::Online, 0, 30)
                .signed_in(SignIn::Fresh(password), at() + TimeDelta::minutes(1))
                .with_browser(SecretHash::from_phc(BROWSER_HASH).unwrap())
                .with_user_agent(UserAgent::from_header(USER_AGENT)),
        )
        .await
        .unwrap();
    let second = sessions
        .create(session(&f, alice.id, SessionKind::Online, 5, 30))
        .await
        .unwrap();
    let offline = sessions
        .create(session(&f, alice.id, SessionKind::Offline, 10, 600))
        .await
        .unwrap();
    let short = sessions
        .create(session(&f, bob.id, SessionKind::Online, 0, 1))
        .await
        .unwrap();
    assert_kind(
        sessions
            .create(session(&f, UserId::generate(), SessionKind::Online, 0, 30))
            .await,
        ErrorKind::InvalidReference,
    );

    let now = at() + TimeDelta::minutes(15);
    assert_eq!(
        sessions.get(f.realm, first.id, now).await.unwrap(),
        Some(first.clone())
    );
    assert!(
        sessions
            .get(f.realm, short.id, now)
            .await
            .unwrap()
            .is_none()
    );
    let listed: Vec<UserSessionId> = sessions
        .list_for_user(f.realm, alice.id, now)
        .await
        .unwrap()
        .into_iter()
        .map(|s| s.id)
        .collect();
    assert_eq!(listed, [first.id, second.id, offline.id]);

    let otp = Assurance::default()
        .with_level(AuthenticationLevel::new(2), now)
        .with_method(AuthenticationMethod::OneTimePassword);
    let refreshed = sessions
        .update(
            first
                .clone()
                .refreshed(now, now + TimeDelta::minutes(30))
                .signed_in(SignIn::StepUp(otp), now),
        )
        .await
        .unwrap();
    assert_eq!(
        sessions
            .get(f.realm, first.id, at() + TimeDelta::minutes(40))
            .await
            .unwrap(),
        Some(refreshed.clone())
    );
    assert_eq!(refreshed.assurance.methods.len(), 2);
    let elsewhere = TenantContext::new(TenantId::generate()).realm(RealmId::generate());
    let impersonating = sessions
        .update(
            refreshed
                .clone()
                .with_impersonating_in(elsewhere, second.id),
        )
        .await
        .unwrap();
    let impersonated = sessions
        .update(second.clone().with_impersonated_by(Impersonation {
            actor: alice.id,
            actor_session: first.id,
            home: Some(ActorHome {
                context: elsewhere,
                tenant: "acme".parse().unwrap(),
                realm: "staff".parse().unwrap(),
                issuer: "https://id.example.com/t/acme/realms/staff".to_owned(),
            }),
        }))
        .await
        .unwrap();
    assert_eq!(
        sessions.get(f.realm, first.id, now).await.unwrap(),
        Some(impersonating.clone())
    );
    assert_eq!(
        sessions.get(f.realm, second.id, now).await.unwrap(),
        Some(impersonated)
    );
    let refreshed = impersonating;
    assert_kind(
        sessions
            .update(UserSession {
                user_id: bob.id,
                ..refreshed
            })
            .await,
        ErrorKind::Constraint,
    );

    assert_eq!(
        sessions
            .delete_for_user(f.realm, alice.id, Some(SessionKind::Online))
            .await
            .unwrap(),
        2
    );
    let remaining: Vec<UserSessionId> = sessions
        .list_for_user(f.realm, alice.id, now)
        .await
        .unwrap()
        .into_iter()
        .map(|s| s.id)
        .collect();
    assert_eq!(remaining, [offline.id]);

    assert_eq!(sessions.purge(now, u64::MAX).await.unwrap(), 1);
    assert!(sessions.delete(f.realm, offline.id).await.unwrap());
    assert!(!sessions.delete(f.realm, offline.id).await.unwrap());

    let doomed = sessions
        .create(session(&f, bob.id, SessionKind::Online, 0, 60))
        .await
        .unwrap();
    assert!(tx.users().delete(f.realm, bob.id).await.unwrap());
    assert!(
        sessions
            .get(f.realm, doomed.id, now)
            .await
            .unwrap()
            .is_none()
    );
}

pub async fn client_sessions(store: &dyn Store) {
    let f = Fixture::new(store, "acme").await;
    let tx = f.tx(store).await;
    let alice = tx.users().create(f.user("alice")).await.unwrap();
    let web = tx.clients().create(f.client("web")).await.unwrap();
    let api = tx.clients().create(f.client("api")).await.unwrap();
    let user_session = tx
        .user_sessions()
        .create(session(&f, alice.id, SessionKind::Online, 0, 60))
        .await
        .unwrap();
    let clients = tx.client_sessions();
    let part = |client: ClientId, ttl: i64| {
        ClientSession::new(&user_session, client, at(), at() + TimeDelta::minutes(ttl))
    };

    clients.put(part(web.id, 30)).await.unwrap();
    clients.put(part(api.id, 1)).await.unwrap();
    let rotated = clients
        .put(ClientSession {
            refresh_tokens: RefreshTokenState::default()
                .issued("rt-1", "rt-2")
                .issued("rt-3", "rt-3")
                .presented(
                    "rt-1",
                    &PresentedToken {
                        id: "rt-1".into(),
                        uses: 1,
                    },
                ),
            ..part(web.id, 30)
        })
        .await
        .unwrap();
    assert_kind(
        clients.put(part(ClientId::generate(), 30)).await,
        ErrorKind::InvalidReference,
    );
    let orphan = ClientSession {
        user_session_id: UserSessionId::generate(),
        ..part(web.id, 30)
    };
    assert_kind(clients.put(orphan).await, ErrorKind::InvalidReference);

    let now = at() + TimeDelta::minutes(10);
    assert_eq!(
        clients
            .get(f.realm, user_session.id, web.id, now)
            .await
            .unwrap(),
        Some(rotated)
    );
    assert!(
        clients
            .get(f.realm, user_session.id, api.id, now)
            .await
            .unwrap()
            .is_none()
    );
    let both_alive = at();
    let listed: Vec<ClientId> = clients
        .list_for_session(f.realm, user_session.id, both_alive)
        .await
        .unwrap()
        .into_iter()
        .map(|c| c.client_id)
        .collect();
    let expected: Vec<ClientId> = [web.id, api.id]
        .into_iter()
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect();
    assert_eq!(listed, expected);

    assert!(
        clients
            .delete(f.realm, user_session.id, api.id)
            .await
            .unwrap()
    );
    assert!(tx.clients().delete(f.realm, web.id).await.unwrap());
    assert_eq!(
        clients
            .list_for_session(f.realm, user_session.id, both_alive)
            .await
            .unwrap(),
        Vec::<ClientSession>::new()
    );

    let other = tx.clients().create(f.client("other")).await.unwrap();
    clients.put(part(other.id, 30)).await.unwrap();
    assert!(
        tx.user_sessions()
            .delete(f.realm, user_session.id)
            .await
            .unwrap()
    );
    assert!(
        clients
            .get(f.realm, user_session.id, other.id, both_alive)
            .await
            .unwrap()
            .is_none()
    );
}

mod listing_names {
    pub(super) const TENANT: &str = "acme";
    pub(super) const ALICE: &str = "alice";
    pub(super) const BOB: &str = "bob";
    pub(super) const WEB: &str = "web";
    pub(super) const CORP: &str = "corp";
    pub(super) const PARTNER: &str = "partner";
    pub(super) const SID: &str = "sid-1";
    pub(super) const OTHER_SID: &str = "sid-2";
    pub(super) const SUBJECT: &str = "u-1";
}

const SESSION_PAGE: u32 = 2;

pub async fn session_listings(store: &dyn Store) {
    use listing_names::{ALICE, BOB, CORP, OTHER_SID, PARTNER, SID, SUBJECT, TENANT, WEB};

    let f = Fixture::new(store, TENANT).await;
    let tx = f.tx(store).await;
    let sessions = tx.user_sessions();
    let alice = tx.users().create(f.user(ALICE)).await.unwrap();
    let bob = tx.users().create(f.user(BOB)).await.unwrap();
    let web = tx.clients().create(f.client(WEB)).await.unwrap();
    let created = [
        session(&f, alice.id, SessionKind::Online, 0, 60),
        session(&f, alice.id, SessionKind::Online, 0, 60),
        session(&f, bob.id, SessionKind::Online, 0, 60),
        session(&f, alice.id, SessionKind::Offline, 5, 600),
        session(&f, bob.id, SessionKind::Online, 10, 60),
        session(&f, bob.id, SessionKind::Online, 0, 1),
    ];
    for created in &created {
        sessions.create(created.clone()).await.unwrap();
    }
    let in_web = &created[2];
    tx.client_sessions()
        .put(ClientSession::new(
            in_web,
            web.id,
            at(),
            at() + TimeDelta::minutes(60),
        ))
        .await
        .unwrap();
    tx.client_sessions()
        .put(ClientSession::new(
            &created[4],
            web.id,
            at(),
            at() + TimeDelta::minutes(1),
        ))
        .await
        .unwrap();

    let now = at() + TimeDelta::minutes(15);
    let list = async |query: &SessionQuery, page| sessions.list(f.realm, query, page, now).await;
    let ids = |found: &[UserSession]| found.iter().map(|s| s.id).collect::<Vec<_>>();
    let all = list(&SessionQuery::default(), Page::ALL).await.unwrap();
    let live: Vec<&UserSession> = created
        .iter()
        .filter(|session| !session.is_expired(now))
        .collect();
    assert_eq!(all.len(), live.len(), "expired sessions are not listed");
    assert!(
        all.iter()
            .map(|s| Position::from((s.started_at, s.id)))
            .is_sorted(),
        "oldest first, then by id"
    );
    let walked = pages(
        |s: &UserSession| Position::from((s.started_at, s.id)),
        async |after| {
            let query = SessionQuery {
                after,
                ..SessionQuery::default()
            };
            list(&query, Page::first(SESSION_PAGE)).await.unwrap()
        },
    )
    .await;
    assert_eq!(walked.concat(), all);

    let of_alice = SessionQuery {
        user: Some(alice.id),
        ..SessionQuery::default()
    };
    assert_eq!(
        ids(&list(&of_alice, Page::ALL).await.unwrap()).len(),
        created.iter().filter(|s| s.user_id == alice.id).count()
    );
    let offline = SessionQuery {
        kind: Some(SessionKind::Offline),
        ..SessionQuery::default()
    };
    assert_eq!(
        ids(&list(&offline, Page::ALL).await.unwrap()),
        [created[3].id]
    );
    let with_web = SessionQuery {
        client: Some(web.id),
        ..SessionQuery::default()
    };
    assert_eq!(
        ids(&list(&with_web, Page::ALL).await.unwrap()),
        [in_web.id],
        "only live client sessions count"
    );
    let count = async |query: &SessionQuery| sessions.count(f.realm, query, now).await.unwrap();
    for query in [
        &SessionQuery::default(),
        &of_alice,
        &offline,
        &with_web,
        &SessionQuery {
            user: Some(bob.id),
            client: Some(web.id),
            kind: Some(SessionKind::Online),
            ..SessionQuery::default()
        },
    ] {
        let listed = list(query, Page::ALL).await.unwrap().len();
        assert_eq!(
            count(query).await,
            u64::try_from(listed).unwrap(),
            "{query:?}"
        );
    }
    let skipping = SessionQuery {
        after: Some(Position::from((all[0].started_at, all[0].id))),
        ..SessionQuery::default()
    };
    assert_eq!(
        count(&skipping).await,
        u64::try_from(all.len()).unwrap(),
        "counts ignore the position"
    );

    let corp: Alias = CORP.parse().unwrap();
    let brokered = |user: UserId, provider: &str, sid: Option<&str>| UserSession {
        broker: Some(BrokerSession {
            identity_provider: provider.parse().unwrap(),
            session_id: sid.map(str::to_owned),
            subject: SUBJECT.to_owned(),
        }),
        ..session(&f, user, SessionKind::Online, 1, 60)
    };
    let from_corp = [
        brokered(alice.id, CORP, Some(SID)),
        brokered(alice.id, CORP, Some(OTHER_SID)),
        brokered(alice.id, CORP, None),
    ];
    let from_partner = brokered(bob.id, PARTNER, Some(SID));
    for created in from_corp.iter().chain([&from_partner]) {
        sessions.create(created.clone()).await.unwrap();
    }
    assert_eq!(
        sessions.get(f.realm, from_corp[0].id, now).await.unwrap(),
        Some(from_corp[0].clone()),
        "the provider session is kept"
    );
    let of = |of: BrokerMatch| SessionQuery {
        broker: Some(BrokerSessions {
            provider: corp.clone(),
            of,
        }),
        ..SessionQuery::default()
    };
    assert_eq!(
        ids(&list(&of(BrokerMatch::Session(SID.to_owned())), Page::ALL)
            .await
            .unwrap()),
        [from_corp[0].id],
        "a provider session matches only the provider's"
    );
    let mut of_subject = from_corp.iter().map(|s| s.id).collect::<Vec<_>>();
    of_subject.sort_unstable();
    let mut found = ids(
        &list(&of(BrokerMatch::Subject(SUBJECT.to_owned())), Page::ALL)
            .await
            .unwrap(),
    );
    found.sort_unstable();
    assert_eq!(found, of_subject, "a subject matches each of its sessions");
}
