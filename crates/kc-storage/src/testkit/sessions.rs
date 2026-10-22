use chrono::Duration;
use kc_model::{
    Assurance, AuthenticationLevel, AuthenticationMethod, ClientId, ClientSession, Impersonation,
    PresentedToken, RefreshTokenState, SessionKind, SignIn, UserId, UserSession, UserSessionId,
};

use super::{Fixture, assert_kind, at};
use crate::{ErrorKind, Store};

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
        at() + Duration::minutes(started_minutes),
        at() + Duration::minutes(started_minutes + ttl_minutes),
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
                .signed_in(SignIn::Fresh(password), at() + Duration::minutes(1)),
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

    let now = at() + Duration::minutes(15);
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
                .refreshed(now, now + Duration::minutes(30))
                .signed_in(SignIn::StepUp(otp), now),
        )
        .await
        .unwrap();
    assert_eq!(
        sessions
            .get(f.realm, first.id, at() + Duration::minutes(40))
            .await
            .unwrap(),
        Some(refreshed.clone())
    );
    assert_eq!(refreshed.assurance.methods.len(), 2);
    let impersonating = sessions
        .update(refreshed.clone().with_impersonating(Some(second.id)))
        .await
        .unwrap();
    let impersonated = sessions
        .update(second.clone().with_impersonated_by(Impersonation {
            actor: alice.id,
            actor_session: first.id,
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

    assert_eq!(sessions.purge(now).await.unwrap(), 1);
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
        ClientSession::new(&user_session, client, at(), at() + Duration::minutes(ttl))
    };

    clients.put(part(web.id, 30)).await.unwrap();
    clients.put(part(api.id, 1)).await.unwrap();
    let rotated = clients
        .put(ClientSession {
            refresh_tokens: RefreshTokenState {
                latest: Some("rt-2".into()),
                presented: Some(PresentedToken {
                    id: "rt-1".into(),
                    uses: 1,
                }),
            },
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

    let now = at() + Duration::minutes(10);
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
