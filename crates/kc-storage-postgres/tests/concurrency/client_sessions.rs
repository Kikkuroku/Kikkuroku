use chrono::Duration;
use kc_model::{
    Client, ClientId, ClientSession, Realm, RealmContext, RealmId, SessionKind, Tenant, TenantId,
    User, UserId, UserSession, UserSessionId,
};
use kc_storage::{ErrorKind, Store, TenantTransaction};

use super::at;
use crate::support::fresh_store;

/// A realm with one client session, of the client and the user session it returns.
async fn session(store: &dyn Store) -> (Tenant, RealmContext, UserSessionId, ClientId) {
    let sys = store.begin_system().await.unwrap();
    let tenant = sys
        .tenants()
        .create(Tenant::new(
            TenantId::generate(),
            "acme".parse().unwrap(),
            at(),
        ))
        .await
        .unwrap();
    sys.commit().await.unwrap();
    let tx = store.begin(tenant.context()).await.unwrap();
    let realm = tx
        .realms()
        .create(Realm::new(
            RealmId::generate(),
            tenant.context(),
            "main".parse().unwrap(),
        ))
        .await
        .unwrap()
        .context();
    let client = tx
        .clients()
        .create(Client::new(
            ClientId::generate(),
            realm,
            "spa".parse().unwrap(),
        ))
        .await
        .unwrap();
    let user = tx
        .users()
        .create(User::new(
            UserId::generate(),
            realm,
            "jane".parse().unwrap(),
            at(),
        ))
        .await
        .unwrap();
    let user_session = tx
        .user_sessions()
        .create(UserSession::new(
            UserSessionId::generate(),
            realm,
            user.id,
            SessionKind::Online,
            at(),
            at() + Duration::hours(1),
        ))
        .await
        .unwrap();
    tx.client_sessions()
        .put(ClientSession::new(
            &user_session,
            client.id,
            at(),
            at() + Duration::hours(1),
        ))
        .await
        .unwrap();
    tx.commit().await.unwrap();
    (tenant, realm, user_session.id, client.id)
}

async fn read(
    tx: &dyn TenantTransaction,
    (realm, user_session, client): (RealmContext, UserSessionId, ClientId),
) -> ClientSession {
    tx.client_sessions()
        .get(realm, user_session, client, at())
        .await
        .unwrap()
        .unwrap()
}

/// Refresh token rotation reads a client session and writes it back; of two transactions doing
/// so at once, the second fails to write as a retryable conflict, so no rotation is lost.
#[tokio::test]
async fn of_two_rotations_of_one_client_session_the_second_conflicts() {
    let store = fresh_store().await;
    let (tenant, realm, user_session, client) = session(&store).await;
    let first = store.begin(tenant.context()).await.unwrap();
    let second = store.begin(tenant.context()).await.unwrap();
    let key = (realm, user_session, client);
    let (by_first, by_second) = (
        read(first.as_ref(), key).await,
        read(second.as_ref(), key).await,
    );
    let rotated = |session: ClientSession, family: &str| ClientSession {
        refresh_tokens: session.refresh_tokens.clone().issued(family, family),
        ..session
    };

    first
        .client_sessions()
        .put(rotated(by_first, "first"))
        .await
        .unwrap();
    first.commit().await.unwrap();
    let lost = second
        .client_sessions()
        .put(rotated(by_second, "second"))
        .await
        .map(|_| ());
    let committed = match lost {
        Ok(()) => second.commit().await,
        Err(error) => Err(error),
    };
    assert_eq!(
        committed.map_err(|error| error.kind()),
        Err(ErrorKind::Conflict),
        "the second write would lose the first's family"
    );

    let check = store.begin(tenant.context()).await.unwrap();
    let kept = read(check.as_ref(), key).await;
    assert!(kept.refresh_tokens.family("first").is_some());
    check.rollback().await.unwrap();
}
