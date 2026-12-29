use kc_federation::Lookup;
use kc_federation::testkit::FakeFederation;
use kc_model::{SessionKind, TimeDelta, Timestamp, UserSession, UserSessionId};

use super::{Fixture, PASSWORD, federations, person, username};

const PROVIDER: &str = "directory";
/// The default re-check period and grace, in seconds.
const RECHECK: i64 = 300;
const GRACE: i64 = 900;

#[tokio::test]
async fn users_their_directory_withdrew_lose_their_sessions_at_a_recheck() {
    let jane = username("jane");
    let fixture = Fixture::new().await;
    fixture.provider(PROVIDER, |settings| settings).await;
    let tx = fixture.tx().await;
    let context = fixture.realm.context();
    let present = FakeFederation::default().with_user(person("1", "jane"), PASSWORD);
    let now = Timestamp::now();
    let imported = federations(present.clone())
        .import(tx.as_ref(), &fixture.realm, &[Lookup::Username(&jane)], now)
        .await
        .unwrap()
        .unwrap();
    for kind in [SessionKind::Online, SessionKind::Offline] {
        tx.user_sessions()
            .create(UserSession::new(
                UserSessionId::generate(),
                context,
                imported.id,
                kind,
                now,
                now + TimeDelta::days(1),
            ))
            .await
            .unwrap();
    }
    let at = |seconds: i64| now + TimeDelta::seconds(seconds);
    let disabled = federations(
        FakeFederation::default().with_user(person("1", "jane").with_enabled(false), PASSWORD),
    );
    let unreachable = federations(present.clone().unavailable(PROVIDER));
    let present = federations(present);

    assert!(
        present
            .recheck(tx.as_ref(), &fixture.realm, &imported, now)
            .await
            .unwrap()
    );
    assert!(
        disabled
            .recheck(tx.as_ref(), &fixture.realm, &imported, at(RECHECK - 1))
            .await
            .unwrap(),
        "the directory is asked at most once per period"
    );
    assert!(
        unreachable
            .recheck(tx.as_ref(), &fixture.realm, &imported, at(RECHECK))
            .await
            .unwrap(),
        "its last confirmation stands while it cannot be reached"
    );
    assert!(
        !unreachable
            .recheck(tx.as_ref(), &fixture.realm, &imported, at(GRACE))
            .await
            .unwrap(),
        "but no longer than the grace period"
    );
    let sessions = tx
        .user_sessions()
        .list_for_user(context, imported.id, at(GRACE))
        .await
        .unwrap();
    assert_eq!(
        sessions.len(),
        2,
        "an unreachable directory revokes nothing"
    );

    let later = at(GRACE + RECHECK);
    assert!(
        !disabled
            .recheck(tx.as_ref(), &fixture.realm, &imported, later)
            .await
            .unwrap()
    );
    let stored = tx.users().get(context, imported.id).await.unwrap().unwrap();
    assert!(!stored.enabled);
    assert_eq!(stored.revoked_before, Some(later));
    let sessions = tx
        .user_sessions()
        .list_for_user(context, imported.id, later)
        .await
        .unwrap();
    assert!(sessions.is_empty(), "offline sessions go with the others");

    let gone = federations(FakeFederation::default());
    assert!(
        !gone
            .recheck(tx.as_ref(), &fixture.realm, &stored, later)
            .await
            .unwrap()
    );
    let deleted = tx.users().get(context, imported.id).await.unwrap();
    assert_eq!(
        deleted, None,
        "a user the directory no longer has is deleted"
    );
}

#[tokio::test]
async fn local_users_are_never_asked_about() {
    let fixture = Fixture::new().await;
    fixture.provider(PROVIDER, |settings| settings).await;
    let tx = fixture.tx().await;
    let local = tx
        .users()
        .create(kc_model::User::new(
            kc_model::UserId::generate(),
            fixture.realm.context(),
            username("local"),
            Timestamp::now(),
        ))
        .await
        .unwrap();
    let unreachable = federations(FakeFederation::default().unavailable(PROVIDER));
    assert!(
        unreachable
            .recheck(tx.as_ref(), &fixture.realm, &local, Timestamp::now())
            .await
            .unwrap()
    );
}
