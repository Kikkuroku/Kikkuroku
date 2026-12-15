use std::collections::BTreeSet;

use chrono::Duration;
use kc_model::{
    AdminActor, AdminEvent, AdminOperation, AdminResource, EventId, EventKind, LoginEvent, Realm,
    RealmId,
};

use super::{Fixture, assert_kind, at, pages, parse};
use crate::{
    AdminEventQuery, ErrorKind, LoginEventQuery, Page, Position, ResourcePathPrefix, Store,
};

pub async fn login_events(store: &dyn Store) {
    let f = Fixture::new(store, "acme").await;
    let tx = f.tx(store).await;
    let events = tx.events();
    let alice = tx.users().create(f.user("alice")).await.unwrap();
    let event = |kind, minutes| {
        LoginEvent::new(
            EventId::generate(),
            f.realm,
            kind,
            at() + Duration::minutes(minutes),
        )
    };

    let login = event(EventKind::Login, 0)
        .for_user(alice.id)
        .for_client(parse("web"));
    events.store_login(login.clone()).await.unwrap();
    events
        .store_login(event(EventKind::Login, 5).failed("invalid_user_credentials"))
        .await
        .unwrap();
    events
        .store_login(
            event(EventKind::CodeToToken, 6)
                .for_user(alice.id)
                .for_client(parse("web")),
        )
        .await
        .unwrap();
    events
        .store_login(event(EventKind::Logout, 10).for_user(alice.id))
        .await
        .unwrap();
    assert_kind(
        events.store_login(login.clone()).await,
        ErrorKind::Duplicate,
    );

    let kinds = |found: Vec<LoginEvent>| found.into_iter().map(|e| e.kind).collect::<Vec<_>>();
    let all = events
        .login_events(f.realm, &LoginEventQuery::default(), Page::ALL)
        .await
        .unwrap();
    assert_eq!(
        kinds(all),
        [
            EventKind::Logout,
            EventKind::CodeToToken,
            EventKind::Login,
            EventKind::Login
        ]
    );
    let for_alice = LoginEventQuery {
        user: Some(alice.id),
        ..LoginEventQuery::default()
    };
    assert_eq!(
        events
            .login_events(f.realm, &for_alice, Page::first(2))
            .await
            .unwrap()
            .len(),
        2
    );
    let logins = LoginEventQuery {
        kinds: BTreeSet::from([EventKind::Login]),
        ..LoginEventQuery::default()
    };
    assert_eq!(
        events
            .login_events(f.realm, &logins, Page::ALL)
            .await
            .unwrap()
            .len(),
        2
    );
    let web = LoginEventQuery {
        client: Some(parse("web")),
        to: Some(at() + Duration::minutes(5)),
        ..LoginEventQuery::default()
    };
    assert_eq!(
        events.login_events(f.realm, &web, Page::ALL).await.unwrap(),
        [login]
    );

    assert!(tx.users().delete(f.realm, alice.id).await.unwrap());
    let kept = events
        .login_events(f.realm, &for_alice, Page::ALL)
        .await
        .unwrap();
    assert_eq!(kept.len(), 3);
    assert_eq!(
        events
            .purge_login(f.realm, at() + Duration::minutes(6), 1)
            .await
            .unwrap(),
        1,
        "at most the limit at a time"
    );
    assert_eq!(
        events
            .purge_login(f.realm, at() + Duration::minutes(6), u64::MAX)
            .await
            .unwrap(),
        1
    );
    assert_eq!(
        events
            .login_events(f.realm, &LoginEventQuery::default(), Page::ALL)
            .await
            .unwrap()
            .len(),
        2
    );
}

pub async fn admin_events(store: &dyn Store) {
    let f = Fixture::new(store, "acme").await;
    let tx = f.tx(store).await;
    let events = tx.events();
    let admin = tx.users().create(f.user("admin")).await.unwrap();
    let event = |operation, resource, minutes| AdminEvent {
        id: EventId::generate(),
        tenant_id: f.tenant.tenant_id(),
        realm_id: f.realm.realm_id(),
        time: at() + Duration::minutes(minutes),
        operation,
        resource,
        resource_path: "clients/1".to_owned(),
        representation: Some("{}".to_owned()),
        actor: AdminActor {
            realm_id: f.realm.realm_id(),
            client_id: None,
            user_id: Some(admin.id),
            ip_address: None,
        },
        error: None,
    };

    events
        .store_admin(event(AdminOperation::Create, AdminResource::Client, 0))
        .await
        .unwrap();
    events
        .store_admin(event(AdminOperation::Update, AdminResource::Client, 1))
        .await
        .unwrap();
    events
        .store_admin(event(AdminOperation::Delete, AdminResource::User, 2))
        .await
        .unwrap();
    let operations =
        |found: Vec<AdminEvent>| found.into_iter().map(|e| e.operation).collect::<Vec<_>>();
    let clients = AdminEventQuery {
        resources: BTreeSet::from([AdminResource::Client]),
        ..AdminEventQuery::default()
    };
    assert_eq!(
        operations(
            events
                .admin_events(f.realm, &clients, Page::ALL)
                .await
                .unwrap()
        ),
        [AdminOperation::Update, AdminOperation::Create]
    );
    let by_admin = AdminEventQuery {
        actor: Some(admin.id),
        from: Some(at() + Duration::minutes(1)),
        ..AdminEventQuery::default()
    };
    assert_eq!(
        events
            .admin_events(f.realm, &by_admin, Page::ALL)
            .await
            .unwrap()
            .len(),
        2
    );
    assert_eq!(
        events
            .purge_admin(f.realm, at() + Duration::minutes(2), u64::MAX)
            .await
            .unwrap(),
        2
    );

    let other = tx
        .realms()
        .create(Realm::new(RealmId::generate(), f.tenant, parse("other")))
        .await
        .unwrap();
    let foreign = LoginEvent::new(EventId::generate(), other.context(), EventKind::Login, at());
    events.store_login(foreign).await.unwrap();
    assert!(tx.realms().delete(other.context()).await.unwrap());
    assert_eq!(
        events
            .login_events(other.context(), &LoginEventQuery::default(), Page::ALL)
            .await
            .unwrap(),
        Vec::<LoginEvent>::new()
    );
    assert_eq!(
        events
            .admin_events(f.realm, &AdminEventQuery::default(), Page::ALL)
            .await
            .unwrap()
            .len(),
        1
    );
}

/// The history of an entity: its resource path and the paths below it, whole segments only, and
/// characters a pattern would read otherwise standing for themselves.
pub async fn admin_event_resource_paths(store: &dyn Store) {
    let f = Fixture::new(store, "acme").await;
    let tx = f.tx(store).await;
    let paths = [
        "clients/1",
        "clients/1/roles/a",
        "clients/10",
        "clients",
        "users/a_b%",
        "users/aXbY",
    ];
    for (minutes, path) in (0_i64..).zip(paths) {
        tx.events()
            .store_admin(AdminEvent {
                id: EventId::generate(),
                tenant_id: f.tenant.tenant_id(),
                realm_id: f.realm.realm_id(),
                time: at() + Duration::minutes(minutes),
                operation: AdminOperation::Update,
                resource: AdminResource::Client,
                resource_path: path.to_owned(),
                representation: None,
                actor: AdminActor {
                    realm_id: f.realm.realm_id(),
                    client_id: None,
                    user_id: None,
                    ip_address: None,
                },
                error: None,
            })
            .await
            .unwrap();
    }
    let below = |prefix: &str| {
        let query = AdminEventQuery {
            resource_path: ResourcePathPrefix::new(prefix),
            ..AdminEventQuery::default()
        };
        let events = tx.events();
        async move {
            events
                .admin_events(f.realm, &query, Page::ALL)
                .await
                .unwrap()
                .into_iter()
                .map(|event| event.resource_path)
                .collect::<Vec<_>>()
        }
    };
    assert_eq!(below("clients/1").await, ["clients/1/roles/a", "clients/1"]);
    assert_eq!(below("clients").await.len(), 4);
    assert_eq!(below("users/a_b%").await, ["users/a_b%"]);
    assert_eq!(below("users/a").await, Vec::<String>::new());
}

mod listing_names {
    pub(super) const TENANT: &str = "acme";
    pub(super) const ADMIN: &str = "admin";
    pub(super) const RESOURCE_PATH: &str = "users/1";
}

/// Events at three distinct times, three of them at the same time: a keyset listing must
/// order those by id and continue after any of them.
const EVENT_MINUTES: [i64; 6] = [0, 1, 1, 1, 2, 3];
const EVENT_PAGE: u32 = 2;

pub async fn event_listings(store: &dyn Store) {
    use listing_names::{ADMIN, RESOURCE_PATH, TENANT};

    let f = Fixture::new(store, TENANT).await;
    let tx = f.tx(store).await;
    let events = tx.events();
    let admin = tx.users().create(f.user(ADMIN)).await.unwrap();
    let time = |minutes| at() + Duration::minutes(minutes);
    for minutes in EVENT_MINUTES {
        let login = LoginEvent::new(
            EventId::generate(),
            f.realm,
            EventKind::Login,
            time(minutes),
        )
        .for_user(admin.id);
        events.store_login(login).await.unwrap();
        events
            .store_admin(AdminEvent {
                id: EventId::generate(),
                tenant_id: f.tenant.tenant_id(),
                realm_id: f.realm.realm_id(),
                time: time(minutes),
                operation: AdminOperation::Update,
                resource: AdminResource::User,
                resource_path: RESOURCE_PATH.to_owned(),
                representation: None,
                actor: AdminActor {
                    realm_id: f.realm.realm_id(),
                    client_id: None,
                    user_id: Some(admin.id),
                    ip_address: None,
                },
                error: None,
            })
            .await
            .unwrap();
    }

    let logins = events
        .login_events(f.realm, &LoginEventQuery::default(), Page::ALL)
        .await
        .unwrap();
    let newest_first: Vec<Position<EventId>> = logins
        .iter()
        .map(|e| Position::from((e.time, e.id)))
        .collect();
    assert!(
        newest_first.is_sorted_by(|newer, older| newer > older),
        "newest first, then by id descending"
    );
    let walked = pages(
        |e: &LoginEvent| Position::from((e.time, e.id)),
        async |after| {
            let query = LoginEventQuery {
                after,
                ..LoginEventQuery::default()
            };
            events
                .login_events(f.realm, &query, Page::first(EVENT_PAGE))
                .await
                .unwrap()
        },
    )
    .await;
    assert_eq!(
        walked.iter().map(Vec::len).collect::<Vec<_>>(),
        [2, 2, 2],
        "pages of {EVENT_PAGE}"
    );
    assert_eq!(walked.concat(), logins);
    let older = LoginEventQuery {
        after: Some(newest_first[1]),
        user: Some(admin.id),
        ..LoginEventQuery::default()
    };
    assert_eq!(
        events
            .login_events(f.realm, &older, Page::ALL)
            .await
            .unwrap(),
        logins[2..]
    );

    let admin_events = events
        .admin_events(f.realm, &AdminEventQuery::default(), Page::ALL)
        .await
        .unwrap();
    let walked = pages(
        |e: &AdminEvent| Position::from((e.time, e.id)),
        async |after| {
            let query = AdminEventQuery {
                after,
                ..AdminEventQuery::default()
            };
            events
                .admin_events(f.realm, &query, Page::first(EVENT_PAGE))
                .await
                .unwrap()
        },
    )
    .await;
    assert_eq!(walked.concat(), admin_events);
    assert_eq!(admin_events.len(), EVENT_MINUTES.len());
}
