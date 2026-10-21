use super::{Fixture, expect_err, parse};
use crate::{ClientQuery, Page, Store};

pub async fn commit_and_rollback(store: &dyn Store) {
    let f = Fixture::new(store, "acme").await;

    let tx = f.tx(store).await;
    tx.clients().create(f.client("rolled-back")).await.unwrap();
    assert!(
        tx.clients()
            .get_by_client_id(f.realm, &parse("rolled-back"))
            .await
            .unwrap()
            .is_some()
    );
    tx.rollback().await.unwrap();

    let tx = f.tx(store).await;
    tx.clients().create(f.client("dropped")).await.unwrap();
    drop(tx);

    let tx = f.tx(store).await;
    tx.clients().create(f.client("committed")).await.unwrap();
    tx.commit().await.unwrap();

    let tx = f.tx(store).await;
    let found: Vec<String> = tx
        .clients()
        .search(f.realm, &ClientQuery::default(), Page::ALL)
        .await
        .unwrap()
        .into_iter()
        .map(|c| c.client_id.into())
        .collect();
    assert_eq!(found, ["committed"]);
}

/// The losing writer may fail when writing or when committing.
pub async fn concurrent_writers_conflict(store: &dyn Store) {
    let f = Fixture::new(store, "acme").await;
    let first = f.tx(store).await;
    let second = f.tx(store).await;
    let seen_by_first = first.realms().get(f.realm).await.unwrap().unwrap();
    let seen_by_second = second.realms().get(f.realm).await.unwrap().unwrap();

    first
        .realms()
        .update(seen_by_first.with_display_name("first"))
        .await
        .unwrap();
    first.commit().await.unwrap();
    let outcome = match second
        .realms()
        .update(seen_by_second.with_display_name("second"))
        .await
    {
        Ok(_) => second.commit().await,
        Err(err) => Err(err),
    };
    let err = expect_err(outcome);
    assert!(err.is_retryable(), "unexpected error: {err}");

    let tx = f.tx(store).await;
    let stored = tx.realms().get(f.realm).await.unwrap().unwrap();
    assert_eq!(stored.display_name.as_deref(), Some("first"));
}
