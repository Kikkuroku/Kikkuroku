use kc_model::{Component, ComponentId, CustomComponent, Group, GroupId};

use super::{Fixture, expect_err, parse};
use crate::{StorageError, StorageResult, Store, TenantTransaction};

mod names {
    pub(super) const TENANT: &str = "acme";
    pub(super) const FIRST: &str = "first";
    pub(super) const SECOND: &str = "second";
    pub(super) const BELOW_FIRST: &str = "below-first";
    pub(super) const PROVIDER_TYPE: &str = "keys";
    pub(super) const PROVIDER: &str = "rsa-generated";
}

/// The error of the transaction that lost: it failed when moving or when committing.
async fn loser<T>(tx: Box<dyn TenantTransaction>, moved: StorageResult<T>) -> StorageError {
    expect_err(match moved {
        Ok(_) => tx.commit().await,
        Err(err) => Err(err),
    })
}

/// Two transactions begun together move one group under another and that other below the
/// first, the second while the first has not committed yet: one commits, the other fails with
/// a retryable error, and no parent cycle is stored.
pub async fn concurrent_group_moves_close_no_cycle(store: &dyn Store) {
    let f = Fixture::new(store, names::TENANT).await;
    let tx = f.tx(store).await;
    let first_group = tx.groups().create(f.group(names::FIRST)).await.unwrap();
    let second_group = tx.groups().create(f.group(names::SECOND)).await.unwrap();
    let below_first = tx
        .groups()
        .create(Fixture::subgroup(&first_group, names::BELOW_FIRST))
        .await
        .unwrap();
    tx.commit().await.unwrap();

    let first = f.tx(store).await;
    let second = f.tx(store).await;
    first.groups().get(f.realm, first_group.id).await.unwrap();
    second.groups().get(f.realm, second_group.id).await.unwrap();

    first
        .groups()
        .update(Group {
            parent_id: Some(second_group.id),
            ..first_group.clone()
        })
        .await
        .unwrap();
    let (moved, committed) = tokio::join!(
        second.groups().update(Group {
            parent_id: Some(below_first.id),
            ..second_group.clone()
        }),
        first.commit()
    );
    committed.unwrap();
    let err = loser(second, moved).await;
    assert!(err.is_retryable(), "unexpected error: {err}");

    let tx = f.tx(store).await;
    assert_eq!(
        tx.groups()
            .ancestors(f.realm, first_group.id)
            .await
            .unwrap(),
        [second_group.id]
    );
    assert_eq!(
        tx.groups()
            .ancestors(f.realm, second_group.id)
            .await
            .unwrap(),
        Vec::<GroupId>::new()
    );
}

/// As [`concurrent_group_moves_close_no_cycle`], for components.
pub async fn concurrent_component_moves_close_no_cycle(store: &dyn Store) {
    let f = Fixture::new(store, names::TENANT).await;
    let component = |name: &str| {
        Component::new(
            ComponentId::generate(),
            f.realm,
            name,
            CustomComponent::new(parse(names::PROVIDER_TYPE), parse(names::PROVIDER)),
        )
    };
    let tx = f.tx(store).await;
    let first_component = tx
        .components()
        .create(component(names::FIRST))
        .await
        .unwrap();
    let second_component = tx
        .components()
        .create(component(names::SECOND))
        .await
        .unwrap();
    tx.commit().await.unwrap();

    let first = f.tx(store).await;
    let second = f.tx(store).await;
    first
        .components()
        .get(f.realm, first_component.id)
        .await
        .unwrap();
    second
        .components()
        .get(f.realm, second_component.id)
        .await
        .unwrap();

    first
        .components()
        .update(Component {
            parent_id: Some(second_component.id),
            ..first_component.clone()
        })
        .await
        .unwrap();
    let (moved, committed) = tokio::join!(
        second.components().update(Component {
            parent_id: Some(first_component.id),
            ..second_component.clone()
        }),
        first.commit()
    );
    committed.unwrap();
    let err = loser(second, moved).await;
    assert!(err.is_retryable(), "unexpected error: {err}");

    let tx = f.tx(store).await;
    let stored = async |id: ComponentId| tx.components().get(f.realm, id).await.unwrap().unwrap();
    assert_eq!(
        stored(first_component.id).await.parent_id,
        Some(second_component.id)
    );
    assert_eq!(stored(second_component.id).await.parent_id, None);
}
