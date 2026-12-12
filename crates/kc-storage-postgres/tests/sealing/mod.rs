//! Secrets at rest: sealed in every row that holds one, opened by the tenant's own data keys
//! only, and refused when changed or when the key encryption key is missing.

mod read_back;
mod rekeying;
mod rows;
mod secrets;
mod seed;
mod tenants;

use std::sync::Arc;

use kc_model::{Realm, RealmId};
use kc_storage::{ErrorKind, KeyEncryptionKeys, StorageError, Store};
use kc_storage_postgres::{PgStore, UnsealedSecrets};
use sea_query::{Alias as Name, Expr, ExprTrait, Query};
use uuid::Uuid;

use self::read_back::read_back;
use self::rows::{rows_of, sealed_values};
use self::secrets::{
    BROKER_TOKEN, FEDERATED_IDENTITIES, NAME, PROVIDER, QUEUED_MESSAGE, REALMS, SEALED, SECRETS,
    SETTINGS, SMTP_PASSWORD, TOKEN, at, parse,
};
use self::seed::seed;
use crate::row_level_security::{bind_tenant, scalars};
use crate::support::{TestKey, TestStore, fresh_store};

const OTHER_REALM: &str = "other";
const ID: &str = "id";

pub(super) fn keys(key: &Arc<TestKey>) -> KeyEncryptionKeys {
    KeyEncryptionKeys::new(Arc::clone(key) as Arc<dyn kc_storage::KeyEncryptionKey>)
}

pub(super) fn kind<T>(result: Result<T, StorageError>) -> Option<ErrorKind> {
    result.err().map(|error| error.kind())
}

pub(super) fn sealed_store(base: &TestStore, key: &Arc<TestKey>) -> PgStore {
    PgStore::new(base.pool().clone()).with_encryption(keys(key), UnsealedSecrets::Refused)
}

#[tokio::test]
async fn secrets_are_sealed_in_every_row_and_open_again() {
    let base = fresh_store().await;
    let store = sealed_store(&base, &TestKey::generate("current"));
    let seeded = seed(&store, "acme").await;

    let mut conn = base.pool().begin().await.unwrap();
    let rows = rows_of(&mut conn, seeded.tenant).await;
    for secret in SECRETS {
        assert!(
            rows.iter().all(|row| !row.contains(secret)),
            "{secret} is stored in the open"
        );
    }
    let sealed = rows
        .iter()
        .map(|row| row.matches(SEALED).count())
        .sum::<usize>();
    assert_eq!(sealed, SECRETS.len(), "{rows:#?}");
    assert_eq!(read_back(&store, &seeded).await.unwrap(), SECRETS);
}

#[tokio::test]
async fn secrets_are_sealed_anew_when_their_rows_are_written_again() {
    let base = fresh_store().await;
    let store = sealed_store(&base, &TestKey::generate("current"));
    let seeded = seed(&store, "acme").await;
    let mut conn = base.pool().begin().await.unwrap();
    let before = sealed_values(&rows_of(&mut conn, seeded.tenant).await);
    conn.rollback().await.unwrap();

    let tx = store.begin(seeded.realm.tenant()).await.unwrap();
    let realm = tx.realms().get(seeded.realm).await.unwrap().unwrap();
    tx.realms().update(realm).await.unwrap();
    let provider = tx
        .identity_providers()
        .get_by_alias(seeded.realm, &parse(PROVIDER))
        .await
        .unwrap()
        .unwrap();
    tx.identity_providers().update(provider).await.unwrap();
    let component = tx
        .components()
        .get(seeded.realm, seeded.component)
        .await
        .unwrap()
        .unwrap();
    tx.components().update(component).await.unwrap();
    let credential = tx
        .credentials()
        .get(seeded.realm, seeded.credential)
        .await
        .unwrap()
        .unwrap();
    tx.credentials().update(credential).await.unwrap();
    let key = tx
        .keys()
        .get(seeded.realm, seeded.key)
        .await
        .unwrap()
        .unwrap();
    tx.keys().update(key).await.unwrap();
    let identity = tx
        .federated_identities()
        .get(seeded.realm, seeded.user, &parse(PROVIDER))
        .await
        .unwrap()
        .unwrap();
    tx.federated_identities().update(identity).await.unwrap();
    let login = tx
        .authentication_sessions()
        .get(seeded.realm, seeded.login, at())
        .await
        .unwrap()
        .unwrap();
    tx.authentication_sessions().update(login).await.unwrap();
    tx.commit().await.unwrap();

    let mut conn = base.pool().begin().await.unwrap();
    let rows = rows_of(&mut conn, seeded.tenant).await;
    let after = sealed_values(&rows);
    assert_eq!(after.len(), SECRETS.len(), "{rows:#?}");
    assert_eq!(
        after
            .iter()
            .filter(|sealed| before.contains(sealed))
            .count(),
        1 + QUEUED_MESSAGE,
        "all but the key material and the queued message, which updates keep, sealed anew"
    );
    assert!(
        SECRETS
            .iter()
            .all(|secret| rows.iter().all(|row| !row.contains(secret)))
    );
    assert_eq!(read_back(&store, &seeded).await.unwrap(), SECRETS);
}

#[tokio::test]
async fn a_sealed_secret_copied_to_another_row_of_its_column_does_not_open() {
    let base = fresh_store().await;
    let store = sealed_store(&base, &TestKey::generate("current"));
    let seeded = seed(&store, "acme").await;
    let tx = store.begin(seeded.realm.tenant()).await.unwrap();
    let other = tx
        .realms()
        .create(Realm::new(
            RealmId::generate(),
            seeded.realm.tenant(),
            parse(OTHER_REALM),
        ))
        .await
        .unwrap()
        .context();
    tx.commit().await.unwrap();

    let mut conn = base.pool().begin().await.unwrap();
    bind_tenant(&mut conn, seeded.tenant).await;
    let settings = scalars::<serde_json::Value>(
        &mut conn,
        &Query::select()
            .column(Name::new(SETTINGS))
            .from(Name::new(REALMS))
            .and_where(Expr::col(Name::new(ID)).eq(Uuid::from(seeded.realm.realm_id())))
            .to_owned(),
    )
    .await
    .remove(0);
    scalars::<String>(
        &mut conn,
        &Query::update()
            .table(Name::new(REALMS))
            .value(Name::new(SETTINGS), settings)
            .returning_col(Name::new(NAME))
            .to_owned(),
    )
    .await;
    conn.commit().await.unwrap();

    let tx = store.begin(seeded.realm.tenant()).await.unwrap();
    assert!(tx.realms().get(seeded.realm).await.unwrap().is_some());
    assert_eq!(
        kind(tx.realms().get(other).await),
        Some(ErrorKind::Encryption),
        "the value was sealed for another realm's row"
    );
}

#[tokio::test]
async fn tenants_cannot_open_each_others_secrets() {
    let base = fresh_store().await;
    let store = sealed_store(&base, &TestKey::generate("current"));
    let first = seed(&store, "acme").await;
    let second = seed(&store, "globex").await;

    let mut conn = base.pool().begin().await.unwrap();
    bind_tenant(&mut conn, first.tenant).await;
    let settings = scalars::<serde_json::Value>(
        &mut conn,
        &Query::select()
            .column(Name::new(SETTINGS))
            .from(Name::new(REALMS))
            .to_owned(),
    )
    .await
    .remove(0);
    conn.rollback().await.unwrap();
    let mut conn = base.pool().begin().await.unwrap();
    bind_tenant(&mut conn, second.tenant).await;
    scalars::<String>(
        &mut conn,
        &Query::update()
            .table(Name::new(REALMS))
            .value(Name::new(SETTINGS), settings)
            .returning_col(Name::new(NAME))
            .to_owned(),
    )
    .await;
    conn.commit().await.unwrap();

    let tx = store.begin(second.realm.tenant()).await.unwrap();
    assert_eq!(
        kind(tx.realms().get(second.realm).await),
        Some(ErrorKind::Encryption)
    );
}

#[tokio::test]
async fn changed_or_unkeyed_secrets_do_not_open() {
    let base = fresh_store().await;
    let key = TestKey::generate("current");
    let store = sealed_store(&base, &key);
    let seeded = seed(&store, "acme").await;

    let mut conn = base.pool().begin().await.unwrap();
    bind_tenant(&mut conn, seeded.tenant).await;
    let token = Name::new(TOKEN);
    let stored = scalars::<String>(
        &mut conn,
        &Query::select()
            .column(token.clone())
            .from(Name::new(FEDERATED_IDENTITIES))
            .to_owned(),
    )
    .await
    .remove(0);
    let flipped = if stored.ends_with('A') { 'B' } else { 'A' };
    let changed = [&stored[..stored.len() - 1], &flipped.to_string()].concat();
    scalars::<String>(
        &mut conn,
        &Query::update()
            .table(Name::new(FEDERATED_IDENTITIES))
            .value(token.clone(), changed)
            .returning_col(token)
            .to_owned(),
    )
    .await;
    conn.commit().await.unwrap();
    assert_eq!(
        kind(read_back(&store, &seeded).await),
        Some(ErrorKind::Encryption),
        "a changed secret"
    );

    let unkeyed = PgStore::new(base.pool().clone());
    let tx = unkeyed.begin(seeded.realm.tenant()).await.unwrap();
    assert_eq!(
        kind(tx.realms().get(seeded.realm).await),
        Some(ErrorKind::Encryption),
        "a store without key encryption keys"
    );
    let other = PgStore::new(base.pool().clone())
        .with_encryption(keys(&TestKey::generate("other")), UnsealedSecrets::Refused);
    let tx = other.begin(seeded.realm.tenant()).await.unwrap();
    assert_eq!(
        kind(tx.realms().get(seeded.realm).await),
        Some(ErrorKind::Encryption),
        "the data key's key encryption key is not configured"
    );
    let rotated = PgStore::new(base.pool().clone()).with_encryption(
        keys(&TestKey::generate("next"))
            .with_previous(Arc::clone(&key) as Arc<dyn kc_storage::KeyEncryptionKey>),
        UnsealedSecrets::Refused,
    );
    let tx = rotated.begin(seeded.realm.tenant()).await.unwrap();
    assert!(
        tx.realms().get(seeded.realm).await.unwrap().is_some(),
        "a previous key encryption key still unwraps"
    );
}

#[tokio::test]
async fn secrets_stored_in_the_open_are_refused_unless_accepted_and_then_sealed_once_written() {
    let base = fresh_store().await;
    let unkeyed = PgStore::new(base.pool().clone());
    let seeded = seed(&unkeyed, "acme").await;
    let key = TestKey::generate("current");
    assert_eq!(
        kind(read_back(&sealed_store(&base, &key), &seeded).await),
        Some(ErrorKind::Encryption),
        "a value that is not sealed is not taken for a secret"
    );
    let store =
        PgStore::new(base.pool().clone()).with_encryption(keys(&key), UnsealedSecrets::Accepted);
    assert_eq!(read_back(&store, &seeded).await.unwrap(), SECRETS);

    let tx = store.begin(seeded.realm.tenant()).await.unwrap();
    let identity = tx
        .federated_identities()
        .get(seeded.realm, seeded.user, &parse(PROVIDER))
        .await
        .unwrap()
        .unwrap();
    tx.federated_identities().update(identity).await.unwrap();
    tx.commit().await.unwrap();
    let mut conn = base.pool().begin().await.unwrap();
    let rows = rows_of(&mut conn, seeded.tenant).await;
    assert!(rows.iter().all(|row| !row.contains(BROKER_TOKEN)));
    assert!(
        rows.iter().any(|row| row.contains(SMTP_PASSWORD)),
        "not written again"
    );
}
