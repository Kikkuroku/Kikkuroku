use std::num::NonZeroU32;
use std::time::Duration;

use async_trait::async_trait;
use chrono::{TimeDelta, TimeZone, Utc};
use kc_core::{
    BreachedPasswords, ChosenBy, NoBreachSource, PasswordChange, PolicyViolation, change_password,
    default_keys, password_expired, provision_tenant,
};
use kc_crypto::{HashVerifiers, PasswordHashing};
use kc_model::realm::PasswordPolicy;
use kc_model::{CredentialData, RealmId, Tenant, TenantId, Timestamp, User, UserId};
use kc_storage::Store;
use kc_storage_memory::MemoryStore;

/// Parameters fast enough for tests.
const CHEAP: PasswordHashing = PasswordHashing {
    memory_kib: 64,
    iterations: 1,
    parallelism: 1,
};

fn at(day: u32) -> Timestamp {
    Utc.with_ymd_and_hms(2026, 1, day, 0, 0, 0)
        .single()
        .expect("valid timestamp")
}

const LEAKED: &str = "leaked-password-1";

/// A source that knows one breached password.
struct Leaks;

#[async_trait]
impl BreachedPasswords for Leaks {
    async fn breached(&self, password: &str) -> Option<bool> {
        Some(password == LEAKED)
    }
}

#[tokio::test]
async fn breached_passwords_are_refused_where_the_policy_asks() {
    let store = MemoryStore::new();
    let tenant = Tenant::new(TenantId::generate(), "acme".parse().unwrap(), at(1));
    let realm_id = RealmId::generate();
    let keys = default_keys(tenant.context().realm(realm_id), at(1))
        .await
        .unwrap();
    let (tenant, realm) = provision_tenant(&store, tenant, realm_id, "main".parse().unwrap(), keys)
        .await
        .unwrap();
    let tx = store.begin(tenant.context()).await.unwrap();
    let user = tx
        .users()
        .create(User::new(
            UserId::generate(),
            realm.context(),
            "jane".parse().unwrap(),
            at(1),
        ))
        .await
        .unwrap();
    let verifiers = HashVerifiers::built_in();
    let refusing = PasswordPolicy {
        not_breached: true,
        ..PasswordPolicy::default()
    };
    let change = |policy| PasswordChange {
        policy,
        chosen_by: ChosenBy::Administrator,
        hashing: CHEAP,
        verifiers: &verifiers,
        breaches: &Leaks,
        now: at(1),
    };
    assert_eq!(
        change_password(tx.as_ref(), &user, LEAKED, change(&refusing))
            .await
            .unwrap(),
        Err(vec![PolicyViolation::Breached])
    );
    assert_eq!(
        tx.credentials()
            .list_for_user(realm.context(), user.id)
            .await
            .unwrap(),
        [],
        "nothing is stored"
    );
    assert_eq!(
        change_password(
            tx.as_ref(),
            &user,
            LEAKED,
            change(&PasswordPolicy::default())
        )
        .await
        .unwrap(),
        Ok(()),
        "only where the policy asks"
    );
}

#[tokio::test]
async fn passwords_are_remembered_for_the_policy_history() {
    let store = MemoryStore::new();
    let tenant = Tenant::new(TenantId::generate(), "acme".parse().unwrap(), at(1));
    let realm_id = RealmId::generate();
    let keys = default_keys(tenant.context().realm(realm_id), at(1))
        .await
        .unwrap();
    let (tenant, realm) = provision_tenant(&store, tenant, realm_id, "main".parse().unwrap(), keys)
        .await
        .unwrap();
    let policy = PasswordPolicy {
        history: NonZeroU32::new(3),
        expire_after: Some(Duration::from_secs(86_400)),
        ..PasswordPolicy::default()
    };
    let tx = store.begin(tenant.context()).await.unwrap();
    let user = tx
        .users()
        .create(User::new(
            UserId::generate(),
            realm.context(),
            "jane".parse().unwrap(),
            at(1),
        ))
        .await
        .unwrap();
    let verifiers = HashVerifiers::built_in();
    let change = |day| PasswordChange {
        policy: &policy,
        chosen_by: ChosenBy::User,
        hashing: CHEAP,
        verifiers: &verifiers,
        breaches: &NoBreachSource,
        now: at(day),
    };
    for (day, password) in [(1, "first-1"), (2, "second-2"), (3, "third-3")] {
        assert_eq!(
            change_password(tx.as_ref(), &user, password, change(day))
                .await
                .unwrap(),
            Ok(())
        );
    }
    let reused = PolicyViolation::Reused { history: 3 };
    for remembered in ["third-3", "second-2", "first-1"] {
        assert_eq!(
            change_password(tx.as_ref(), &user, remembered, change(4))
                .await
                .unwrap(),
            Err(vec![reused])
        );
    }
    assert_eq!(
        change_password(tx.as_ref(), &user, "fourth-4", change(4))
            .await
            .unwrap(),
        Ok(())
    );
    assert_eq!(
        change_password(tx.as_ref(), &user, "first-1", change(5))
            .await
            .unwrap(),
        Ok(()),
        "the oldest password left the history"
    );

    let credentials = tx
        .credentials()
        .list_for_user(realm.context(), user.id)
        .await
        .unwrap();
    let password = credentials
        .iter()
        .find(|credential| matches!(credential.data, CredentialData::Password(_)))
        .unwrap();
    assert_eq!(password.created_at, at(5));
    let CredentialData::Password(hash) = &password.data else {
        unreachable!("found by its kind")
    };
    assert!(HashVerifiers::built_in().verify(hash, "first-1"));
    let history = credentials
        .iter()
        .find_map(|credential| match &credential.data {
            CredentialData::PasswordHistory(hashes) => Some(hashes.len()),
            _ => None,
        });
    assert_eq!(history, Some(2));

    assert!(!password_expired(
        &policy,
        password,
        at(5) + TimeDelta::hours(23)
    ));
    assert!(password_expired(&policy, password, at(6)));
}

#[tokio::test]
async fn users_choosing_a_password_may_not_keep_the_current_one() {
    let store = MemoryStore::new();
    let tenant = Tenant::new(TenantId::generate(), "acme".parse().unwrap(), at(1));
    let realm_id = RealmId::generate();
    let keys = default_keys(tenant.context().realm(realm_id), at(1))
        .await
        .unwrap();
    let (tenant, realm) = provision_tenant(&store, tenant, realm_id, "main".parse().unwrap(), keys)
        .await
        .unwrap();
    let tx = store.begin(tenant.context()).await.unwrap();
    let user = tx
        .users()
        .create(User::new(
            UserId::generate(),
            realm.context(),
            "jane".parse().unwrap(),
            at(1),
        ))
        .await
        .unwrap();
    let verifiers = HashVerifiers::built_in();
    let policy = PasswordPolicy::default();
    let change = |chosen_by| PasswordChange {
        policy: &policy,
        chosen_by,
        hashing: CHEAP,
        verifiers: &verifiers,
        breaches: &NoBreachSource,
        now: at(1),
    };
    let temporary = "temporary-1";
    let set =
        |password, chosen_by| change_password(tx.as_ref(), &user, password, change(chosen_by));

    assert_eq!(
        set(temporary, ChosenBy::User).await.unwrap(),
        Ok(()),
        "no current password yet"
    );
    assert_eq!(
        set(temporary, ChosenBy::Administrator).await.unwrap(),
        Ok(())
    );
    assert_eq!(
        set(temporary, ChosenBy::User).await.unwrap(),
        Err(vec![PolicyViolation::Current])
    );
    assert_eq!(set("chosen-2", ChosenBy::User).await.unwrap(), Ok(()));
}
