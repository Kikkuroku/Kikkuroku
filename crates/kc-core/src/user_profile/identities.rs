use kc_model::realm::EmailUsage;
use kc_model::vocabulary::attribute;
use kc_model::{Email, Realm, User, Username};
use kc_storage::{StorageResult, TenantTransaction};

use super::error::{FieldError, FieldErrorKind};

/// The username and e-mail address of `user` that other users of `realm` have, as errors on
/// those attributes; an e-mail address only where the realm wants addresses unique. There the
/// names [`crossed_identities`] finds are taken too. Realms using e-mail addresses as usernames
/// report a taken username on the e-mail address.
pub async fn taken_identities(
    tx: &dyn TenantTransaction,
    realm: &Realm,
    user: &User,
) -> StorageResult<Vec<FieldError>> {
    let context = realm.context();
    let users = tx.users();
    let other = |found: Option<User>| found.is_some_and(|found| found.id != user.id);
    let crossed = Crossed::of(tx, realm, user).await?;
    let username = other(users.get_by_username(context, &user.username).await?);
    let email = match user.email_address() {
        Some(address) if realm.login.email.requires_unique_email() => {
            other(users.get_by_email(context, address).await?)
        }
        _ => false,
    };
    Ok(Crossed {
        username: username || crossed.username,
        email: email || crossed.email,
    }
    .errors(realm))
}

/// Where `realm` wants e-mail addresses unique: the username of `user` when it is another
/// user's e-mail address, and their e-mail address when it is another user's username, as
/// errors on those attributes. A name someone types never stands for two users.
pub async fn crossed_identities(
    tx: &dyn TenantTransaction,
    realm: &Realm,
    user: &User,
) -> StorageResult<Vec<FieldError>> {
    Ok(Crossed::of(tx, realm, user).await?.errors(realm))
}

/// Which of a user's names other users have.
#[derive(Debug, Clone, Copy)]
struct Crossed {
    username: bool,
    email: bool,
}

impl Crossed {
    async fn of(tx: &dyn TenantTransaction, realm: &Realm, user: &User) -> StorageResult<Self> {
        let other = |found: Option<User>| found.is_some_and(|found| found.id != user.id);
        Ok(Self {
            username: other(addressed(tx, realm, &user.username).await?),
            email: match user.email_address() {
                Some(address) => other(named(tx, realm, address).await?),
                None => false,
            },
        })
    }

    fn errors(self, realm: &Realm) -> Vec<FieldError> {
        let email_is_username = realm.login.email == EmailUsage::AsUsername;
        let in_use = |name: &str| FieldError::new(name, FieldErrorKind::AlreadyInUse);
        [
            (self.username && !email_is_username).then(|| in_use(attribute::USERNAME)),
            (self.email || (self.username && email_is_username)).then(|| in_use(attribute::EMAIL)),
        ]
        .into_iter()
        .flatten()
        .collect()
    }
}

/// The user of `realm` whose e-mail address is `username`, where the realm wants addresses
/// unique: nobody else may take the address as their username.
pub async fn addressed(
    tx: &dyn TenantTransaction,
    realm: &Realm,
    username: &Username,
) -> StorageResult<Option<User>> {
    match Email::parse(username.as_str()) {
        Ok(address) if realm.login.email.requires_unique_email() => {
            tx.users().get_by_email(realm.context(), &address).await
        }
        _ => Ok(None),
    }
}

/// The user of `realm` whose username is `address`, where the realm wants addresses unique:
/// nobody else may take the username as their e-mail address.
pub async fn named(
    tx: &dyn TenantTransaction,
    realm: &Realm,
    address: &Email,
) -> StorageResult<Option<User>> {
    match Username::parse(address.as_str()) {
        Ok(username) if realm.login.email.requires_unique_email() => {
            tx.users().get_by_username(realm.context(), &username).await
        }
        _ => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use kc_model::realm::LoginSettings;
    use kc_model::{RealmId, Tenant, TenantId, Timestamp, UserId};
    use kc_storage::Store;
    use kc_storage_memory::MemoryStore;

    use super::*;
    use crate::{default_keys, provision_tenant};

    const JANE: &str = "jane";
    const JANE_ADDRESS: &str = "jane@corp.example";
    const JOE: &str = "joe";
    const JOE_ADDRESS: &str = "joe@corp.example";

    struct Fixture {
        store: MemoryStore,
        tenant: Tenant,
        realm: Realm,
    }

    /// A realm using e-mail addresses as `email` says, with the user jane.
    async fn fixture(email: EmailUsage) -> Fixture {
        let store = MemoryStore::new();
        let now = Timestamp::now();
        let tenant = Tenant::new(TenantId::generate(), "acme".parse().unwrap(), now);
        let realm_id = RealmId::generate();
        let keys = default_keys(tenant.context().realm(realm_id), now)
            .await
            .unwrap();
        let (tenant, realm) =
            provision_tenant(&store, tenant, realm_id, "main".parse().unwrap(), keys)
                .await
                .unwrap();
        let tx = store.begin(tenant.context()).await.unwrap();
        let login = LoginSettings {
            email,
            ..realm.login.clone()
        };
        let realm = tx.realms().update(Realm { login, ..realm }).await.unwrap();
        tx.users()
            .create(user(&realm, JANE, Some(JANE_ADDRESS)))
            .await
            .unwrap();
        tx.commit().await.unwrap();
        Fixture {
            store,
            tenant,
            realm,
        }
    }

    fn user(realm: &Realm, username: &str, address: Option<&str>) -> User {
        let user = User::new(
            UserId::generate(),
            realm.context(),
            username.parse().unwrap(),
            Timestamp::now(),
        );
        match address {
            Some(address) => user.with_email(address.parse().unwrap(), false),
            None => user,
        }
    }

    async fn taken(f: &Fixture, user: &User) -> Vec<String> {
        let tx = f.store.begin(f.tenant.context()).await.unwrap();
        let errors = taken_identities(tx.as_ref(), &f.realm, user).await.unwrap();
        tx.rollback().await.unwrap();
        assert!(
            errors
                .iter()
                .all(|error| error.kind() == &FieldErrorKind::AlreadyInUse)
        );
        errors
            .iter()
            .map(|error| error.attribute().to_owned())
            .collect()
    }

    const NOTHING: [&str; 0] = [];
    const UNIQUE: EmailUsage = EmailUsage::Unique {
        login_with_email: true,
    };

    #[tokio::test]
    async fn a_username_that_is_another_user_s_address_is_taken() {
        let f = fixture(UNIQUE).await;
        let joe = user(&f.realm, JANE_ADDRESS, Some(JOE_ADDRESS));
        assert_eq!(taken(&f, &joe).await, [attribute::USERNAME]);
    }

    #[tokio::test]
    async fn an_address_that_is_another_user_s_username_is_taken() {
        let f = fixture(UNIQUE).await;
        let tx = f.store.begin(f.tenant.context()).await.unwrap();
        tx.users()
            .create(user(&f.realm, JOE_ADDRESS, None))
            .await
            .unwrap();
        tx.commit().await.unwrap();
        let newcomer = user(&f.realm, "newcomer", Some(JOE_ADDRESS));
        assert_eq!(taken(&f, &newcomer).await, [attribute::EMAIL]);
    }

    #[tokio::test]
    async fn users_may_be_named_like_their_own_address() {
        let f = fixture(UNIQUE).await;
        let joe = user(&f.realm, JOE_ADDRESS, Some(JOE_ADDRESS));
        assert_eq!(taken(&f, &joe).await, NOTHING);
        let tx = f.store.begin(f.tenant.context()).await.unwrap();
        let joe = tx.users().create(joe).await.unwrap();
        tx.commit().await.unwrap();
        assert_eq!(taken(&f, &joe).await, NOTHING);
        assert_eq!(taken(&f, &user(&f.realm, JOE, None)).await, NOTHING);
    }

    #[tokio::test]
    async fn crossed_identities_leave_plain_duplicates_out() {
        let f = fixture(UNIQUE).await;
        let tx = f.store.begin(f.tenant.context()).await.unwrap();
        let crossed = async |user: &User| {
            crossed_identities(tx.as_ref(), &f.realm, user)
                .await
                .unwrap()
                .iter()
                .map(|error| error.attribute().to_owned())
                .collect::<Vec<_>>()
        };
        let namesake = user(&f.realm, JANE, Some(JANE_ADDRESS));
        assert_eq!(crossed(&namesake).await, NOTHING);
        let named_like_address = user(&f.realm, JANE_ADDRESS, None);
        assert_eq!(crossed(&named_like_address).await, [attribute::USERNAME]);
    }

    #[tokio::test]
    async fn shared_addresses_are_not_names() {
        let f = fixture(EmailUsage::Shared).await;
        let joe = user(&f.realm, JANE_ADDRESS, Some(JANE_ADDRESS));
        assert_eq!(taken(&f, &joe).await, NOTHING);
    }

    #[tokio::test]
    async fn realms_naming_users_by_address_report_it_on_the_address() {
        let f = fixture(EmailUsage::AsUsername).await;
        let joe = user(&f.realm, JANE_ADDRESS, Some(JOE_ADDRESS));
        assert_eq!(taken(&f, &joe).await, [attribute::EMAIL]);
    }
}
