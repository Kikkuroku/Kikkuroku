//! E-mail addresses accounts hold without having verified them. Whoever proves an address
//! theirs is matched with accounts that verified it only; an unverified claim on it loses.

use kc_model::realm::EmailUsage;
use kc_model::vocabulary::attribute;
use kc_model::{Email, Realm, User, UserOrigin};
use kc_storage::{StorageResult, TenantTransaction};

use super::access::Access;
use super::context::{ProfileContext, ProfileTarget};
use super::profile::UserProfile;

/// What became of an address someone proved theirs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Claimed {
    /// No account holds the address.
    Free,
    /// The account verified the address: it is the prover's.
    Verified(Box<User>),
    /// The account held the address unverified and lost it; the account as it was before.
    Released(Box<User>),
    /// The account holds the address unverified and cannot be without it.
    Stuck(Box<User>),
}

/// Settles who holds `address` in `realm` once someone proved it theirs: an account that
/// verified it keeps it; one that did not loses it, keeping everything else, unless the realm
/// leaves it no way to be without the address (the address is its username, its profile
/// requires one, or a user federation provider or client owns the account). Realms sharing
/// addresses match no account by address.
pub async fn release_unverified(
    tx: &dyn TenantTransaction,
    realm: &Realm,
    address: &Email,
) -> StorageResult<Claimed> {
    if !realm.login.email.requires_unique_email() {
        return Ok(Claimed::Free);
    }
    let Some(holder) = tx.users().get_by_email(realm.context(), address).await? else {
        return Ok(Claimed::Free);
    };
    let verified = holder.email.as_ref().is_some_and(|email| email.verified);
    if verified {
        Ok(Claimed::Verified(Box::new(holder)))
    } else if keeps_address(realm, &holder) {
        Ok(Claimed::Stuck(Box::new(holder)))
    } else {
        tx.users()
            .update(User {
                email: None,
                ..holder.clone()
            })
            .await?;
        Ok(Claimed::Released(Box::new(holder)))
    }
}

/// Whether `user` cannot be without an e-mail address in `realm`.
fn keeps_address(realm: &Realm, user: &User) -> bool {
    let required = UserProfile::for_realm(realm, ProfileContext::UpdateProfile)
        .attributes(ProfileTarget::Existing(user))
        .iter()
        .any(|found| found.name() == attribute::EMAIL && found.access == Access::Required);
    realm.login.email == EmailUsage::AsUsername || user.origin != UserOrigin::Local || required
}

#[cfg(test)]
mod tests {
    use chrono::Utc;
    use kc_model::realm::{AttributeDefinition, LoginSettings, UserProfileConfig};
    use kc_model::{RealmId, Tenant, TenantId, UserId};
    use kc_storage::Store;
    use kc_storage_memory::MemoryStore;

    use super::*;
    use crate::{default_keys, provision_tenant};

    const JANE: &str = "jane";
    const ADDRESS: &str = "jane@corp.example";
    const UNIQUE: EmailUsage = EmailUsage::Unique {
        login_with_email: true,
    };

    /// What proving [`ADDRESS`] does to jane, who holds it `verified` or not, in a realm using
    /// addresses as `email` says; and jane afterwards.
    async fn proven(email: EmailUsage, verified: bool) -> (Claimed, User) {
        proven_in(email, verified, optional_email).await
    }

    /// `realm` with a profile that asks nobody for an e-mail address.
    fn optional_email(realm: Realm) -> Realm {
        let attributes = realm
            .user_profile
            .attributes
            .iter()
            .cloned()
            .map(|definition| {
                if definition.name == attribute::EMAIL {
                    AttributeDefinition {
                        required: None,
                        ..definition
                    }
                } else {
                    definition
                }
            })
            .collect();
        Realm {
            user_profile: UserProfileConfig {
                attributes,
                ..realm.user_profile.clone()
            },
            ..realm
        }
    }

    async fn proven_in(
        email: EmailUsage,
        verified: bool,
        profile: fn(Realm) -> Realm,
    ) -> (Claimed, User) {
        let store = MemoryStore::new();
        let now = Utc::now();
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
        let realm = tx
            .realms()
            .update(profile(Realm { login, ..realm }))
            .await
            .unwrap();
        let username = match email {
            EmailUsage::AsUsername => ADDRESS,
            _ => JANE,
        };
        let jane = User::new(
            UserId::generate(),
            realm.context(),
            username.parse().unwrap(),
            now,
        )
        .with_email(ADDRESS.parse().unwrap(), verified);
        let jane = tx.users().create(jane).await.unwrap();
        let claimed = release_unverified(tx.as_ref(), &realm, &ADDRESS.parse().unwrap())
            .await
            .unwrap();
        let after = tx
            .users()
            .get(realm.context(), jane.id)
            .await
            .unwrap()
            .unwrap();
        (claimed, after)
    }

    #[tokio::test]
    async fn an_unverified_claim_loses_the_address_and_nothing_else() {
        let (claimed, after) = proven(UNIQUE, false).await;
        let Claimed::Released(before) = claimed else {
            panic!("a released address expected, got {claimed:?}")
        };
        assert_eq!(after.email, None);
        assert_eq!(
            (after.id, after.username.as_str(), after.enabled),
            (before.id, JANE, before.enabled)
        );
        assert!(before.email.is_some());
    }

    #[tokio::test]
    async fn an_address_the_profile_requires_stays_and_blocks() {
        let (claimed, after) = proven_in(UNIQUE, false, |realm| realm).await;
        assert_eq!(claimed, Claimed::Stuck(Box::new(after)));
    }

    #[tokio::test]
    async fn a_verified_address_stays() {
        let (claimed, after) = proven(UNIQUE, true).await;
        assert_eq!(claimed, Claimed::Verified(Box::new(after)));
    }

    #[tokio::test]
    async fn an_address_that_is_the_username_stays_and_blocks() {
        let (claimed, after) = proven(EmailUsage::AsUsername, false).await;
        assert_eq!(claimed, Claimed::Stuck(Box::new(after)));
    }

    #[tokio::test]
    async fn shared_addresses_select_nobody() {
        let (claimed, after) = proven(EmailUsage::Shared, false).await;
        assert_eq!(claimed, Claimed::Free);
        assert!(after.email.is_some());
    }
}
