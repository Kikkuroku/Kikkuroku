use std::collections::BTreeSet;

use futures::{StreamExt, TryStreamExt, stream};
use kc_model::{FederatedIdentity, Realm, User, UserId, Username};
use kc_storage::{ErrorKind, TenantTransaction};

use crate::error::BrokerResult;
use crate::first_login::Candidates;
use crate::identity::BrokeredIdentity;
use crate::mapper::MappedUser;

/// The accounts the identity may belong to, read from storage.
pub(crate) async fn candidates(
    tx: &dyn TenantTransaction,
    realm: &Realm,
    identity: &BrokeredIdentity,
    mapped: &MappedUser,
    username: Option<&Username>,
) -> BrokerResult<Candidates> {
    let context = realm.context();
    let linked = match tx
        .federated_identities()
        .get_by_subject(context, &identity.provider, &identity.subject)
        .await?
    {
        Some(link) => tx.users().get(context, link.user_id).await?,
        None => None,
    };
    let same_email = match &mapped.email {
        Some(email) => match tx.users().get_by_email(context, email).await {
            Ok(user) => user,
            Err(err) if err.kind() == ErrorKind::Duplicate => None,
            Err(err) => return Err(err.into()),
        },
        None => None,
    };
    let same_username = match username {
        Some(username) => tx.users().get_by_username(context, username).await?,
        None => None,
    };
    let linked_elsewhere = linked_to_provider(
        tx,
        realm,
        identity,
        [&same_email, &same_username].into_iter().flatten(),
    )
    .await?;
    Ok(Candidates {
        linked,
        same_email,
        same_username,
        linked_elsewhere,
    })
}

/// Those of `users` linked to another identity of the identity's provider.
async fn linked_to_provider<'a>(
    tx: &dyn TenantTransaction,
    realm: &Realm,
    identity: &BrokeredIdentity,
    users: impl IntoIterator<Item = &'a User>,
) -> BrokerResult<BTreeSet<UserId>> {
    let ids: BTreeSet<UserId> = users.into_iter().map(|user| user.id).collect();
    stream::iter(ids)
        .then(|id| async move {
            tx.federated_identities()
                .get(realm.context(), id, &identity.provider)
                .await
                .map(|link| {
                    link.filter(|link| link.subject != identity.subject)
                        .map(|_| id)
                })
        })
        .try_filter_map(|id| async move { Ok(id) })
        .try_collect()
        .await
        .map_err(Into::into)
}

/// Stores `user` as a member of the realm's default groups, with the mapped roles, linked to
/// the identity.
pub(crate) async fn create(
    tx: &dyn TenantTransaction,
    realm: &Realm,
    identity: &BrokeredIdentity,
    user: User,
    mapped: &MappedUser,
) -> BrokerResult<User> {
    let context = realm.context();
    let user = tx.users().create(user).await?;
    for group in &realm.defaults.group_ids {
        tx.users().join_group(context, user.id, *group).await?;
    }
    grant(tx, realm, &user, mapped).await?;
    link(tx, realm, identity, &user).await?;
    Ok(user)
}

/// Links the identity to `user`.
pub(crate) async fn link(
    tx: &dyn TenantTransaction,
    realm: &Realm,
    identity: &BrokeredIdentity,
    user: &User,
) -> BrokerResult<FederatedIdentity> {
    let link = FederatedIdentity::new(
        realm.context(),
        user.id,
        identity.provider.clone(),
        identity.subject.clone(),
    );
    let link = match &identity.username {
        Some(username) => link.with_username(username.clone()),
        None => link,
    };
    Ok(tx.federated_identities().create(link).await?)
}

/// Keeps the link's provider username current.
pub(crate) async fn refresh_link(
    tx: &dyn TenantTransaction,
    realm: &Realm,
    identity: &BrokeredIdentity,
    user: &User,
) -> BrokerResult<()> {
    let stale = tx
        .federated_identities()
        .get(realm.context(), user.id, &identity.provider)
        .await?
        .filter(|link| link.username != identity.username);
    if let Some(link) = stale {
        tx.federated_identities()
            .update(FederatedIdentity {
                username: identity.username.clone(),
                ..link
            })
            .await?;
    }
    Ok(())
}

/// Saves `updated` when it differs from `user`, and applies the mapped roles, taking revoked
/// ones away.
pub(crate) async fn update(
    tx: &dyn TenantTransaction,
    realm: &Realm,
    user: User,
    updated: User,
    mapped: &MappedUser,
) -> BrokerResult<User> {
    let user = if updated == user {
        user
    } else {
        tx.users().update(updated).await?
    };
    grant(tx, realm, &user, mapped).await?;
    for role in &mapped.revoked {
        tx.users()
            .revoke_role(realm.context(), user.id, *role)
            .await?;
    }
    Ok(user)
}

/// Grants the mapped roles that still exist.
async fn grant(
    tx: &dyn TenantTransaction,
    realm: &Realm,
    user: &User,
    mapped: &MappedUser,
) -> BrokerResult<()> {
    let context = realm.context();
    for role in tx.roles().get_many(context, &mapped.granted).await? {
        tx.users().grant_role(context, user.id, role.id).await?;
    }
    Ok(())
}
