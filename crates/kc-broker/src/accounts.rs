use kc_model::{Alias, FederatedIdentity, GrantOwner, Realm, Secret, User};
use kc_storage::TenantTransaction;

use crate::error::BrokerResult;
use crate::identity::BrokeredIdentity;
use crate::mapper::MappedUser;
use crate::tokens::ProviderTokens;

/// The user the identity is linked to.
pub(crate) async fn linked(
    tx: &dyn TenantTransaction,
    realm: &Realm,
    identity: &BrokeredIdentity,
) -> BrokerResult<Option<User>> {
    let context = realm.context();
    match tx
        .federated_identities()
        .get_by_subject(context, &identity.provider, &identity.subject)
        .await?
    {
        Some(link) => Ok(tx.users().get(context, link.user_id).await?),
        None => Ok(None),
    }
}

/// The identity of the provider `identity` comes from that `user` is linked to.
pub(crate) async fn link_of(
    tx: &dyn TenantTransaction,
    realm: &Realm,
    identity: &BrokeredIdentity,
    user: &User,
) -> BrokerResult<Option<FederatedIdentity>> {
    Ok(tx
        .federated_identities()
        .get(realm.context(), user.id, &identity.provider)
        .await?)
}

/// Stores `user` as a member of the realm's default groups, with the mapped roles and groups
/// (owned by the identity's provider), linked to the identity.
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
    let owner = GrantOwner::IdentityProvider {
        alias: identity.provider.clone(),
    };
    grant(tx, realm, &owner, &user, mapped).await?;
    join(tx, realm, &owner, &user, mapped).await?;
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
    let link = FederatedIdentity {
        username: identity.username.clone(),
        token: stored_tokens(identity)?,
        ..link
    };
    Ok(tx.federated_identities().create(link).await?)
}

/// Keeps the link's provider username and stored tokens current.
pub(crate) async fn refresh_link(
    tx: &dyn TenantTransaction,
    realm: &Realm,
    identity: &BrokeredIdentity,
    user: &User,
) -> BrokerResult<()> {
    let token = stored_tokens(identity)?;
    let stale = tx
        .federated_identities()
        .get(realm.context(), user.id, &identity.provider)
        .await?
        .filter(|link| link.username != identity.username || link.token != token);
    if let Some(link) = stale {
        tx.federated_identities()
            .update(FederatedIdentity {
                username: identity.username.clone(),
                token,
                ..link
            })
            .await?;
    }
    Ok(())
}

/// The tokens the identity's link keeps: those it carries.
fn stored_tokens(identity: &BrokeredIdentity) -> BrokerResult<Option<Secret>> {
    identity
        .tokens
        .as_ref()
        .map(ProviderTokens::stored)
        .transpose()
}

/// Saves `updated` when it differs from `user`, and applies the mapped roles and groups for
/// `provider`: it takes away only the revoked roles and left groups it owns.
pub(crate) async fn update(
    tx: &dyn TenantTransaction,
    realm: &Realm,
    provider: &Alias,
    user: User,
    updated: User,
    mapped: &MappedUser,
) -> BrokerResult<User> {
    let user = if updated == user {
        user
    } else {
        tx.users().update(updated).await?
    };
    let context = realm.context();
    let owner = GrantOwner::IdentityProvider {
        alias: provider.clone(),
    };
    grant(tx, realm, &owner, &user, mapped).await?;
    for role in &mapped.revoked {
        tx.users()
            .revoke_role_through(context, user.id, *role, &owner)
            .await?;
    }
    join(tx, realm, &owner, &user, mapped).await?;
    for group in &mapped.left {
        tx.users()
            .leave_group_through(context, user.id, *group, &owner)
            .await?;
    }
    Ok(user)
}

/// Grants the mapped roles that still exist, owned by `owner` unless held already.
async fn grant(
    tx: &dyn TenantTransaction,
    realm: &Realm,
    owner: &GrantOwner,
    user: &User,
    mapped: &MappedUser,
) -> BrokerResult<()> {
    let context = realm.context();
    for role in tx.roles().get_many(context, &mapped.granted).await? {
        tx.users()
            .grant_role_through(context, user.id, role.id, owner)
            .await?;
    }
    Ok(())
}

/// Joins the mapped groups that still exist, owned by `owner` unless joined already.
async fn join(
    tx: &dyn TenantTransaction,
    realm: &Realm,
    owner: &GrantOwner,
    user: &User,
    mapped: &MappedUser,
) -> BrokerResult<()> {
    let context = realm.context();
    for group in tx.groups().get_many(context, &mapped.joined).await? {
        tx.users()
            .join_group_through(context, user.id, group.id, owner)
            .await?;
    }
    Ok(())
}
