use kc_model::{FederationEditMode, FederationLink, Realm, Timestamp, User, UserId, UserOrigin};
use kc_storage::TenantTransaction;

use crate::error::{FederationErrorKind, FederationResult};
use crate::provider::{FederatedUser, Lookup};

use super::grants::granted;
use super::profile::profiled;
use super::{Configured, Federations, configured};

/// The imported copy of `found`, the user of `provider`: created, or refreshed when the
/// realm has one already; with whether it was created.
pub(crate) async fn imported(
    tx: &dyn TenantTransaction,
    realm: &Realm,
    provider: &Configured,
    found: FederatedUser,
    now: Timestamp,
) -> FederationResult<(User, bool)> {
    let link = FederationLink {
        provider: provider.component.id,
        external_id: found.external_id.clone(),
    };
    if let Some(user) = tx.users().get_federated(realm.context(), &link).await? {
        updated(tx, realm, provider, user, found)
            .await
            .map(|user| (user, false))
    } else {
        let user = User::new(
            UserId::generate(),
            realm.context(),
            found.username.clone(),
            now,
        )
        .with_origin(UserOrigin::Federated(link));
        let user = tx
            .users()
            .create(profiled(user, provider.settings, &found))
            .await?;
        granted(tx, realm, provider, &user, &found).await?;
        Ok((user, true))
    }
}

/// `user` with the profile and grants of `found`, stored when the profile changed. The users
/// of an unsynced provider keep their own profile, only their enabled state follows.
async fn updated(
    tx: &dyn TenantTransaction,
    realm: &Realm,
    provider: &Configured,
    user: User,
    found: FederatedUser,
) -> FederationResult<User> {
    let refreshed = match provider.settings.edit_mode {
        FederationEditMode::Unsynced => User {
            enabled: found.enabled.unwrap_or(user.enabled),
            ..user.clone()
        },
        _ => profiled(user.clone(), provider.settings, &found),
    };
    let user = if refreshed == user {
        user
    } else {
        tx.users().update(refreshed).await?
    };
    granted(tx, realm, provider, &user, &found).await?;
    Ok(user)
}

impl Federations {
    /// The user the first of `lookups` names at the realm's first provider that has one,
    /// imported into the realm, or their imported copy refreshed; none when no provider has
    /// one. Unreachable providers are passed over.
    pub async fn import(
        &self,
        tx: &dyn TenantTransaction,
        realm: &Realm,
        lookups: &[Lookup<'_>],
        now: Timestamp,
    ) -> FederationResult<Option<User>> {
        for provider in self.providers(tx, realm).await? {
            let kind = self.installed(&provider.component)?;
            for lookup in lookups {
                match kind.find(provider.provider(), *lookup).await {
                    Ok(Some(found)) => {
                        return imported(tx, realm, &provider, found, now)
                            .await
                            .map(|(user, _)| Some(user));
                    }
                    Ok(None) => {}
                    Err(err) if err.kind() == FederationErrorKind::Unavailable => {
                        tracing::warn!(provider = %provider.component.name, error = %err, "user federation provider unavailable");
                        break;
                    }
                    Err(err) => return Err(err),
                }
            }
        }
        Ok(None)
    }

    /// `user`, refreshed from the provider they were imported from; local users as they are.
    /// None once the provider no longer has them, after their imported copy is deleted. The
    /// users of disabled providers stay as they are.
    pub async fn refresh(
        &self,
        tx: &dyn TenantTransaction,
        realm: &Realm,
        user: User,
    ) -> FederationResult<Option<User>> {
        let UserOrigin::Federated(link) = &user.origin else {
            return Ok(Some(user));
        };
        let Some(component) = tx.components().get(realm.context(), link.provider).await? else {
            return Ok(Some(user));
        };
        let Some((kind, settings)) = self.known(&component) else {
            return Ok(Some(user));
        };
        if !settings.enabled {
            return Ok(Some(user));
        }
        let provider = configured(tx, realm, component, settings).await?;
        if let Some(found) = kind.get(provider.provider(), &link.external_id).await? {
            updated(tx, realm, &provider, user, found).await.map(Some)
        } else {
            tx.users().delete(realm.context(), user.id).await?;
            Ok(None)
        }
    }
}
