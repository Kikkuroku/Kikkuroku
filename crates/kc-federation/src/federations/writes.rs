use kc_model::{
    Component, FederationEditMode, FederationLink, GrantOwner, NewUsers, Realm, User, UserOrigin,
};
use kc_storage::TenantTransaction;

use crate::error::{FederationError, FederationErrorKind, FederationResult};
use crate::provider::{FederationProvider, GrantChange, UserFederation};

use super::profile::named;
use super::{Configured, Federations, configured};

impl Federations {
    /// Writes the attributes `user`'s provider writes back to their entry there, when the
    /// provider is writable; nothing for other users.
    pub async fn write_profile(
        &self,
        tx: &dyn TenantTransaction,
        realm: &Realm,
        user: &User,
    ) -> FederationResult<()> {
        match self.writable(tx, realm, user).await? {
            Some((kind, provider, external_id)) => {
                kind.update(provider.provider(), &external_id, user).await
            }
            None => Ok(()),
        }
    }

    /// `user`, a user the realm is about to create, with an entry at the first writable
    /// provider taking new users, by priority, and imported from it; as they are when no
    /// provider takes them.
    pub async fn adopt(
        &self,
        tx: &dyn TenantTransaction,
        realm: &Realm,
        user: User,
    ) -> FederationResult<User> {
        let taking = self
            .providers(tx, realm)
            .await?
            .into_iter()
            .find(|provider| {
                provider.settings.edit_mode == FederationEditMode::Writable
                    && provider.settings.new_users == NewUsers::Provider
            });
        let Some(provider) = taking else {
            return Ok(user);
        };
        let kind = self.installed(&provider.component)?;
        let external_id = kind.create(provider.provider(), &user).await?;
        Ok(user.with_origin(UserOrigin::Federated(FederationLink {
            provider: provider.component.id,
            external_id,
        })))
    }

    /// Makes `change` of `user`'s roles or groups at their writable provider when one of its
    /// mappers translates the role or group back: the owner the realm then keeps the grant
    /// under. None when the change stays in the realm: for local users, other providers'
    /// users, roles and groups no mapper translates back, and those that no longer exist.
    pub async fn write_grant(
        &self,
        tx: &dyn TenantTransaction,
        realm: &Realm,
        user: &User,
        change: &GrantChange,
    ) -> FederationResult<Option<GrantOwner>> {
        let Some((kind, provider, external_id)) = self.writable(tx, realm, user).await? else {
            return Ok(None);
        };
        let Some(named) = named(tx, realm, change.grant()).await? else {
            return Ok(None);
        };
        let named = match change {
            GrantChange::Grant(_) => GrantChange::Grant(named),
            GrantChange::Revoke(_) => GrantChange::Revoke(named),
        };
        let written = kind
            .write_grant(provider.provider(), &external_id, &named)
            .await?;
        Ok(written.then_some(GrantOwner::Federation {
            provider: provider.component.id,
        }))
    }

    /// Deletes the entry of `user` at their writable provider; nothing for other users,
    /// whose provider keeps them and would import them again.
    pub async fn delete_user(
        &self,
        tx: &dyn TenantTransaction,
        realm: &Realm,
        user: &User,
    ) -> FederationResult<()> {
        match self.writable(tx, realm, user).await? {
            Some((kind, provider, external_id)) => {
                kind.delete(provider.provider(), &external_id).await
            }
            None => Ok(()),
        }
    }

    /// Makes `password` the password of `user` at their writable provider, then writes their
    /// profile back, e.g. to enable an Active Directory account that waited for a password;
    /// refused for other users, whose password is not the provider's to take. `user` is the
    /// user as the realm stores them once the password is set, their required actions telling
    /// whether the new password is to be changed again.
    pub async fn write_password(
        &self,
        tx: &dyn TenantTransaction,
        realm: &Realm,
        user: &User,
        password: &str,
    ) -> FederationResult<()> {
        let (kind, provider, external_id) =
            self.writable(tx, realm, user).await?.ok_or_else(|| {
                FederationError::new(
                    FederationErrorKind::Misconfigured,
                    "the user's password is not their provider's",
                )
            })?;
        kind.set_password(provider.provider(), &external_id, password)
            .await?;
        kind.update(provider.provider(), &external_id, user).await
    }

    /// The kind, provider and external id of `user` when their provider is enabled and
    /// writable.
    async fn writable(
        &self,
        tx: &dyn TenantTransaction,
        realm: &Realm,
        user: &User,
    ) -> FederationResult<Option<(&dyn UserFederation, Configured, String)>> {
        let UserOrigin::Federated(link) = &user.origin else {
            return Ok(None);
        };
        let Some(component) = tx.components().get(realm.context(), link.provider).await? else {
            return Ok(None);
        };
        let Some((kind, settings)) = self.known(&component) else {
            return Ok(None);
        };
        if !settings.enabled || settings.edit_mode != FederationEditMode::Writable {
            return Ok(None);
        }
        let provider = configured(tx, realm, component, settings).await?;
        Ok(Some((kind, provider, link.external_id.clone())))
    }

    /// Whether the provider `component` configures can be reached with its settings.
    pub async fn check(&self, component: &Component) -> FederationResult<()> {
        self.installed(component)?
            .check(FederationProvider {
                component,
                mappers: &[],
            })
            .await
    }
}
