use std::fmt;
use std::sync::Arc;

use kc_model::{FederationEditMode, FederationLink, NewUsers, Realm, User, UserOrigin};
use kc_storage::TenantTransaction;

use crate::error::FederationResult;
use crate::provider::UserFederation;

use super::{Configured, Federations};

/// The entry [`Federations::adopt`] added at a provider for a user the realm is creating. It
/// needs no transaction, so it is withdrawn also after the realm's own one failed.
pub struct Adoption {
    kind: Arc<dyn UserFederation>,
    provider: Configured,
    external_id: String,
}

impl fmt::Debug for Adoption {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Adoption")
            .field("provider", &self.provider.component.name)
            .field("external_id", &self.external_id)
            .finish_non_exhaustive()
    }
}

impl Adoption {
    /// `user` as imported from the entry.
    #[must_use]
    pub fn adopted(&self, user: User) -> User {
        user.with_origin(UserOrigin::Federated(FederationLink {
            provider: self.provider.component.id,
            external_id: self.external_id.clone(),
        }))
    }

    /// Deletes the entry again, the realm not keeping the user. Best effort: an entry that
    /// cannot be deleted is logged as an error naming the provider and the entry, and stays
    /// until an operator removes it or a sync imports it.
    pub async fn withdraw(self) {
        if let Err(err) = self
            .kind
            .delete(self.provider.provider(), &self.external_id)
            .await
        {
            tracing::error!(
                provider = %self.provider.component.name,
                entry = %self.external_id,
                error = %err,
                "the directory entry of a user the realm did not create could not be removed"
            );
        }
    }
}

impl Federations {
    /// Adds an entry for `user`, a user the realm is creating, at the first writable provider
    /// taking new users, by priority; none when no provider takes them. Callers add it as
    /// their last step before the realm's transaction commits, store the user as
    /// [`Adoption::adopted`] and [`Adoption::withdraw`] the entry when the transaction does
    /// not commit.
    pub async fn adopt(
        &self,
        tx: &dyn TenantTransaction,
        realm: &Realm,
        user: &User,
    ) -> FederationResult<Option<Adoption>> {
        let taking = self
            .providers(tx, realm)
            .await?
            .into_iter()
            .find(|provider| {
                provider.settings.edit_mode == FederationEditMode::Writable
                    && provider.settings.new_users == NewUsers::Provider
            });
        let Some(provider) = taking else {
            return Ok(None);
        };
        let kind = self.shared(&provider.component)?;
        let external_id = kind.create(provider.provider(), user).await?;
        Ok(Some(Adoption {
            kind,
            provider,
            external_id,
        }))
    }
}
