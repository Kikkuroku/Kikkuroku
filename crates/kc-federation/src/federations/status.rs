use kc_model::{Realm, User, UserOrigin};
use kc_storage::TenantTransaction;

use crate::error::FederationResult;
use crate::provider::UserFederation;

use super::{Configured, Federations, configured};

/// What a user's provider says of their entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DirectoryStatus {
    /// The provider has them, and nothing its mappers read speaks against them.
    Active,
    /// The provider has them disabled or locked, as its mappers read it.
    Disabled,
    /// The provider no longer has them.
    Gone,
}

/// The provider that is asked about an imported user, and the id it knows them by.
pub(super) struct Asked<'a> {
    kind: &'a dyn UserFederation,
    pub(super) provider: Configured,
    external_id: &'a str,
}

impl Asked<'_> {
    /// What the provider says of the user now.
    pub(super) async fn status(&self) -> FederationResult<DirectoryStatus> {
        let found = self
            .kind
            .get(self.provider.provider(), self.external_id)
            .await?;
        Ok(match found {
            Some(found) if found.enabled == Some(false) => DirectoryStatus::Disabled,
            Some(_) => DirectoryStatus::Active,
            None => DirectoryStatus::Gone,
        })
    }
}

impl Federations {
    /// Whom to ask about the imported `user`. None for users no provider is asked about:
    /// local ones, and those of deleted or disabled providers or of kinds not installed.
    pub(super) async fn asked<'a>(
        &'a self,
        tx: &dyn TenantTransaction,
        realm: &Realm,
        user: &'a User,
    ) -> FederationResult<Option<Asked<'a>>> {
        let UserOrigin::Federated(link) = &user.origin else {
            return Ok(None);
        };
        let Some(component) = tx.components().get(realm.context(), link.provider).await? else {
            return Ok(None);
        };
        let Some((kind, settings)) = self
            .known(&component)
            .filter(|(_, settings)| settings.enabled)
        else {
            return Ok(None);
        };
        Ok(Some(Asked {
            kind,
            provider: configured(tx, realm, component, settings).await?,
            external_id: &link.external_id,
        }))
    }

    /// What the provider of the imported `user` says of them now: every signal its mappers
    /// read, and whether it still has them. None for users no provider is asked about: local
    /// ones, and those of deleted or disabled providers or of kinds not installed. Reads only.
    pub async fn status(
        &self,
        tx: &dyn TenantTransaction,
        realm: &Realm,
        user: &User,
    ) -> FederationResult<Option<DirectoryStatus>> {
        match self.asked(tx, realm, user).await? {
            Some(asked) => asked.status().await.map(Some),
            None => Ok(None),
        }
    }
}
