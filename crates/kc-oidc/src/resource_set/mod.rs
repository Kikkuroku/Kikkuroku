//! The resource registration endpoint: a resource server manages its resources with an access
//! token of its own service account.

mod representation;

use std::collections::BTreeSet;
use std::fmt;

use futures::{StreamExt, TryStreamExt, stream};
use kc_model::resource_server::{Resource, ResourceRegistration, ResourceScope, ServerContext};
use kc_model::{
    RealmScoped, ResourceId, ResourceName, ResourceScopeId, ResourceScopeName, UserOrigin,
};
use kc_storage::{ErrorKind, StorageError, TenantTransaction};

pub use self::representation::{ResourceListing, ResourceQuery, ResourceSet};
use crate::endpoint::ActiveToken;
use crate::error::{OAuthError, OAuthResult, Reason};

/// A resource server managing its resources within one transaction.
#[derive(Clone, Copy)]
pub struct ResourceRegistrar<'a> {
    tx: &'a dyn TenantTransaction,
    server: ServerContext,
}

impl fmt::Debug for ResourceRegistrar<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResourceRegistrar")
            .field("server", &self.server)
            .finish_non_exhaustive()
    }
}

impl<'a> ResourceRegistrar<'a> {
    /// The resource server `token` was issued to, for its own service account; refused unless
    /// the client acts as a resource server allowing registration.
    pub fn authorized(tx: &'a dyn TenantTransaction, token: &ActiveToken) -> OAuthResult<Self> {
        let own = token.session.is_none()
            && token.user.origin == UserOrigin::ServiceAccount(token.client.id);
        let allowed = token
            .client
            .oidc()
            .and_then(|settings| settings.authorization)
            .is_some_and(|server| server.registration == ResourceRegistration::Allowed);
        if own && allowed {
            Ok(Self {
                tx,
                server: ServerContext::new(token.client.realm_context(), token.client.id),
            })
        } else {
            Err(Reason::ResourceRegistrationRefused.into())
        }
    }

    /// The server's resources `query` matches, by name, from its `first` on and at most `max`.
    pub async fn list(&self, query: &ResourceQuery) -> OAuthResult<ResourceListing> {
        let (resources, scopes) = self.loaded().await?;
        let found = resources
            .iter()
            .filter(|resource| query.matches(resource, &scopes))
            .skip(query.first)
            .take(query.max.unwrap_or(usize::MAX));
        Ok(if query.deep {
            ResourceListing::Resources(
                found
                    .map(|resource| ResourceSet::of(resource, &scopes))
                    .collect(),
            )
        } else {
            ResourceListing::Ids(found.map(|resource| resource.id).collect())
        })
    }

    /// Registers `set` as the resource `id`; scopes the server does not have yet are created.
    pub async fn create(&self, id: ResourceId, set: ResourceSet) -> OAuthResult<ResourceSet> {
        let scopes = self.with_scopes(&set.resource_scopes).await?;
        let name = set.name.clone();
        let resource = set.applied(&Resource::new(id, self.server, name.clone()), &scopes);
        let created = self
            .tx
            .resources()
            .create(resource)
            .await
            .map_err(|error| refusal(error, &name))?;
        Ok(ResourceSet::of(&created, &scopes))
    }

    pub async fn read(&self, id: ResourceId) -> OAuthResult<ResourceSet> {
        let resource = self.resource(id).await?;
        let scopes = self.tx.resource_scopes().list(self.server).await?;
        Ok(ResourceSet::of(&resource, &scopes))
    }

    /// Replaces the resource `id` with `set`; scopes the server does not have yet are created.
    pub async fn replace(&self, id: ResourceId, set: ResourceSet) -> OAuthResult<ResourceSet> {
        let current = self.resource(id).await?;
        let scopes = self.with_scopes(&set.resource_scopes).await?;
        let name = set.name.clone();
        let updated = self
            .tx
            .resources()
            .update(set.applied(&current, &scopes))
            .await
            .map_err(|error| refusal(error, &name))?;
        Ok(ResourceSet::of(&updated, &scopes))
    }

    pub async fn delete(&self, id: ResourceId) -> OAuthResult<()> {
        if self.tx.resources().delete(self.server, id).await? {
            Ok(())
        } else {
            Err(Reason::UnknownResourceSet.into())
        }
    }

    async fn resource(&self, id: ResourceId) -> OAuthResult<Resource> {
        self.tx
            .resources()
            .get(self.server, id)
            .await?
            .ok_or_else(|| Reason::UnknownResourceSet.into())
    }

    async fn loaded(&self) -> OAuthResult<(Vec<Resource>, Vec<ResourceScope>)> {
        let resources = self.tx.resources().list(self.server).await?;
        let scopes = self.tx.resource_scopes().list(self.server).await?;
        Ok((resources, scopes))
    }

    /// The server's scopes, with those of `names` it does not have created.
    async fn with_scopes(
        &self,
        names: &BTreeSet<ResourceScopeName>,
    ) -> OAuthResult<Vec<ResourceScope>> {
        let existing = self.tx.resource_scopes().list(self.server).await?;
        let missing: Vec<ResourceScope> = names
            .iter()
            .filter(|name| !existing.iter().any(|scope| &scope.name == *name))
            .map(|name| ResourceScope::new(ResourceScopeId::generate(), self.server, name.clone()))
            .collect();
        let created: Vec<ResourceScope> = stream::iter(missing)
            .then(|scope| self.tx.resource_scopes().create(scope))
            .try_collect()
            .await?;
        Ok(existing.into_iter().chain(created).collect())
    }
}

/// A storage refusal of writing the resource `name`.
fn refusal(error: StorageError, name: &ResourceName) -> OAuthError {
    if error.kind() == ErrorKind::Duplicate {
        Reason::ResourceExists(name.to_string()).into()
    } else {
        error.into()
    }
}
