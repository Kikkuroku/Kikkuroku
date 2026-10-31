//! Whether the entities an input names exist in the realm: a port to storage that validation
//! asks, and the refusals of the names it does not find.

use async_trait::async_trait;
use futures::{StreamExt, TryStreamExt, stream};
use kc_model::authz::PolicyOwner;
use kc_model::{
    Alias, ClientId, ClientScopeId, ComponentId, EntityKind, FieldPath, GroupId,
    IdentityProviderId, Invalid, MappingReference, OrganizationId, PolicyId, RealmContext,
    Refusals, Refused, RoleId, UserId,
};
use kc_storage::{StorageResult, TenantTransaction};

/// An entity of the realm, as an input names it.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Reference {
    User(UserId),
    Role(RoleId),
    Group(GroupId),
    Client(ClientId),
    ClientScope(ClientScopeId),
    IdentityProvider(IdentityProviderId),
    /// An identity provider by its alias.
    IdentityProviderAlias(Alias),
    Organization(OrganizationId),
    Component(ComponentId),
    /// A policy its owner holds.
    Policy(PolicyOwner, PolicyId),
}

impl Reference {
    pub const fn kind(&self) -> EntityKind {
        match self {
            Self::User(_) => EntityKind::User,
            Self::Role(_) => EntityKind::Role,
            Self::Group(_) => EntityKind::Group,
            Self::Client(_) => EntityKind::Client,
            Self::ClientScope(_) => EntityKind::ClientScope,
            Self::IdentityProvider(_) | Self::IdentityProviderAlias(_) => {
                EntityKind::IdentityProvider
            }
            Self::Organization(_) => EntityKind::Organization,
            Self::Component(_) => EntityKind::Component,
            Self::Policy(..) => EntityKind::Policy,
        }
    }
}

impl From<MappingReference> for Reference {
    fn from(reference: MappingReference) -> Self {
        match reference {
            MappingReference::Role(id) => Self::Role(id),
            MappingReference::Client(id) => Self::Client(id),
        }
    }
}

/// The realm's entities as references see them.
#[async_trait]
pub trait References: Send + Sync {
    /// Whether the realm holds the entity `reference` names.
    async fn holds(&self, realm: RealmContext, reference: &Reference) -> StorageResult<bool>;
}

#[async_trait]
impl<T: TenantTransaction + ?Sized> References for T {
    async fn holds(&self, realm: RealmContext, reference: &Reference) -> StorageResult<bool> {
        Ok(match reference {
            Reference::User(id) => self.users().get(realm, *id).await?.is_some(),
            Reference::Role(id) => self.roles().get(realm, *id).await?.is_some(),
            Reference::Group(id) => self.groups().get(realm, *id).await?.is_some(),
            Reference::Client(id) => self.clients().get(realm, *id).await?.is_some(),
            Reference::ClientScope(id) => self.client_scopes().get(realm, *id).await?.is_some(),
            Reference::IdentityProvider(id) => {
                self.identity_providers().get(realm, *id).await?.is_some()
            }
            Reference::IdentityProviderAlias(alias) => self
                .identity_providers()
                .get_by_alias(realm, alias)
                .await?
                .is_some(),
            Reference::Organization(id) => self.organizations().get(realm, *id).await?.is_some(),
            Reference::Component(id) => self.components().get(realm, *id).await?.is_some(),
            Reference::Policy(owner, id) => {
                self.policies().get(realm, *owner, *id).await?.is_some()
            }
        })
    }
}

/// A refusal at its place for every reference of `named` the realm does not hold, in order.
pub async fn unknown<R: References + ?Sized>(
    references: &R,
    realm: RealmContext,
    named: Vec<(FieldPath, Reference)>,
) -> StorageResult<Refusals> {
    stream::iter(named)
        .then(|(at, reference)| async move {
            let held = references.holds(realm, &reference).await?;
            Ok((!held).then(|| {
                Refused::new(
                    at,
                    Invalid::Unknown {
                        kind: reference.kind(),
                    },
                )
            }))
        })
        .try_filter_map(|refused| async move { Ok(refused) })
        .try_collect()
        .await
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use kc_model::{RealmId, TenantContext, TenantId};

    use super::*;

    struct Held(BTreeSet<Reference>);

    #[async_trait]
    impl References for Held {
        async fn holds(&self, _realm: RealmContext, reference: &Reference) -> StorageResult<bool> {
            Ok(self.0.contains(reference))
        }
    }

    #[tokio::test]
    async fn only_missing_references_are_refused_at_their_place() {
        let realm = TenantContext::new(TenantId::generate()).realm(RealmId::generate());
        let role = Reference::Role(RoleId::generate());
        let group = Reference::Group(GroupId::generate());
        let held = Held([role.clone()].into());
        let refused = unknown(
            &held,
            realm,
            vec![
                (FieldPath::member("role"), role),
                (FieldPath::member("group"), group),
            ],
        )
        .await
        .unwrap();
        let places: Vec<String> = refused.iter().map(|r| r.at().to_string()).collect();
        assert_eq!(places, ["group"]);
        assert_eq!(
            refused[0].violation().arguments(),
            [EntityKind::Group.to_string()]
        );
    }
}
