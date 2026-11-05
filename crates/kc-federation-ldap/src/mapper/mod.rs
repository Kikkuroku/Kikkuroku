//! LDAP mappers: what a provider reads from its users' entries. Each kind of mapper is a
//! `MapperKind` registered by provider id in `LdapMappers`; the built-in kinds are registered
//! the same way extensions register theirs.

mod builtin;
mod membership;

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;

use kc_federation::{
    FederatedUser, FederationError, FederationErrorKind, FederationResult, GrantChange,
};
use kc_model::vocabulary::component;
use kc_model::{Component, LdapDn, User};

use crate::directory::{Change, Scope};
use crate::entry::Entry;
use crate::filter::Filter;

pub use self::builtin::BuiltIn;

/// A mapper of an LDAP provider, configured: what it reads from a user's entry and what it
/// makes of it.
pub trait EntryMapper: Send + Sync {
    /// The attributes of user entries the mapper reads.
    fn attributes(&self) -> Vec<String> {
        Vec::new()
    }

    /// The LDAP attribute holding the user attribute `user_attribute`, which lookups by that
    /// attribute search; none unless this mapper reads it.
    fn search_attribute(&self, user_attribute: &str) -> Option<String> {
        let _ = user_attribute;
        None
    }

    /// The user attributes the mapper sets, which the realm then leaves to the provider.
    fn sets(&self) -> Vec<String> {
        Vec::new()
    }

    /// The user attributes the mapper writes back to the entry, among those it sets.
    fn writes(&self) -> Vec<String> {
        Vec::new()
    }

    /// The changes writing `user` back to their `entry` takes; none when the entry holds the
    /// user's values already.
    fn written(&self, entry: &Entry, user: &User) -> Vec<Change> {
        let _ = (entry, user);
        Vec::new()
    }

    /// The changes the user's `entry` takes once the directory took a new password for it.
    fn password_set(&self, entry: &Entry) -> Vec<Change> {
        let _ = entry;
        Vec::new()
    }

    /// The writes to entries related to the user's `entry` that make `change`, when the mapper
    /// translates its role or group back; none otherwise.
    fn grant_writes(&self, entry: &Entry, change: &GrantChange) -> Vec<RelatedWrite> {
        let _ = (entry, change);
        Vec::new()
    }

    /// The search for entries related to the user's `entry` the mapper reads besides it, such
    /// as the groups naming the user.
    fn related(&self, entry: &Entry) -> Option<RelatedSearch> {
        let _ = entry;
        None
    }

    /// `user` with what the mapper reads from `entry` and the entries its [`related`] search
    /// found.
    ///
    /// [`related`]: EntryMapper::related
    fn map_related(&self, entry: &Entry, related: &[Entry], user: FederatedUser) -> FederatedUser {
        let _ = related;
        self.map(entry, user)
    }

    /// `user` with what the mapper reads from `entry`.
    fn map(&self, entry: &Entry, user: FederatedUser) -> FederatedUser;
}

/// A search of the directory besides the user's entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelatedSearch {
    pub base: LdapDn,
    pub scope: Scope,
    pub filter: Filter,
    pub attributes: Vec<String>,
}

/// A change to every entry a search finds, such as the groups to add the user to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelatedWrite {
    pub search: RelatedSearch,
    pub change: Change,
}

/// One kind of LDAP mapper: makes the mapper a component of its kind configures.
pub trait MapperKind: Send + Sync {
    /// The mapper `component` configures; `Misconfigured` when its settings are not this
    /// kind's.
    fn mapper(&self, component: &Component) -> FederationResult<Box<dyn EntryMapper>>;
}

/// The kinds of LDAP mapper the server knows, by provider id.
#[derive(Clone)]
pub struct LdapMappers {
    kinds: BTreeMap<String, Arc<dyn MapperKind>>,
}

impl LdapMappers {
    /// The built-in kinds: user attribute, full name, hardcoded attribute, role, group and LDAP
    /// attribute, membership and Active Directory account controls.
    pub fn built_in() -> Self {
        let built_in: Arc<dyn MapperKind> = Arc::new(BuiltIn);
        Self {
            kinds: [
                component::mapper::ATTRIBUTE,
                component::mapper::FULL_NAME,
                component::mapper::HARDCODED_ATTRIBUTE,
                component::mapper::HARDCODED_ROLE,
                component::mapper::HARDCODED_GROUP,
                component::mapper::HARDCODED_LDAP_ATTRIBUTE,
                component::mapper::MEMBERSHIP,
                component::mapper::ACCOUNT_CONTROL,
            ]
            .into_iter()
            .map(|provider| (provider.to_owned(), Arc::clone(&built_in)))
            .collect(),
        }
    }

    /// `self` making the mappers of the provider id `provider` through `kind`.
    #[must_use]
    pub fn with(self, provider: impl Into<String>, kind: Arc<dyn MapperKind>) -> Self {
        Self {
            kinds: self
                .kinds
                .into_iter()
                .chain([(provider.into(), kind)])
                .collect(),
        }
    }

    /// The provider ids of the kinds.
    pub fn kinds(&self) -> impl Iterator<Item = &str> {
        self.kinds.keys().map(String::as_str)
    }

    /// The mappers the LDAP mapper `components` configure, in their order; `Misconfigured` for
    /// a kind the server does not know, whose grants would otherwise be taken away unseen.
    pub(crate) fn configured(
        &self,
        components: &[Component],
    ) -> FederationResult<Vec<Box<dyn EntryMapper>>> {
        components
            .iter()
            .filter(|component| component.provider_type() == component::LDAP_MAPPER)
            .map(|component| {
                self.kinds
                    .get(component.provider())
                    .ok_or_else(|| {
                        FederationError::new(
                            FederationErrorKind::Misconfigured,
                            format!(
                                "the mapper {} needs the {} LDAP mapper, which is not installed",
                                component.name,
                                component.provider()
                            ),
                        )
                    })?
                    .mapper(component)
            })
            .collect()
    }
}

impl Default for LdapMappers {
    fn default() -> Self {
        Self::built_in()
    }
}

impl fmt::Debug for LdapMappers {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LdapMappers")
            .field("kinds", &self.kinds.keys().collect::<Vec<_>>())
            .finish()
    }
}
