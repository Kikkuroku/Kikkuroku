use async_trait::async_trait;
use kc_model::{LdapDn, Secret};

use crate::entry::Entry;
use crate::error::LdapResult;
use crate::filter::Filter;

/// How deep below its base a search looks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Scope {
    /// The base's children.
    OneLevel,
    /// The base and everything below it.
    Subtree,
}

/// What a search asks for.
#[derive(Debug, Clone, Copy)]
pub struct Search<'a> {
    pub base: &'a LdapDn,
    pub scope: Scope,
    pub filter: &'a Filter,
    /// The attributes to read; every user attribute when empty.
    pub attributes: &'a [&'a str],
}

/// An LDAP directory, read with the realm's own bind.
#[async_trait]
pub trait Directory: Send + Sync {
    /// Every entry `search` finds, page by page when the connection pages.
    async fn search(&self, search: &Search<'_>) -> LdapResult<Vec<Entry>>;

    /// Whether `password` binds as `dn`, on a connection of its own; an empty password binds
    /// nobody, since LDAP takes it as an unauthenticated bind.
    async fn authenticate(&self, dn: &LdapDn, password: &Secret) -> LdapResult<bool>;

    /// Connects and binds as the realm does, then disconnects.
    async fn check(&self) -> LdapResult<()>;
}
