//! LDAP user federation: the `Directory` port the realm reads users through, its adapter on
//! `ldap3` with pooled connections, StartTLS or LDAPS, timeouts and paged searches,
//! `LdapUserFederation`, the `UserFederation` of LDAP providers, and the mappers reading users
//! from their entries, extensible through `MapperKind`.

#![cfg_attr(
    test,
    allow(clippy::arithmetic_side_effects, reason = "tests fail by panicking")
)]

mod adapter;
mod below;
mod directory;
mod dn;
mod entry;
mod error;
mod federation;
mod filter;
mod guid;
mod mapper;
mod pool;
mod tls;
mod vocabulary;

pub use adapter::LdapDirectory;
pub use directory::{Bind, BindRefusal, Change, Directory, PasswordWrite, Scope, Search};
pub use entry::Entry;
pub use error::{LdapError, LdapErrorKind, LdapResult};
pub use federation::LdapUserFederation;
pub use filter::Filter;
pub use mapper::{BuiltIn, EntryMapper, LdapMappers, MapperKind, RelatedSearch, RelatedWrite};
