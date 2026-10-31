//! LDAP user federation: the `Directory` port the realm reads users through, and its adapter
//! on `ldap3` with pooled connections, StartTLS or LDAPS, timeouts and paged searches.

mod adapter;
mod directory;
mod entry;
mod error;
mod filter;
mod pool;
mod tls;
mod vocabulary;

pub use adapter::LdapDirectory;
pub use directory::{Directory, Scope, Search};
pub use entry::Entry;
pub use error::{LdapError, LdapErrorKind, LdapResult};
pub use filter::Filter;
