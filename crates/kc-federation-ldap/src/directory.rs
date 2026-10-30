use async_trait::async_trait;
use kc_model::{LdapDn, Secret};

use crate::entry::Entry;
use crate::error::LdapResult;
use crate::filter::Filter;
use crate::vocabulary::bind_refusal;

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

/// A change to one attribute of an entry; values are bytes, text as UTF-8.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Change {
    /// The attribute takes `values`; it goes away without any.
    Replace {
        attribute: String,
        values: Vec<Vec<u8>>,
    },
    /// `values` join the attribute's.
    Add {
        attribute: String,
        values: Vec<Vec<u8>>,
    },
    /// `values` leave the attribute; the whole attribute without any.
    Remove {
        attribute: String,
        values: Vec<Vec<u8>>,
    },
}

impl Change {
    /// The attribute takes the text `values`.
    pub fn replace(attribute: impl Into<String>, values: impl IntoIterator<Item = String>) -> Self {
        Self::Replace {
            attribute: attribute.into(),
            values: values.into_iter().map(String::into_bytes).collect(),
        }
    }
}

/// What a directory answers a password check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Bind {
    Accepted,
    Refused(BindRefusal),
}

/// Why a directory refused a password check, as far as it tells.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BindRefusal {
    /// The name or the password is wrong, or the directory tells nothing more.
    Credentials,
    /// The password is right but expired (Active Directory `532`).
    PasswordExpired,
    /// The password is right but was reset to be changed at the next sign-in (Active Directory
    /// `773`).
    PasswordReset,
    /// The password is right but the account is disabled (Active Directory `533`).
    AccountDisabled,
    /// The account is locked out, whatever the password (Active Directory `775`).
    AccountLocked,
}

impl BindRefusal {
    /// The refusal a bind's diagnostic message tells: Active Directory names its reason, other
    /// directories only refuse the credentials.
    pub(crate) fn from_diagnostic(message: &str) -> Self {
        let reason = message
            .split_once(bind_refusal::MARKER)
            .map(|(_, rest)| {
                rest.split(|c: char| !c.is_ascii_hexdigit())
                    .next()
                    .unwrap_or_default()
            })
            .unwrap_or_default()
            .to_ascii_lowercase();
        match reason.as_str() {
            bind_refusal::PASSWORD_EXPIRED => Self::PasswordExpired,
            bind_refusal::PASSWORD_RESET => Self::PasswordReset,
            bind_refusal::ACCOUNT_DISABLED => Self::AccountDisabled,
            bind_refusal::ACCOUNT_LOCKED => Self::AccountLocked,
            _ => Self::Credentials,
        }
    }
}

/// How a directory takes a new password.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PasswordWrite {
    /// The Password Modify extended operation (RFC 3062), the server hashing the password.
    ModifyOperation,
    /// Active Directory's `unicodePwd`, the password quoted and in UTF-16LE; Active Directory
    /// takes it over TLS only.
    ActiveDirectory,
}

/// An LDAP directory, read and written with the realm's own bind.
#[async_trait]
pub trait Directory: Send + Sync {
    /// Every entry `search` finds, page by page when the connection pages.
    async fn search(&self, search: &Search<'_>) -> LdapResult<Vec<Entry>>;

    /// Whether `password` binds as `dn`, on a connection of its own; an empty password binds
    /// nobody, since LDAP takes it as an unauthenticated bind.
    async fn authenticate(&self, dn: &LdapDn, password: &Secret) -> LdapResult<Bind>;

    /// Connects and binds as the realm does, then disconnects.
    async fn check(&self) -> LdapResult<()>;

    /// Adds the entry `dn` with `attributes`, each with at least one value.
    async fn add(&self, dn: &LdapDn, attributes: &[(String, Vec<Vec<u8>>)]) -> LdapResult<()>;

    /// Applies `changes` to the entry `dn`, all or none.
    async fn modify(&self, dn: &LdapDn, changes: &[Change]) -> LdapResult<()>;

    async fn delete(&self, dn: &LdapDn) -> LdapResult<()>;

    /// Makes `password` the password of the entry `dn`, written as `write` says.
    async fn set_password(
        &self,
        dn: &LdapDn,
        password: &Secret,
        write: PasswordWrite,
    ) -> LdapResult<()>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn active_directory_tells_why_it_refused_a_bind() {
        let refusal = |data: &str| {
            BindRefusal::from_diagnostic(&format!(
                "80090308: LdapErr: DSID-0C09042A, comment: AcceptSecurityContext error, data {data}, v4563"
            ))
        };
        assert_eq!(refusal("532"), BindRefusal::PasswordExpired);
        assert_eq!(refusal("773"), BindRefusal::PasswordReset);
        assert_eq!(refusal("533"), BindRefusal::AccountDisabled);
        assert_eq!(refusal("775"), BindRefusal::AccountLocked);
        assert_eq!(refusal("52e"), BindRefusal::Credentials);
        assert_eq!(
            BindRefusal::from_diagnostic("invalid credentials"),
            BindRefusal::Credentials
        );
        assert_eq!(BindRefusal::from_diagnostic(""), BindRefusal::Credentials);
    }
}
