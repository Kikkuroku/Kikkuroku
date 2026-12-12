use std::fmt;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use super::ldap::{LdapConnection, LdapDn, is_attribute_type};
use super::status::StatusChecks;
use crate::error::ValidationError;
use crate::identity_provider::AdminRoleMapping;
use crate::serde_util;

/// A user federation provider reading users from an LDAP directory. Its users are imported
/// into the realm and refreshed from the directory (decision 14).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LdapFederation {
    pub enabled: bool,
    /// Providers are asked in ascending priority.
    #[serde(default)]
    pub priority: i32,
    pub connection: LdapConnection,
    pub users: LdapUsers,
    #[serde(default)]
    pub edit_mode: FederationEditMode,
    #[serde(default)]
    pub vendor: LdapVendor,
    /// E-mail addresses read from the directory count as verified.
    #[serde(default)]
    pub trust_email: bool,
    /// Whether mappers may grant the realm's admin roles.
    #[serde(default)]
    pub admin_roles: AdminRoleMapping,
    #[serde(default)]
    pub sync: FederationSync,
    /// Where the users the realm creates go while the provider is writable.
    #[serde(default)]
    pub new_users: NewUsers,
    /// How long the directory's word on a user stands for the sessions they hold.
    #[serde(default)]
    pub status: StatusChecks,
}

/// Where the users a realm creates, by registration or through its admin API, go.
#[cfg_attr(feature = "openapi", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NewUsers {
    /// The realm alone.
    #[default]
    Realm,
    /// Also an entry at the provider, which they are then imported from.
    Provider,
}

/// How often the realm reads a provider's users ahead of their logins.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct FederationSync {
    /// Every user, deleting the copies of those the provider no longer has.
    #[serde(default, with = "serde_util::option_secs")]
    pub full_every: Option<Duration>,
    /// The users the provider changed within the period.
    #[serde(default, with = "serde_util::option_secs")]
    pub changed_every: Option<Duration>,
}

impl LdapFederation {
    /// An enabled, read-only provider of `users` reached through `connection`.
    #[must_use]
    pub fn new(connection: LdapConnection, users: LdapUsers) -> Self {
        Self {
            enabled: true,
            priority: 0,
            connection,
            users,
            edit_mode: FederationEditMode::default(),
            vendor: LdapVendor::default(),
            trust_email: false,
            admin_roles: AdminRoleMapping::default(),
            sync: FederationSync::default(),
            new_users: NewUsers::default(),
            status: StatusChecks::default(),
        }
    }

    pub fn validate(&self) -> Result<(), ValidationError> {
        self.connection.validate()?;
        self.users.validate()
    }
}

/// Where a directory keeps its users and how their entries are read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LdapUsers {
    /// The base of user searches.
    pub dn: LdapDn,
    #[serde(default)]
    pub scope: LdapScope,
    /// Classes every user entry has (`objectClass`); new entries get all of them.
    pub object_classes: Vec<LdapAttribute>,
    /// A further filter users match, as written (RFC 4515).
    #[serde(default)]
    pub filter: Option<String>,
    /// Holds the username, e.g. `uid` or `sAMAccountName`.
    pub username_attribute: LdapAttribute,
    /// Names new entries relative to `dn`, usually the username attribute.
    pub rdn_attribute: LdapAttribute,
    /// Holds the entry's stable id, e.g. `entryUUID` or `objectGUID`.
    pub uuid_attribute: LdapAttribute,
}

impl LdapUsers {
    fn validate(&self) -> Result<(), ValidationError> {
        if self.object_classes.is_empty() {
            Err(ValidationError::malformed(
                "user object classes",
                "at least one object class is needed",
            ))
        } else {
            Ok(())
        }
    }
}

/// How deep below their base user searches look.
#[cfg_attr(feature = "openapi", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LdapScope {
    /// The base's children.
    OneLevel,
    /// Everything below the base.
    #[default]
    Subtree,
}

/// What changes to imported users the realm makes, and where.
#[cfg_attr(feature = "openapi", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FederationEditMode {
    /// Attributes read from the directory, and passwords, stay as the directory has them.
    #[default]
    ReadOnly,
    /// Changes and new users are written to the directory.
    Writable,
    /// Changes stay in the realm; the directory is only read.
    Unsynced,
}

/// The kind of directory, for its own attributes and password changes.
#[cfg_attr(feature = "openapi", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LdapVendor {
    /// Active Directory: binary `objectGUID`s, passwords in `unicodePwd`.
    ActiveDirectory,
    #[default]
    Other,
}

/// An attribute type (RFC 4512 section 1.4): a descriptor such as `uid`, or a numeric OID.
/// Kept as written; directories compare attribute types without case.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct LdapAttribute(String);

impl LdapAttribute {
    pub fn parse(raw: &str) -> Result<Self, ValidationError> {
        const FIELD: &str = "LDAP attribute";
        let trimmed = raw.trim();
        if is_attribute_type(trimmed) {
            Ok(Self(trimmed.to_owned()))
        } else {
            Err(ValidationError::malformed(
                FIELD,
                "expected a descriptor such as uid, or a numeric OID",
            ))
        }
    }

    /// An attribute type spelled out in the code, taken as written; debug builds check that it
    /// parses to itself.
    #[must_use]
    pub fn from_builtin(name: &'static str) -> Self {
        debug_assert!(
            Self::parse(name).is_ok_and(|parsed| parsed.0 == name),
            "invalid built-in LDAP attribute: {name}"
        );
        Self(name.to_owned())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for LdapAttribute {
    type Error = ValidationError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(&value)
    }
}

impl From<LdapAttribute> for String {
    fn from(value: LdapAttribute) -> Self {
        value.0
    }
}

impl fmt::Display for LdapAttribute {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn attributes_are_descriptors_or_numeric_oids() {
        for valid in ["uid", "sAMAccountName", "entryUUID", "2.5.4.3", "x-custom"] {
            assert!(LdapAttribute::parse(valid).is_ok(), "{valid}");
        }
        for invalid in ["", "1uid", "u id", "uid;binary", "2..5"] {
            assert!(LdapAttribute::parse(invalid).is_err(), "{invalid}");
        }
    }
}
