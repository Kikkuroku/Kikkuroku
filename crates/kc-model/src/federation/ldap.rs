use std::fmt;
use std::num::{NonZeroU16, NonZeroU32};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use url::Url;

use crate::certificate::X509Certificate;
use crate::error::ValidationError;
use crate::escaped;
use crate::secret::Secret;
use crate::serde_util;
use crate::vocabulary::ldap;

/// Default of [`LdapConnection::connect_timeout`].
const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Default of [`LdapConnection::read_timeout`].
const DEFAULT_READ_TIMEOUT: Duration = Duration::from_secs(30);
/// Default of [`LdapConnection::pool_size`].
const DEFAULT_POOL_SIZE: NonZeroU16 = NonZeroU16::new(4).expect("not zero");

/// Where and how the realm reaches an LDAP directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LdapConnection {
    /// Tried in order until one connects.
    pub urls: Vec<LdapUrl>,
    /// How `ldap://` connections are secured; `ldaps://` ones use TLS from the start.
    #[serde(default)]
    pub transport: LdapTransport,
    /// The certificates TLS connections trust; the public web's roots when empty.
    #[serde(default)]
    pub trusted_certificates: Vec<X509Certificate>,
    pub bind: LdapBind,
    #[serde(with = "serde_util::secs")]
    pub connect_timeout: Duration,
    /// How long one operation may take.
    #[serde(with = "serde_util::secs")]
    pub read_timeout: Duration,
    /// Searches ask for pages of this many entries (RFC 2696); none asks for every entry at
    /// once.
    #[serde(default)]
    pub page_size: Option<NonZeroU32>,
    /// Connections kept open for the realm's searches.
    pub pool_size: NonZeroU16,
}

impl LdapConnection {
    /// The connection to `urls` binding as `bind`, with default timeouts and pool, without
    /// paging.
    #[must_use]
    pub fn new(urls: Vec<LdapUrl>, bind: LdapBind) -> Self {
        Self {
            urls,
            transport: LdapTransport::default(),
            trusted_certificates: Vec::new(),
            bind,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            read_timeout: DEFAULT_READ_TIMEOUT,
            page_size: None,
            pool_size: DEFAULT_POOL_SIZE,
        }
    }

    /// Refused without a URL, with StartTLS for an `ldaps://` URL, with a simple bind
    /// without a password, or with a zero timeout.
    pub fn validate(&self) -> Result<(), ValidationError> {
        const FIELD: &str = "connection";
        if self.urls.is_empty() {
            return Err(ValidationError::malformed(
                FIELD,
                "at least one URL is needed",
            ));
        }
        if self.transport == LdapTransport::StartTls && self.urls.iter().any(LdapUrl::is_tls) {
            return Err(ValidationError::malformed(
                FIELD,
                "StartTLS applies to ldap:// URLs only",
            ));
        }
        if matches!(&self.bind, LdapBind::Simple { password, .. } if password.expose().is_empty()) {
            return Err(ValidationError::malformed(
                FIELD,
                "a simple bind needs a password",
            ));
        }
        if self.connect_timeout.is_zero() || self.read_timeout.is_zero() {
            return Err(ValidationError::malformed(
                FIELD,
                "timeouts must be longer than zero",
            ));
        }
        Ok(())
    }
}

/// How an `ldap://` connection is secured.
#[cfg_attr(feature = "openapi", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LdapTransport {
    /// Unencrypted.
    #[default]
    Plain,
    /// Upgraded to TLS before binding (RFC 4513 section 3).
    StartTls,
}

/// Who the realm binds as for its own operations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum LdapBind {
    Anonymous,
    /// A simple bind (RFC 4513 section 5.1.3).
    Simple {
        name: LdapBindName,
        password: Secret,
    },
}

/// The name a simple bind presents: a distinguished name, or an Active Directory account as
/// `DOMAIN\user` (down-level logon name) or `user@domain` (user principal name), which Active
/// Directory takes in its place.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct LdapBindName(String);

impl LdapBindName {
    pub fn parse(raw: &str) -> Result<Self, ValidationError> {
        const FIELD: &str = "bind name";
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            Err(ValidationError::empty(FIELD))
        } else if LdapDn::parse(trimmed).is_ok() || is_account(trimmed) {
            Ok(Self(trimmed.to_owned()))
        } else {
            Err(ValidationError::malformed(
                FIELD,
                "expected a distinguished name, DOMAIN\\user or user@domain",
            ))
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl From<LdapDn> for LdapBindName {
    fn from(dn: LdapDn) -> Self {
        Self(dn.0)
    }
}

impl TryFrom<String> for LdapBindName {
    type Error = ValidationError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(&value)
    }
}

impl From<LdapBindName> for String {
    fn from(value: LdapBindName) -> Self {
        value.0
    }
}

impl fmt::Display for LdapBindName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// An LDAP server's address: `ldap://host[:port]` or `ldaps://host[:port]`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct LdapUrl(Url);

impl LdapUrl {
    pub fn parse(raw: &str) -> Result<Self, ValidationError> {
        const FIELD: &str = "LDAP URL";
        let url =
            Url::parse(raw.trim()).map_err(|e| ValidationError::malformed(FIELD, e.to_string()))?;
        Some(url)
            .filter(|url| [ldap::SCHEME, ldap::TLS_SCHEME].contains(&url.scheme()))
            .filter(|url| url.host().is_some() && url.username().is_empty())
            .filter(|url| url.password().is_none())
            .filter(|url| ["", ldap::ROOT_PATH].contains(&url.path()))
            .filter(|url| url.query().is_none() && url.fragment().is_none())
            .map(Self)
            .ok_or_else(|| {
                ValidationError::malformed(
                    FIELD,
                    "expected ldap://host[:port] or ldaps://host[:port]",
                )
            })
    }

    /// Whether connections use TLS from the start (`ldaps://`).
    pub fn is_tls(&self) -> bool {
        self.0.scheme() == ldap::TLS_SCHEME
    }

    /// The server's name or address, an IPv6 address in brackets.
    pub fn host(&self) -> &str {
        self.0.host_str().unwrap_or_default()
    }

    /// The port named, or the scheme's.
    pub fn port(&self) -> u16 {
        self.0.port().unwrap_or(if self.is_tls() {
            ldap::TLS_PORT
        } else {
            ldap::PORT
        })
    }

    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

impl TryFrom<String> for LdapUrl {
    type Error = ValidationError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(&value)
    }
}

impl From<LdapUrl> for String {
    fn from(value: LdapUrl) -> Self {
        value.0.into()
    }
}

impl fmt::Display for LdapUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A distinguished name in its string form (RFC 4514): relative names of `type=value` pairs
/// (joined by `+` in multi-valued ones), separated by `,`, with special characters of values
/// escaped by `\`. Kept as written.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct LdapDn(String);

impl LdapDn {
    pub fn parse(raw: &str) -> Result<Self, ValidationError> {
        const FIELD: &str = "distinguished name";
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(ValidationError::empty(FIELD));
        }
        if trimmed.chars().any(char::is_control) {
            return Err(ValidationError::malformed(
                FIELD,
                "a control character, which RFC 4514 writes as a \\ escape",
            ));
        }
        if !has_valid_escapes(trimmed) {
            return Err(ValidationError::malformed(
                FIELD,
                "a \\ escapes a character RFC 4514 does not let it escape, or nothing",
            ));
        }
        let pairs = escaped::split(
            trimmed,
            ldap::ESCAPE,
            &[ldap::RDN_SEPARATOR, ldap::MULTI_VALUE_SEPARATOR],
        )
        .ok_or_else(|| ValidationError::malformed(FIELD, "a dangling escape"))?;
        if pairs.iter().all(|pair| is_type_and_value(pair)) {
            Ok(Self(trimmed.to_owned()))
        } else {
            Err(ValidationError::malformed(
                FIELD,
                "expected type=value pairs separated by commas",
            ))
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for LdapDn {
    type Error = ValidationError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(&value)
    }
}

impl From<LdapDn> for String {
    fn from(value: LdapDn) -> Self {
        value.0
    }
}

impl fmt::Display for LdapDn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Whether `name` is an Active Directory account: `DOMAIN\\user` or `user@domain`.
fn is_account(name: &str) -> bool {
    [ldap::DOWN_LEVEL_SEPARATOR, ldap::PRINCIPAL_SEPARATOR]
        .into_iter()
        .any(|separator| {
            name.split_once(separator)
                .is_some_and(|(left, right)| is_account_part(left) && is_account_part(right))
        })
}

fn is_account_part(part: &str) -> bool {
    !part.is_empty()
        && !part
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || ldap::ACCOUNT_RESERVED.contains(&c))
}

/// Where a distinguished name is in an escape.
#[derive(Clone, Copy)]
enum Escape {
    Outside,
    Started,
    /// After the first of two hex digits.
    Hex,
}

/// Whether every `\` in `dn` escapes a character RFC 4514 lets it escape or starts two hex
/// digits (section 3, `pair`).
fn has_valid_escapes(dn: &str) -> bool {
    dn.chars()
        .try_fold(Escape::Outside, |state, c| match (state, c) {
            (Escape::Outside, ldap::ESCAPE) => Some(Escape::Started),
            (Escape::Outside, _) => Some(Escape::Outside),
            (Escape::Started, c) if ldap::ESCAPABLE.contains(&c) => Some(Escape::Outside),
            (Escape::Started, c) if c.is_ascii_hexdigit() => Some(Escape::Hex),
            (Escape::Hex, c) if c.is_ascii_hexdigit() => Some(Escape::Outside),
            _ => None,
        })
        .is_some_and(|state| matches!(state, Escape::Outside))
}

/// Whether `pair` is an attribute type, `=` and a value.
fn is_type_and_value(pair: &str) -> bool {
    pair.split_once(ldap::TYPE_VALUE_SEPARATOR)
        .is_some_and(|(attribute, _)| is_attribute_type(attribute.trim()))
}

/// Whether `attribute` is a descriptor or a numeric OID (RFC 4512 section 1.4).
pub(super) fn is_attribute_type(attribute: &str) -> bool {
    is_descriptor(attribute) || is_numeric_oid(attribute)
}

fn is_descriptor(attribute: &str) -> bool {
    let mut chars = attribute.chars();
    chars
        .next()
        .is_some_and(|first| first.is_ascii_alphabetic())
        && chars.all(|c| c.is_ascii_alphanumeric() || c == ldap::DESCRIPTOR_HYPHEN)
}

fn is_numeric_oid(attribute: &str) -> bool {
    attribute
        .split(ldap::OID_SEPARATOR)
        .all(|arc| !arc.is_empty() && arc.chars().all(|c| c.is_ascii_digit()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls_are_ldap_or_ldaps_hosts() {
        let plain = LdapUrl::parse("ldap://directory.example:389").unwrap();
        assert!(!plain.is_tls());
        assert!(
            LdapUrl::parse("ldaps://directory.example/")
                .unwrap()
                .is_tls()
        );
        assert_eq!((plain.host(), plain.port()), ("directory.example", 389));
        let addressed = LdapUrl::parse("ldaps://[::1]").unwrap();
        assert_eq!((addressed.host(), addressed.port()), ("[::1]", 636));
        for invalid in [
            "http://directory.example",
            "ldap://",
            "ldap://user@directory.example",
            "ldap://directory.example/dc=example",
            "ldap://directory.example?uid",
        ] {
            assert!(LdapUrl::parse(invalid).is_err(), "{invalid}");
        }
    }

    #[test]
    fn binds_name_distinguished_names_or_active_directory_accounts() {
        for valid in [
            "cn=admin,dc=example,dc=org",
            r"EXAMPLE\jane",
            "jane@example.org",
        ] {
            assert_eq!(LdapBindName::parse(valid).unwrap().as_str(), valid);
        }
        for invalid in [
            "",
            "admin",
            r"EXAMPLE\",
            r"\jane",
            "@example.org",
            r"A\B\C",
            "jane doe@example.org",
            "jane@example@org",
        ] {
            assert!(LdapBindName::parse(invalid).is_err(), "{invalid}");
        }
    }

    #[test]
    fn distinguished_names_are_type_and_value_pairs() {
        for valid in [
            "cn=admin,dc=example,dc=org",
            "uid=jane+ou=people , dc=example",
            r"cn=Doe\, Jane,ou=people,dc=example",
            r"cn=\#1\2C\5c\ ,dc=example",
            "2.5.4.3=jane,dc=example",
            "cn=",
        ] {
            assert!(LdapDn::parse(valid).is_ok(), "{valid}");
        }
        for invalid in [
            "",
            "admin",
            "cn=admin,",
            r"cn=admin\",
            r"cn=a\zz,dc=example",
            r"cn=a\2,dc=example",
            "1cn=admin",
            "cn=a,=b",
            "2..5=x",
        ] {
            assert!(LdapDn::parse(invalid).is_err(), "{invalid}");
        }
    }

    #[test]
    fn start_tls_needs_plain_urls() {
        let bind = LdapBind::Anonymous;
        let connection = LdapConnection {
            transport: LdapTransport::StartTls,
            ..LdapConnection::new(
                vec![LdapUrl::parse("ldap://a.example").unwrap()],
                bind.clone(),
            )
        };
        assert!(connection.validate().is_ok());
        let mixed = LdapConnection {
            urls: vec![LdapUrl::parse("ldaps://a.example").unwrap()],
            ..connection
        };
        assert!(mixed.validate().is_err());
        assert!(LdapConnection::new(Vec::new(), bind).validate().is_err());
    }

    #[test]
    fn connections_need_bind_passwords_and_timeouts() {
        let url = vec![LdapUrl::parse("ldap://a.example").unwrap()];
        let bind = |password: &str| LdapBind::Simple {
            name: LdapBindName::parse("cn=realm,dc=example").unwrap(),
            password: Secret::new(password),
        };
        assert!(
            LdapConnection::new(url.clone(), bind("secret"))
                .validate()
                .is_ok()
        );
        assert!(
            LdapConnection::new(url.clone(), bind(""))
                .validate()
                .is_err()
        );
        let instant = LdapConnection {
            read_timeout: Duration::ZERO,
            ..LdapConnection::new(url, LdapBind::Anonymous)
        };
        assert!(instant.validate().is_err());
    }
}
