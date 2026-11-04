use std::fmt;

use serde::{Deserialize, Serialize};
use unicode_properties::{GeneralCategory, UnicodeGeneralCategory};
use url::Url;

use crate::assurance::AuthenticationLevel;
use crate::error::ValidationError;
use crate::validation::{Length, OutOfRange, Range, Rule};
use crate::vocabulary::separator::{DOMAIN_LABEL, EMAIL_DOMAIN, GROUP_PATH};
use crate::vocabulary::url_scheme;

/// Maximum lengths, in characters.
mod max_len {
    pub(super) const DNS_LABEL: usize = 63;
    pub(super) const DOMAIN: usize = 253;
    pub(super) const EMAIL: usize = 254;
    pub(super) const LOCALE: usize = 35;
    pub(super) const TENANT_NAME: usize = DNS_LABEL;
    pub(super) const REALM_NAME: usize = 64;
    pub(super) const CLIENT_ID: usize = 255;
    pub(super) const SCOPE_NAME: usize = 128;
    pub(super) const ALIAS: usize = 64;
    pub(super) const PROVIDER_ID: usize = 128;
    pub(super) const MODULE_HASH: usize = 43;
    pub(super) const ATTRIBUTE_NAME: usize = 64;
    pub(super) const ROLE_NAME: usize = 255;
    pub(super) const MAPPER_NAME: usize = 255;
    pub(super) const GROUP_NAME: usize = 255;
    pub(super) const USERNAME: usize = 255;
    pub(super) const MESSAGE_KEY: usize = 128;
    pub(super) const ACR_VALUE: usize = 255;
    pub(super) const POLICY_NAME: usize = 255;
    pub(super) const PERMISSION_NAME: usize = 255;
    pub(super) const RESOURCE_NAME: usize = 255;
    pub(super) const RESOURCE_SCOPE_NAME: usize = 255;
    pub(super) const RESOURCE_TYPE: usize = 255;
    pub(super) const RESOURCE_URI: usize = 2048;
    pub(super) const RESOURCE_INDICATOR: usize = 2048;
}

const HYPHEN: char = '-';
const NO_BREAK_SPACES: [char; 3] = ['\u{a0}', '\u{2007}', '\u{202f}'];
const IDENTIFIER_PUNCTUATION: [char; 3] = ['.', '_', HYPHEN];
const SCOPE_NAME_EXCLUDED: [char; 2] = ['"', '\\'];
const WEB_SCHEMES: [&str; 2] = [url_scheme::HTTP, url_scheme::HTTPS];
const ROOT_PATH: &str = "/";
const DOMAIN_LABEL_FIELD: &str = "domain label";

macro_rules! name_types {
    ($(
        $(#[$meta:meta])*
        $name:ident {
            field: $field:literal,
            normalize: $normalize:expr,
            validate: $validate:expr $(,)?
        }
    )*) => {$(
        $(#[$meta])*
        #[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, ::serde::Serialize, ::serde::Deserialize)]
        #[serde(try_from = "String", into = "String")]
        pub struct $name(String);

        impl $name {
            pub fn parse(raw: &str) -> Result<Self, $crate::error::ValidationError> {
                let normalize: fn(&str) -> String = $normalize;
                let validate: fn(&'static str, &str) -> Result<(), $crate::error::ValidationError> = $validate;
                let value = normalize(raw);
                validate($field, &value).map(|()| Self(value))
            }

            /// A name spelled out in the code, e.g. a built-in scope, taken as written; debug
            /// builds check that it parses to itself.
            #[must_use]
            pub fn from_builtin(name: &'static str) -> Self {
                debug_assert!(
                    Self::parse(name).is_ok_and(|parsed| parsed.0 == name),
                    "invalid built-in {}: {name}",
                    $field
                );
                Self(name.to_owned())
            }

            #[must_use]
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl ::std::str::FromStr for $name {
            type Err = $crate::error::ValidationError;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                Self::parse(s)
            }
        }

        impl TryFrom<String> for $name {
            type Error = $crate::error::ValidationError;

            fn try_from(value: String) -> Result<Self, Self::Error> {
                Self::parse(&value)
            }
        }

        impl TryFrom<&str> for $name {
            type Error = $crate::error::ValidationError;

            fn try_from(value: &str) -> Result<Self, Self::Error> {
                Self::parse(value)
            }
        }

        impl From<$name> for String {
            fn from(value: $name) -> Self {
                value.0
            }
        }

        impl AsRef<str> for $name {
            fn as_ref(&self) -> &str {
                &self.0
            }
        }

        impl ::std::borrow::Borrow<str> for $name {
            fn borrow(&self) -> &str {
                &self.0
            }
        }

        impl PartialEq<str> for $name {
            fn eq(&self, other: &str) -> bool {
                self.0 == other
            }
        }

        impl PartialEq<&str> for $name {
            fn eq(&self, other: &&str) -> bool {
                self.0 == *other
            }
        }

        impl ::std::fmt::Display for $name {
            fn fmt(&self, f: &mut ::std::fmt::Formatter<'_>) -> ::std::fmt::Result {
                f.write_str(&self.0)
            }
        }

        #[cfg(feature = "openapi")]
        impl schemars::JsonSchema for $name {
            fn schema_name() -> std::borrow::Cow<'static, str> {
                stringify!($name).into()
            }

            fn inline_schema() -> bool {
                true
            }

            fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
                schemars::json_schema!({ "type": "string", "description": $field })
            }
        }
    )*};
}

pub(crate) use name_types;

name_types! {
    /// RFC 1123 DNS label, lower-cased.
    TenantName {
        field: "tenant name",
        normalize: trimmed_lowercase,
        validate: |field, v| bounded(field, v, max_len::TENANT_NAME).and_then(|()| dns_label(field, v)),
    }

    RealmName {
        field: "realm name",
        normalize: trimmed,
        validate: |field, v| bounded(field, v, max_len::REALM_NAME).and_then(|()| identifier(field, v)),
    }

    ClientIdentifier {
        field: "client id",
        normalize: trimmed,
        validate: |field, v| {
            bounded(field, v, max_len::CLIENT_ID)
                .and_then(|()| only(field, v, "visible ASCII characters", |c| c.is_ascii_graphic()))
        },
    }

    ScopeName {
        field: "scope name",
        normalize: trimmed,
        validate: |field, v| {
            bounded(field, v, max_len::SCOPE_NAME).and_then(|()| scope_token(field, v))
        },
    }

    /// An authentication context class reference (`acr`), e.g. `gold` or
    /// `urn:mace:incommon:iap:silver`.
    AcrValue {
        field: "acr value",
        normalize: trimmed,
        validate: |field, v| bounded(field, v, max_len::ACR_VALUE).and_then(|()| scope_token(field, v)),
    }

    Alias {
        field: "alias",
        normalize: trimmed,
        validate: |field, v| bounded(field, v, max_len::ALIAS).and_then(|()| identifier(field, v)),
    }

    /// The SHA-256 of a WebAssembly component's bytes, base64url without padding.
    ModuleHash {
        field: "module hash",
        normalize: trimmed,
        validate: |field, v| bounded(field, v, max_len::MODULE_HASH).and_then(|()| identifier(field, v)),
    }

    ProviderId {
        field: "provider id",
        normalize: trimmed,
        validate: |field, v| bounded(field, v, max_len::PROVIDER_ID).and_then(|()| identifier(field, v)),
    }

    /// A user profile attribute name, e.g. `firstName`.
    AttributeName {
        field: "attribute name",
        normalize: trimmed,
        validate: |field, v| bounded(field, v, max_len::ATTRIBUTE_NAME).and_then(|()| identifier(field, v)),
    }

    /// The key of a localizable text, e.g. `access-denied`.
    MessageKey {
        field: "message key",
        normalize: trimmed,
        validate: |field, v| bounded(field, v, max_len::MESSAGE_KEY).and_then(|()| identifier(field, v)),
    }

    /// The name of an authorization policy, unique within its realm.
    PolicyName {
        field: "policy name",
        normalize: trimmed,
        validate: |field, v| bounded(field, v, max_len::POLICY_NAME).and_then(|()| shown(field, v)),
    }

    /// The name of an admin permission, unique within its realm.
    PermissionName {
        field: "permission name",
        normalize: trimmed,
        validate: |field, v| bounded(field, v, max_len::PERMISSION_NAME).and_then(|()| shown(field, v)),
    }

    /// The name of a resource, unique within its resource server.
    ResourceName {
        field: "resource name",
        normalize: trimmed,
        validate: |field, v| bounded(field, v, max_len::RESOURCE_NAME).and_then(|()| shown(field, v)),
    }

    /// The name of a kind of access to resources, unique within its resource server, e.g. `view`.
    ResourceScopeName {
        field: "resource scope name",
        normalize: trimmed,
        validate: |field, v| bounded(field, v, max_len::RESOURCE_SCOPE_NAME).and_then(|()| shown(field, v)),
    }

    /// What kind of thing a resource is, grouping resources for permissions, e.g.
    /// `urn:shop:resources:order`.
    ResourceType {
        field: "resource type",
        normalize: trimmed,
        validate: |field, v| bounded(field, v, max_len::RESOURCE_TYPE).and_then(|()| shown(field, v)),
    }

    /// Where a resource server serves a resource: a path, possibly with wildcards, or a URL.
    ResourceUri {
        field: "resource URI",
        normalize: trimmed,
        validate: |field, v| bounded(field, v, max_len::RESOURCE_URI).and_then(|()| shown(field, v)),
    }

    RoleName {
        field: "role name",
        normalize: trimmed,
        validate: |field, v| bounded(field, v, max_len::ROLE_NAME).and_then(|()| shown(field, v)),
    }

    /// The name of a protocol mapper, unique within its client or client scope.
    MapperName {
        field: "mapper name",
        normalize: trimmed,
        validate: |field, v| bounded(field, v, max_len::MAPPER_NAME).and_then(|()| shown(field, v)),
    }

    /// `/` is reserved as the path separator.
    GroupName {
        field: "group name",
        normalize: trimmed,
        validate: |field, v| {
            bounded(field, v, max_len::GROUP_NAME)
                .and_then(|()| shown(field, v))
                .and_then(|()| only(field, v, "characters other than '/'", |c| c != GROUP_PATH))
        },
    }

    /// Lower-cased.
    Username {
        field: "username",
        normalize: trimmed_lowercase,
        validate: |field, v| {
            bounded(field, v, max_len::USERNAME)
                .and_then(|()| only(field, v, "non-whitespace characters", |c| !c.is_whitespace()))
                .and_then(|()| shown(field, v))
        },
    }

    /// Lower-cased; only the `local@domain` shape is checked.
    Email {
        field: "email",
        normalize: trimmed_lowercase,
        validate: |field, v| {
            bounded(field, v, max_len::EMAIL)
                .and_then(|()| only(field, v, "non-whitespace characters", |c| !c.is_whitespace()))
                .and_then(|()| shown(field, v))
                .and_then(|()| {
                    v.split_once(EMAIL_DOMAIN)
                        .filter(|(local, domain)| {
                            !local.is_empty() && !domain.is_empty() && !domain.contains(EMAIL_DOMAIN)
                        })
                        .map(|_| ())
                        .ok_or_else(|| ValidationError::malformed(field, "expected local@domain"))
                })
        },
    }

    DomainName {
        field: "domain",
        normalize: |v| v.trim().trim_end_matches(DOMAIN_LABEL).to_lowercase(),
        validate: |field, v| {
            bounded(field, v, max_len::DOMAIN).and_then(|()| {
                v.split(DOMAIN_LABEL).try_for_each(|label| {
                    bounded(DOMAIN_LABEL_FIELD, label, max_len::DNS_LABEL)
                        .and_then(|()| dns_label(DOMAIN_LABEL_FIELD, label))
                })
            })
        },
    }

    /// An absolute URI without a fragment naming a protected resource (RFC 8707 section 2), e.g.
    /// `https://api.example.com/orders`; kept as written.
    ResourceIndicator {
        field: "resource indicator",
        normalize: trimmed,
        validate: |field, v| {
            bounded(field, v, max_len::RESOURCE_INDICATOR)
                .and_then(|()| only(field, v, "visible ASCII characters", |c| c.is_ascii_graphic()))
                .and_then(|()| absolute_without_fragment(field, v))
        },
    }

    Locale {
        field: "locale",
        normalize: trimmed,
        validate: |field, v| {
            bounded(field, v, max_len::LOCALE)
                .and_then(|()| only(field, v, "letters, digits and '-'", |c| c.is_ascii_alphanumeric() || c == HYPHEN))
                .and_then(|()| no_edge_hyphen(field, v))
        },
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct WebOrigin(String);

impl Email {
    /// The domain after the `@`, when it is a valid domain name.
    pub fn domain(&self) -> Option<DomainName> {
        self.as_str()
            .split_once(EMAIL_DOMAIN)
            .and_then(|(_, domain)| DomainName::parse(domain).ok())
    }
}

impl WebOrigin {
    pub fn parse(raw: &str) -> Result<Self, ValidationError> {
        const FIELD: &str = "web origin";
        let raw = raw.trim();
        shown(FIELD, raw)?;
        let url = Url::parse(raw).map_err(|e| ValidationError::malformed(FIELD, e.to_string()))?;
        Some(&url)
            .filter(|u| is_web(u))
            .filter(|u| u.host().is_some() && u.username().is_empty() && u.password().is_none())
            .filter(|u| u.path() == ROOT_PATH && u.query().is_none() && u.fragment().is_none())
            .map(|u| Self(u.origin().ascii_serialization()))
            .ok_or_else(|| ValidationError::malformed(FIELD, "expected scheme://host[:port]"))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn of(url: &Url) -> Option<Self> {
        is_web(url).then(|| Self(url.origin().ascii_serialization()))
    }
}

impl TryFrom<String> for WebOrigin {
    type Error = ValidationError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(&value)
    }
}

impl From<WebOrigin> for String {
    fn from(value: WebOrigin) -> Self {
        value.0
    }
}

impl fmt::Display for WebOrigin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

fn is_web(url: &Url) -> bool {
    WEB_SCHEMES.contains(&url.scheme())
}

pub(crate) fn trimmed(v: &str) -> String {
    v.trim().to_owned()
}

fn trimmed_lowercase(v: &str) -> String {
    v.trim().to_lowercase()
}

/// Names have at least one character.
const MIN_CHARS: usize = 1;

pub(crate) fn bounded(field: &'static str, v: &str, max: usize) -> Result<(), ValidationError> {
    Length::new(Range::between(MIN_CHARS, max))
        .check(v)
        .map_err(|broken| match broken {
            OutOfRange::Below(_) => ValidationError::empty(field),
            OutOfRange::Above(max) => ValidationError::too_long(field, max),
        })
}

fn only(
    field: &'static str,
    v: &str,
    allowed: &'static str,
    predicate: impl Fn(char) -> bool,
) -> Result<(), ValidationError> {
    v.chars()
        .all(predicate)
        .then_some(())
        .ok_or(ValidationError::characters(field, allowed))
}

/// A token of a space-delimited parameter such as `scope` (RFC 6749 `NQCHAR`).
fn scope_token(field: &'static str, v: &str) -> Result<(), ValidationError> {
    only(
        field,
        v,
        "visible ASCII characters except '\"' and '\\'",
        |c| c.is_ascii_graphic() && !SCOPE_NAME_EXCLUDED.contains(&c),
    )
}

/// The level written as a number, for levels no mapping names.
impl From<AuthenticationLevel> for AcrValue {
    fn from(level: AuthenticationLevel) -> Self {
        Self(level.to_string())
    }
}

pub(crate) fn identifier(field: &'static str, v: &str) -> Result<(), ValidationError> {
    only(field, v, "letters, digits, '.', '_' and '-'", |c| {
        c.is_ascii_alphanumeric() || IDENTIFIER_PUNCTUATION.contains(&c)
    })
}

fn dns_label(field: &'static str, v: &str) -> Result<(), ValidationError> {
    only(field, v, "a-z, 0-9 and '-'", |c| {
        c.is_ascii_lowercase() || c.is_ascii_digit() || c == HYPHEN
    })
    .and_then(|()| no_edge_hyphen(field, v))
}

fn printable(field: &'static str, v: &str) -> Result<(), ValidationError> {
    only(field, v, "printable characters", |c| !c.is_control())
}

/// Printable and [`visible`]: what is shown is all there is.
fn shown(field: &'static str, v: &str) -> Result<(), ValidationError> {
    printable(field, v).and_then(|()| visible(field, v))
}

/// No invisible formatting characters (Unicode `Cf`, e.g. zero-width spaces and direction
/// marks) and no no-break spaces, which make different names look alike.
fn visible(field: &'static str, v: &str) -> Result<(), ValidationError> {
    only(field, v, "visible characters and ordinary spaces", |c| {
        c.general_category() != GeneralCategory::Format && !NO_BREAK_SPACES.contains(&c)
    })
}

fn absolute_without_fragment(field: &'static str, v: &str) -> Result<(), ValidationError> {
    Url::parse(v)
        .ok()
        .filter(|url| url.fragment().is_none())
        .map(|_| ())
        .ok_or_else(|| {
            ValidationError::malformed(field, "expected an absolute URI without a fragment")
        })
}

fn no_edge_hyphen(field: &'static str, v: &str) -> Result<(), ValidationError> {
    (!v.starts_with(HYPHEN) && !v.ends_with(HYPHEN))
        .then_some(())
        .ok_or_else(|| ValidationError::malformed(field, "must not start or end with '-'"))
}

impl RoleName {
    /// The name of `realm`'s default roles, `default-roles-<realm, lower-cased>`: a role name
    /// for every realm name, which is an identifier of at most 64 characters.
    #[must_use]
    pub fn default_roles_of(realm: &RealmName) -> Self {
        let name = [
            crate::vocabulary::role::DEFAULT_ROLES_PREFIX,
            &realm.as_str().to_lowercase(),
        ]
        .concat();
        debug_assert!(
            Self::parse(&name).is_ok_and(|parsed| parsed.0 == name),
            "invalid default roles name: {name}"
        );
        Self(name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tenant_names_are_dns_labels() {
        assert_eq!(TenantName::parse(" Acme ").unwrap(), "acme");
        for bad in ["", "acme_corp", "-acme", "acme-", "a.b", &"a".repeat(64)] {
            assert!(TenantName::parse(bad).is_err(), "{bad:?} accepted");
        }
    }

    #[test]
    fn usernames_and_emails_are_normalized() {
        assert_eq!(Username::parse("  John.Doe ").unwrap(), "john.doe");
        assert_eq!(
            Email::parse("John@Example.COM").unwrap(),
            "john@example.com"
        );
        assert!(Username::parse("john doe").is_err());
        assert!(Email::parse("john@").is_err());
        assert!(Email::parse("a@b@c").is_err());
    }

    #[test]
    fn group_names_are_visible() {
        assert!(GroupName::parse("Sales Team").is_ok());
        assert!(GroupName::parse("Zespół Sprzedaży").is_ok());
        for lookalike in [
            "admins\u{200b}",
            "ad\u{200d}mins",
            "\u{202e}snimda",
            "sales\u{a0}team",
            "sales\u{202f}team",
            "\u{feff}admins",
        ] {
            assert!(
                GroupName::parse(lookalike).is_err(),
                "{lookalike:?} accepted"
            );
        }
    }

    #[test]
    fn names_reject_reserved_characters() {
        assert!(RealmName::parse("my realm").is_err());
        assert!(GroupName::parse("a/b").is_err());
        assert!(ScopeName::parse("open id").is_err());
        assert!(Alias::parse("browser-flow_v2").is_ok());
        assert!(MessageKey::parse("deny.admins_v2").is_ok());
        assert!(MessageKey::parse("access denied").is_err());
        assert!(DomainName::parse("Example.COM.").is_ok_and(|d| d == "example.com"));
        assert!(DomainName::parse("exa_mple.com").is_err());
    }

    #[test]
    fn web_origins_are_canonical() {
        assert_eq!(
            WebOrigin::parse("https://App.example.com:443/")
                .unwrap()
                .as_str(),
            "https://app.example.com"
        );
        assert!(WebOrigin::parse("https://app.example.com/path").is_err());
        assert!(WebOrigin::parse("ftp://example.com").is_err());
    }

    #[test]
    fn resource_indicators_are_absolute_uris_without_fragments() {
        const RESOURCES: [&str; 3] = [
            "https://api.example.com/orders?region=eu",
            "urn:example:orders",
            "https://API.example.com",
        ];
        for resource in RESOURCES {
            assert_eq!(ResourceIndicator::parse(resource).unwrap(), resource);
        }
        for bad in [
            "",
            "/orders",
            "api.example.com",
            "https://api.example.com/#",
            "https://api.example.com/a b",
            "https://api.example.com/zam\u{f3}wienia",
        ] {
            assert!(ResourceIndicator::parse(bad).is_err(), "{bad:?} accepted");
        }
    }

    #[test]
    fn deserialization_validates() {
        assert_eq!(
            serde_json::from_str::<Username>("\"ADMIN\"").unwrap(),
            "admin"
        );
        assert!(serde_json::from_str::<Username>("\"\"").is_err());
    }

    #[test]
    fn errors_name_the_field() {
        let err = RealmName::parse("").unwrap_err();
        assert_eq!(err.field(), "realm name");
        assert_eq!(err.to_string(), "realm name must not be empty");
    }
}
