use std::borrow::Borrow;
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use url::Url;

use crate::error::ValidationError;

macro_rules! name_types {
    ($(
        $(#[$meta:meta])*
        $name:ident { normalize: $normalize:expr, validate: $validate:expr $(,)? }
    )*) => {$(
        $(#[$meta])*
        #[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
        #[serde(try_from = "String", into = "String")]
        pub struct $name(String);

        impl $name {
            pub fn parse(raw: &str) -> Result<Self, ValidationError> {
                let normalize: fn(&str) -> String = $normalize;
                let validate: fn(&str) -> Result<(), ValidationError> = $validate;
                let value = normalize(raw);
                validate(&value).map(|()| Self(value))
            }

            #[must_use]
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl FromStr for $name {
            type Err = ValidationError;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                Self::parse(s)
            }
        }

        impl TryFrom<String> for $name {
            type Error = ValidationError;

            fn try_from(value: String) -> Result<Self, Self::Error> {
                Self::parse(&value)
            }
        }

        impl TryFrom<&str> for $name {
            type Error = ValidationError;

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

        impl Borrow<str> for $name {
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

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }
    )*};
}

name_types! {
    /// RFC 1123 DNS label, lower-cased.
    TenantName {
        normalize: trimmed_lowercase,
        validate: |v| {
            bounded("tenant name", v, 63)
                .and_then(|()| only("tenant name", v, "a-z, 0-9 and '-'", |c| {
                    c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-'
                }))
                .and_then(|()| no_edge_hyphen("tenant name", v))
        },
    }

    RealmName {
        normalize: trimmed,
        validate: |v| bounded("realm name", v, 64).and_then(|()| identifier("realm name", v)),
    }

    ClientIdentifier {
        normalize: trimmed,
        validate: |v| {
            bounded("client id", v, 255)
                .and_then(|()| only("client id", v, "visible ASCII characters", |c| c.is_ascii_graphic()))
        },
    }

    ScopeName {
        normalize: trimmed,
        validate: |v| {
            bounded("scope name", v, 128).and_then(|()| {
                only("scope name", v, "visible ASCII characters except '\"' and '\\'", |c| {
                    c.is_ascii_graphic() && c != '"' && c != '\\'
                })
            })
        },
    }

    Alias {
        normalize: trimmed,
        validate: |v| bounded("alias", v, 64).and_then(|()| identifier("alias", v)),
    }

    ProviderId {
        normalize: trimmed,
        validate: |v| bounded("provider id", v, 128).and_then(|()| identifier("provider id", v)),
    }

    /// A user profile attribute name, e.g. `firstName`.
    AttributeName {
        normalize: trimmed,
        validate: |v| bounded("attribute name", v, 64).and_then(|()| identifier("attribute name", v)),
    }

    RoleName {
        normalize: trimmed,
        validate: |v| bounded("role name", v, 255).and_then(|()| printable("role name", v)),
    }

    /// `/` is reserved as the path separator.
    GroupName {
        normalize: trimmed,
        validate: |v| {
            bounded("group name", v, 255)
                .and_then(|()| printable("group name", v))
                .and_then(|()| only("group name", v, "characters other than '/'", |c| c != '/'))
        },
    }

    /// Lower-cased.
    Username {
        normalize: trimmed_lowercase,
        validate: |v| {
            bounded("username", v, 255)
                .and_then(|()| only("username", v, "non-whitespace characters", |c| !c.is_whitespace()))
                .and_then(|()| printable("username", v))
        },
    }

    /// Lower-cased; only the `local@domain` shape is checked.
    Email {
        normalize: trimmed_lowercase,
        validate: |v| {
            bounded("email", v, 254)
                .and_then(|()| only("email", v, "non-whitespace characters", |c| !c.is_whitespace()))
                .and_then(|()| {
                    v.split_once('@')
                        .filter(|(local, domain)| !local.is_empty() && !domain.is_empty() && !domain.contains('@'))
                        .map(|_| ())
                        .ok_or_else(|| ValidationError::malformed("email", "expected local@domain"))
                })
        },
    }

    DomainName {
        normalize: |v| v.trim().trim_end_matches('.').to_lowercase(),
        validate: |v| {
            bounded("domain", v, 253).and_then(|()| {
                v.split('.').try_for_each(|label| {
                    bounded("domain label", label, 63)
                        .and_then(|()| only("domain label", label, "a-z, 0-9 and '-'", |c| {
                            c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-'
                        }))
                        .and_then(|()| no_edge_hyphen("domain label", label))
                })
            })
        },
    }

    Locale {
        normalize: trimmed,
        validate: |v| {
            bounded("locale", v, 35)
                .and_then(|()| only("locale", v, "letters, digits and '-'", |c| c.is_ascii_alphanumeric() || c == '-'))
                .and_then(|()| no_edge_hyphen("locale", v))
        },
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct WebOrigin(String);

impl WebOrigin {
    pub fn parse(raw: &str) -> Result<Self, ValidationError> {
        const FIELD: &str = "web origin";
        let url =
            Url::parse(raw.trim()).map_err(|e| ValidationError::malformed(FIELD, e.to_string()))?;
        Some(&url)
            .filter(|u| matches!(u.scheme(), "http" | "https"))
            .filter(|u| u.host().is_some() && u.username().is_empty() && u.password().is_none())
            .filter(|u| u.path() == "/" && u.query().is_none() && u.fragment().is_none())
            .map(|u| Self(u.origin().ascii_serialization()))
            .ok_or_else(|| ValidationError::malformed(FIELD, "expected scheme://host[:port]"))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn of(url: &Url) -> Option<Self> {
        matches!(url.scheme(), "http" | "https").then(|| Self(url.origin().ascii_serialization()))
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

fn trimmed(v: &str) -> String {
    v.trim().to_owned()
}

fn trimmed_lowercase(v: &str) -> String {
    v.trim().to_lowercase()
}

fn bounded(field: &'static str, v: &str, max: usize) -> Result<(), ValidationError> {
    match v.chars().count() {
        0 => Err(ValidationError::empty(field)),
        n if n > max => Err(ValidationError::too_long(field, max)),
        _ => Ok(()),
    }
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

fn identifier(field: &'static str, v: &str) -> Result<(), ValidationError> {
    only(field, v, "letters, digits, '.', '_' and '-'", |c| {
        c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-')
    })
}

fn printable(field: &'static str, v: &str) -> Result<(), ValidationError> {
    only(field, v, "printable characters", |c| !c.is_control())
}

fn no_edge_hyphen(field: &'static str, v: &str) -> Result<(), ValidationError> {
    (!v.starts_with('-') && !v.ends_with('-'))
        .then_some(())
        .ok_or_else(|| ValidationError::malformed(field, "must not start or end with '-'"))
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
    fn names_reject_reserved_characters() {
        assert!(RealmName::parse("my realm").is_err());
        assert!(GroupName::parse("a/b").is_err());
        assert!(ScopeName::parse("open id").is_err());
        assert!(Alias::parse("browser-flow_v2").is_ok());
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
