use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::LazyLock;

use chrono::NaiveDate;
use kc_model::vocabulary::url_scheme;
use kc_model::{Length, Range, Rule};
use regex::Regex;
use url::Url;

use super::text::{matches, reject_if};
use crate::user_profile::error::FieldErrorKind;
use crate::user_profile::vocabulary::{character, format, limit, pattern};

const URI_SCHEMES: [&str; 2] = [url_scheme::HTTP, url_scheme::HTTPS];

/// `None` only if the pattern does not compile, which the tests rule out; nothing matches it.
static EMAIL_LOCAL_PART: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(pattern::EMAIL_LOCAL_PART).ok());
static EMAIL_DOMAIN: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(pattern::EMAIL_DOMAIN).ok());

/// RFC 5322 addresses with a host name or an IP address literal as domain.
pub(super) struct EmailRule;

impl Rule<str> for EmailRule {
    type Broken = FieldErrorKind;

    fn check(&self, value: &str) -> Result<(), FieldErrorKind> {
        reject_if(!is_email(value), FieldErrorKind::Email)
    }
}

fn is_email(value: &str) -> bool {
    value
        .rsplit_once(character::EMAIL_DOMAIN)
        .is_some_and(|(local, domain)| is_local_part(local) && is_domain(domain))
}

fn is_local_part(local: &str) -> bool {
    Length::new(Range::at_most(limit::EMAIL_LOCAL_PART)).keeps(local)
        && matches(&EMAIL_LOCAL_PART, local)
}

fn is_domain(domain: &str) -> bool {
    Length::new(Range::at_most(limit::EMAIL_DOMAIN)).keeps(domain)
        && (matches(&EMAIL_DOMAIN, domain) || is_address_literal(domain))
}

fn is_address_literal(domain: &str) -> bool {
    domain
        .strip_prefix(character::ADDRESS_LITERAL_START)
        .and_then(|literal| literal.strip_suffix(character::ADDRESS_LITERAL_END))
        .is_some_and(|literal| {
            literal.parse::<Ipv4Addr>().is_ok()
                || literal
                    .split_at_checked(character::IPV6_LITERAL_PREFIX.len())
                    .filter(|(prefix, _)| {
                        prefix.eq_ignore_ascii_case(character::IPV6_LITERAL_PREFIX)
                    })
                    .is_some_and(|(_, address)| address.parse::<Ipv6Addr>().is_ok())
        })
}

/// Absolute `http` or `https` URLs.
pub(super) struct UriRule;

impl Rule<str> for UriRule {
    type Broken = FieldErrorKind;

    fn check(&self, value: &str) -> Result<(), FieldErrorKind> {
        value
            .chars()
            .all(|c| !c.is_whitespace() && !c.is_control())
            .then(|| Url::parse(value).ok())
            .flatten()
            .ok_or(FieldErrorKind::Uri)
            .and_then(|url| {
                reject_if(
                    !URI_SCHEMES.contains(&url.scheme()),
                    FieldErrorKind::UriScheme,
                )
            })
    }
}

/// ISO 8601 calendar dates in their canonical `YYYY-MM-DD` form.
pub(super) struct LocalDateRule;

impl Rule<str> for LocalDateRule {
    type Broken = FieldErrorKind;

    fn check(&self, value: &str) -> Result<(), FieldErrorKind> {
        reject_if(
            !NaiveDate::parse_from_str(value, format::LOCAL_DATE)
                .is_ok_and(|date| date.format(format::LOCAL_DATE).to_string() == value),
            FieldErrorKind::Date,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_email_patterns_compile() {
        assert!(EMAIL_LOCAL_PART.is_some() && EMAIL_DOMAIN.is_some());
    }

    #[test]
    fn emails_follow_rfc_5322() {
        for good in [
            "jane@example.com",
            "jane.doe+tag@sub.example.co.uk",
            "j@x",
            "o'neil@example.com",
            "\"jane doe\"@example.com",
            "jane@[192.168.0.1]",
            "jane@[IPv6:2001:db8::1]",
            "zażółć@gęślą.pl",
            &format!("{}@example.com", "a".repeat(64)),
        ] {
            assert_eq!(EmailRule.check(good), Ok(()), "{good:?} rejected");
        }
        for bad in [
            "jane",
            "jane@",
            "@example.com",
            "jane..doe@example.com",
            ".jane@example.com",
            "jane.@example.com",
            "jane doe@example.com",
            "jane@exa mple.com",
            "jane@example.com.",
            "jane@-example.com",
            "jane@example-.com",
            "jane@[300.1.1.1]",
            "jane@[IPv6:zz::1]",
            &format!("{}@example.com", "a".repeat(65)),
            &format!("jane@{}.com", "a".repeat(252)),
        ] {
            assert_eq!(
                EmailRule.check(bad),
                Err(FieldErrorKind::Email),
                "{bad:?} accepted"
            );
        }
    }

    #[test]
    fn uris_are_absolute_web_urls() {
        for good in [
            "https://example.com",
            "http://example.com:8080/path?q=1#top",
            "https://[::1]/",
        ] {
            assert_eq!(UriRule.check(good), Ok(()), "{good:?} rejected");
        }
        for bad in [
            "example.com",
            "/relative",
            "https://exa mple.com",
            "http://",
            "a\u{7}",
        ] {
            assert_eq!(
                UriRule.check(bad),
                Err(FieldErrorKind::Uri),
                "{bad:?} accepted"
            );
        }
        for scheme in [
            "ftp://example.com",
            "mailto:jane@example.com",
            "javascript:alert(1)",
        ] {
            assert_eq!(UriRule.check(scheme), Err(FieldErrorKind::UriScheme));
        }
    }

    #[test]
    fn dates_are_canonical_iso_dates() {
        for good in ["2024-02-29", "1999-12-31", "0001-01-01"] {
            assert_eq!(LocalDateRule.check(good), Ok(()), "{good:?} rejected");
        }
        for bad in [
            "2023-02-29",
            "2024-13-01",
            "2024-1-5",
            "24-01-05",
            "2024/01/05",
            "05.01.2024",
            "2024-01-05T00:00",
            " 2024-01-05",
        ] {
            assert_eq!(
                LocalDateRule.check(bad),
                Err(FieldErrorKind::Date),
                "{bad:?} accepted"
            );
        }
    }
}
