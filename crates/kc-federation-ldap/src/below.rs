//! Whether a distinguished name lies below another.

use kc_model::{LdapDn, LdapScope, escaped};

use crate::dn::{relative_names, unescaped, value_in};
use crate::vocabulary::dn::{ESCAPE, SPACE, TYPE_VALUE_SEPARATOR, VALUE_SEPARATOR};

/// The levels a one-level scope lets an entry lie below its base.
const ONE_LEVEL: usize = 1;

/// A relative name as it compares: its types and values without case, escapes resolved,
/// spaces around and runs of spaces inside values aside, the values of a multi-valued name
/// in any order. None when it is no relative name.
fn comparable(relative: &str) -> Option<Vec<(String, String)>> {
    let mut pairs = escaped::split(relative, ESCAPE, &[VALUE_SEPARATOR])?
        .into_iter()
        .map(|pair| {
            pair.split_once(TYPE_VALUE_SEPARATOR).map(|(name, value)| {
                let value = unescaped(value.trim())
                    .split_whitespace()
                    .collect::<Vec<_>>()
                    .join(&SPACE.to_string());
                (name.trim().to_lowercase(), value.to_lowercase())
            })
        })
        .collect::<Option<Vec<_>>>()?;
    pairs.sort();
    Some(pairs)
}

/// The value of `name_attribute` in the first relative name of the distinguished name
/// `value`, when the entry lies below `base` within `scope`: its other relative names are
/// those of `base`, after any number of levels (`Subtree`) or none (`OneLevel`). None for
/// every other value, one that is no distinguished name included.
pub(crate) fn name_below(
    value: &str,
    name_attribute: &str,
    base: &LdapDn,
    scope: LdapScope,
) -> Option<String> {
    let names = relative_names(value)?;
    let base = relative_names(base.as_str())?;
    let levels = names
        .len()
        .checked_sub(base.len())
        .filter(|levels| match scope {
            LdapScope::OneLevel => *levels == ONE_LEVEL,
            LdapScope::Subtree => *levels >= ONE_LEVEL,
        })?;
    let (own, parents) = names.split_at_checked(levels)?;
    let below = parents.iter().zip(&base).all(|(parent, level)| {
        comparable(parent).is_some_and(|parent| Some(parent) == comparable(level))
    });
    own.first()
        .filter(|_| below)
        .and_then(|first| value_in(first, name_attribute))
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: &str = "OU=Groups,DC=example,DC=org";

    fn name(value: &str, scope: LdapScope) -> Option<String> {
        name_below(value, "cn", &LdapDn::parse(BASE).unwrap(), scope)
    }

    #[test]
    fn groups_are_named_only_below_the_base() {
        let below = |value: &str| name(value, LdapScope::Subtree);
        assert_eq!(
            below("CN=APP_Admin_GS,OU=Groups,DC=example,DC=org").as_deref(),
            Some("APP_Admin_GS")
        );
        assert_eq!(
            below("cn=APP_Admin_GS, ou=groups ,dc=EXAMPLE,dc=org").as_deref(),
            Some("APP_Admin_GS"),
            "case and spaces aside"
        );
        assert_eq!(
            below(r"cn=Doe\, Jane,ou=Groups,dc=example,dc=org").as_deref(),
            Some("Doe, Jane"),
            "an escaped comma separates no relative names"
        );
        assert_eq!(
            below(r"cn=x,ou=\47roups,dc=example,dc=org").as_deref(),
            Some("x"),
            "escapes resolve before names compare"
        );
        for elsewhere in [
            "CN=APP_Admin_GS,OU=Sandbox,DC=example,DC=org",
            "CN=APP_Admin_GS,DC=example,DC=org",
            "CN=APP_Admin_GS,OU=Groups,DC=example,DC=com",
            "CN=APP_Admin_GS,OU=Groups,DC=other,DC=example,DC=org",
            r"CN=APP_Admin_GS\,OU=Groups,DC=example,DC=org",
            "OU=Groups,DC=example,DC=org",
            "CN=APP_Admin_GS",
            "APP_Admin_GS",
            "",
        ] {
            assert_eq!(below(elsewhere), None, "{elsewhere}");
        }
        assert_eq!(
            below("ou=Teams,ou=Groups,dc=example,dc=org"),
            None,
            "a first relative name without the name attribute"
        );
    }

    #[test]
    fn one_level_keeps_to_the_bases_children() {
        let nested = "CN=APP_Admin_GS,OU=Nested,OU=Groups,DC=example,DC=org";
        assert_eq!(
            name(nested, LdapScope::Subtree).as_deref(),
            Some("APP_Admin_GS")
        );
        assert_eq!(name(nested, LdapScope::OneLevel), None);
        assert_eq!(
            name(
                "CN=APP_Admin_GS,OU=Groups,DC=example,DC=org",
                LdapScope::OneLevel
            )
            .as_deref(),
            Some("APP_Admin_GS")
        );
    }

    #[test]
    fn multi_valued_relative_names_compare_in_any_order() {
        let base = LdapDn::parse("ou=Groups+l=Krakow,dc=example").unwrap();
        assert_eq!(
            name_below(
                "cn=a,L=krakow+OU=groups,dc=example",
                "cn",
                &base,
                LdapScope::Subtree
            )
            .as_deref(),
            Some("a")
        );
    }
}
