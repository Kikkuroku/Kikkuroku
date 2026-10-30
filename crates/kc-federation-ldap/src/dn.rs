//! Reading values out of distinguished names and writing them in (RFC 4514).

use crate::vocabulary::HEX_RADIX;
use crate::vocabulary::dn::{
    ESCAPE, HEX_ESCAPE_DIGITS, LEADING_HASH, RDN_SEPARATOR, RESERVED, SPACE, TYPE_VALUE_SEPARATOR,
    VALUE_SEPARATOR,
};

/// The value of `attribute` in the first relative name of the distinguished name `value`,
/// unescaped; `value` itself when it is no distinguished name. None when the first relative
/// name has no such attribute.
pub(crate) fn first_value_of(value: &str, attribute: &str) -> Option<String> {
    if !value.contains(TYPE_VALUE_SEPARATOR) {
        return Some(value.to_owned());
    }
    let first = unescaped_parts(value, RDN_SEPARATOR).into_iter().next()?;
    unescaped_parts(&first, VALUE_SEPARATOR)
        .into_iter()
        .find_map(|pair| {
            pair.split_once(TYPE_VALUE_SEPARATOR)
                .filter(|(name, _)| name.trim().eq_ignore_ascii_case(attribute))
                .map(|(_, value)| unescaped(value.trim()))
        })
}

/// `value` as an attribute value of a relative name (RFC 4514 section 2.4): `\` before the
/// characters it reserves, and before a leading `#` or space and a trailing space.
pub(crate) fn escaped_value(value: &str) -> String {
    let last = value.chars().count().saturating_sub(1);
    value
        .chars()
        .enumerate()
        .flat_map(|(index, c)| {
            let escape = RESERVED.contains(&c)
                || (index == 0 && (c == LEADING_HASH || c == SPACE))
                || (index == last && c == SPACE);
            escape.then_some(ESCAPE).into_iter().chain([c])
        })
        .collect()
}

/// `raw` split at the `separator`s no `\` escapes, the escapes kept.
fn unescaped_parts(raw: &str, separator: char) -> Vec<String> {
    let (parts, current, _) = raw.chars().fold(
        (Vec::new(), String::new(), false),
        |(parts, current, escaped), c| match (escaped, c) {
            (false, ESCAPE) => (parts, current + &c.to_string(), true),
            (false, c) if c == separator => (
                parts.into_iter().chain([current]).collect(),
                String::new(),
                false,
            ),
            (_, c) => (parts, current + &c.to_string(), false),
        },
    );
    parts.into_iter().chain([current]).collect()
}

/// `value` with its escapes resolved: `\` before a character stands for that character, `\`
/// before two hex digits for that byte.
fn unescaped(value: &str) -> String {
    let chars: Vec<char> = value.chars().collect();
    let (bytes, _) = (0..chars.len()).fold((Vec::new(), 0), |(bytes, skip), index| {
        if skip > 0 {
            return (bytes, skip - 1);
        }
        match chars[index] {
            ESCAPE => {
                let hex: String = chars
                    .get(index + 1..index + 1 + HEX_ESCAPE_DIGITS)
                    .map(|digits| digits.iter().collect())
                    .unwrap_or_default();
                match u8::from_str_radix(&hex, HEX_RADIX) {
                    Ok(byte) if hex.len() == HEX_ESCAPE_DIGITS => {
                        ([bytes, vec![byte]].concat(), HEX_ESCAPE_DIGITS)
                    }
                    _ => match chars.get(index + 1) {
                        Some(next) => ([bytes, encoded(*next)].concat(), 1),
                        None => (bytes, 0),
                    },
                }
            }
            c => ([bytes, encoded(c)].concat(), 0),
        }
    });
    String::from_utf8_lossy(&bytes).into_owned()
}

fn encoded(c: char) -> Vec<u8> {
    c.to_string().into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn group_names_come_from_the_first_relative_name() {
        let name = |value: &str| first_value_of(value, "cn");
        assert_eq!(
            name("CN=APP_Admin_GS,OU=Groups,DC=example,DC=org").as_deref(),
            Some("APP_Admin_GS")
        );
        assert_eq!(
            name(r"cn=Doe\, Jane,ou=people").as_deref(),
            Some("Doe, Jane")
        );
        assert_eq!(name(r"cn=caf\C3\A9,ou=x").as_deref(), Some("café"));
        assert_eq!(name("ou=x+cn=multi,dc=org").as_deref(), Some("multi"));
        assert_eq!(name("ou=Groups,dc=example").as_deref(), None);
        assert_eq!(name("plain-name").as_deref(), Some("plain-name"));
    }

    #[test]
    fn values_are_escaped_for_relative_names() {
        assert_eq!(escaped_value("Doe, Jane"), r"Doe\, Jane");
        assert_eq!(
            escaped_value(r#"a+b"c\d<e>f;g=h"#),
            r#"a\+b\"c\\d\<e\>f\;g\=h"#
        );
        assert_eq!(escaped_value("#1 "), r"\#1\ ");
        assert_eq!(
            first_value_of(&format!("cn={}", escaped_value("Doe, Jane")), "cn").as_deref(),
            Some("Doe, Jane")
        );
    }
}
