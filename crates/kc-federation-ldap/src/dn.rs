//! Reading values out of distinguished names and writing them in (RFC 4514).

use kc_model::escaped;

use crate::vocabulary::HEX_RADIX;
use crate::vocabulary::dn::{
    ESCAPE, LEADING_HASH, RDN_SEPARATOR, RESERVED, SPACE, TYPE_VALUE_SEPARATOR, VALUE_SEPARATOR,
};

/// The relative names of the distinguished name `value`, first to last, as written. None when
/// `value` ends in an escape.
pub(crate) fn relative_names(value: &str) -> Option<Vec<&str>> {
    escaped::split(value, ESCAPE, &[RDN_SEPARATOR])
}

/// The value of `attribute` in the relative name `relative`, unescaped. None when it has no
/// such attribute.
pub(crate) fn value_in(relative: &str, attribute: &str) -> Option<String> {
    escaped::split(relative, ESCAPE, &[VALUE_SEPARATOR])?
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

/// Where [`unescaped`] is in an escape.
#[derive(Clone, Copy)]
enum Pending {
    Nothing,
    Escape,
    /// After the first of two hex digits.
    HexDigit(char),
}

/// `value` with its escapes resolved: `\` before a character stands for that character, `\`
/// before two hex digits for that byte.
pub(crate) fn unescaped(value: &str) -> String {
    let (bytes, pending) =
        value
            .chars()
            .fold((Vec::new(), Pending::Nothing), |(mut bytes, pending), c| {
                let next = match (pending, c) {
                    (Pending::Nothing, ESCAPE) => Pending::Escape,
                    (Pending::Escape, c) if c.is_ascii_hexdigit() => Pending::HexDigit(c),
                    (Pending::HexDigit(high), low) => {
                        match hex_byte(high, low) {
                            Some(byte) => bytes.push(byte),
                            None => [high, low].iter().for_each(|c| push_char(&mut bytes, *c)),
                        }
                        Pending::Nothing
                    }
                    (_, c) => {
                        push_char(&mut bytes, c);
                        Pending::Nothing
                    }
                };
                (bytes, next)
            });
    let bytes = match pending {
        Pending::HexDigit(high) => {
            let mut bytes = bytes;
            push_char(&mut bytes, high);
            bytes
        }
        Pending::Nothing | Pending::Escape => bytes,
    };
    String::from_utf8_lossy(&bytes).into_owned()
}

fn hex_byte(high: char, low: char) -> Option<u8> {
    let digit = |c: char| c.to_digit(HEX_RADIX);
    let value = digit(high)?
        .checked_mul(HEX_RADIX)?
        .checked_add(digit(low)?)?;
    u8::try_from(value).ok()
}

fn push_char(bytes: &mut Vec<u8>, c: char) {
    bytes.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn group_names_come_from_the_first_relative_name() {
        let name = |value: &str| {
            relative_names(value)?
                .first()
                .and_then(|first| value_in(first, "cn"))
        };
        assert_eq!(
            name("CN=APP_Admin_GS,OU=Groups,DC=example,DC=org").as_deref(),
            Some("APP_Admin_GS")
        );
        assert_eq!(
            name(r"cn=Doe\, Jane,ou=people").as_deref(),
            Some("Doe, Jane")
        );
        assert_eq!(name(r"cn=caf\C3\A9,ou=x").as_deref(), Some("café"));
        assert_eq!(name(r"cn=a\Gb,ou=x").as_deref(), Some("aGb"));
        assert_eq!(name(r"cn=a\4x,ou=x").as_deref(), Some("a4x"));
        assert_eq!(name(r"cn=a\4").as_deref(), Some("a4"));
        assert_eq!(name("ou=x+cn=multi,dc=org").as_deref(), Some("multi"));
        assert_eq!(name("ou=Groups,dc=example").as_deref(), None);
        assert_eq!(name("plain-name").as_deref(), None);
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
            value_in(&format!("cn={}", escaped_value("Doe, Jane")), "cn").as_deref(),
            Some("Doe, Jane")
        );
    }
}
