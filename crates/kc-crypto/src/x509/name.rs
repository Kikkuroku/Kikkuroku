use std::collections::BTreeSet;
use std::fmt::{self, Write};
use std::str::FromStr;

use data_encoding::{HEXLOWER, HEXLOWER_PERMISSIVE};
use x509_parser::asn1_rs::ToDer;
use x509_parser::x509::{AttributeTypeAndValue, X509Name};

use crate::vocabulary::dn::{
    ALIASES, ATTRIBUTE_SEPARATOR, COMMON_NAME, EMAIL_ADDRESS, ENCODED_VALUE, ESCAPE, ESCAPED_NULL,
    KEYWORDS, LEADING_SPECIAL, NULL, OID_SEPARATOR, RDN_SEPARATOR, SPACE, SPECIAL, TYPE_SEPARATOR,
};
use crate::x509::error::{X509Error, X509Result};

/// A distinguished name (RFC 5280 section 4.1.2.4), written and parsed as an RFC 4514 string.
/// Two names are equal when their relative names hold the same attribute types and values in
/// the same order; the attributes of a multi-valued relative name form a set. Values compare
/// exactly, case included.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DistinguishedName {
    /// In encoding order, the most general first.
    rdns: Vec<RelativeName>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct RelativeName(BTreeSet<Attribute>);

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
struct Attribute {
    /// Dotted decimal.
    oid: String,
    value: Value,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
enum Value {
    Text(String),
    /// The DER of a value that is not a string, written as `#` and its hex.
    Encoded(Vec<u8>),
}

#[derive(Debug, Clone, Copy)]
enum Pending {
    Nothing,
    Escape,
    HexDigit(char),
}

impl DistinguishedName {
    pub(crate) fn from_x509(name: &X509Name<'_>) -> X509Result<Self> {
        name.iter_rdn()
            .map(|rdn| {
                rdn.iter()
                    .map(Attribute::from_x509)
                    .collect::<X509Result<BTreeSet<_>>>()
                    .map(RelativeName)
            })
            .collect::<X509Result<Vec<_>>>()
            .map(|rdns| Self { rdns })
    }

    /// The value of the most specific `CN` attribute.
    pub fn common_name(&self) -> Option<&str> {
        self.text_of(COMMON_NAME)
    }

    /// The value of the most specific `emailAddress` attribute (PKCS #9).
    pub fn email_address(&self) -> Option<&str> {
        self.text_of(EMAIL_ADDRESS)
    }

    fn text_of(&self, oid: &str) -> Option<&str> {
        self.rdns
            .iter()
            .rev()
            .flat_map(|rdn| &rdn.0)
            .find(|attribute| attribute.oid == oid)
            .and_then(|attribute| match &attribute.value {
                Value::Text(text) => Some(text.as_str()),
                Value::Encoded(_) => None,
            })
    }
}

impl Attribute {
    fn from_x509(attribute: &AttributeTypeAndValue<'_>) -> X509Result<Self> {
        let value = match attribute.as_str() {
            Ok(text) => Value::Text(text.to_owned()),
            Err(_) => attribute
                .attr_value()
                .to_der_vec()
                .map(Value::Encoded)
                .map_err(|_| X509Error::malformed())?,
        };
        Ok(Self {
            oid: attribute.attr_type().to_id_string(),
            value,
        })
    }
}

/// The RFC 4514 string: the most specific relative name first, known attribute types by
/// keyword, others as dotted OIDs.
impl fmt::Display for DistinguishedName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.rdns
            .iter()
            .rev()
            .enumerate()
            .try_for_each(|(index, rdn)| {
                if index > 0 {
                    f.write_char(RDN_SEPARATOR)?;
                }
                write!(f, "{rdn}")
            })
    }
}

impl fmt::Display for RelativeName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0
            .iter()
            .enumerate()
            .try_for_each(|(index, attribute)| {
                if index > 0 {
                    f.write_char(ATTRIBUTE_SEPARATOR)?;
                }
                write!(f, "{attribute}")
            })
    }
}

impl fmt::Display for Attribute {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let keyword = KEYWORDS
            .iter()
            .find(|(_, oid)| *oid == self.oid)
            .map_or(self.oid.as_str(), |(keyword, _)| keyword);
        write!(f, "{keyword}{TYPE_SEPARATOR}")?;
        match &self.value {
            Value::Text(text) => f.write_str(&escape(text)),
            Value::Encoded(der) => write!(f, "{ENCODED_VALUE}{}", HEXLOWER.encode(der)),
        }
    }
}

fn escape(text: &str) -> String {
    let last = text.chars().count().saturating_sub(1);
    text.chars()
        .enumerate()
        .map(|(index, c)| {
            let escaped = SPECIAL.contains(&c)
                || (index == 0 && LEADING_SPECIAL.contains(&c))
                || (index == last && c == SPACE);
            match c {
                NULL => ESCAPED_NULL.to_owned(),
                c if escaped => [ESCAPE, c].iter().collect(),
                c => c.to_string(),
            }
        })
        .collect()
}

/// Accepts RFC 4514 strings, with keywords in any case and spaces around separators. Quoted
/// values and `;` between relative names (RFC 1779) are rejected.
impl FromStr for DistinguishedName {
    type Err = X509Error;

    fn from_str(text: &str) -> X509Result<Self> {
        if text.trim_matches(SPACE).is_empty() {
            return Ok(Self { rdns: Vec::new() });
        }
        split_unescaped(text, RDN_SEPARATOR)
            .into_iter()
            .rev()
            .map(|rdn| {
                split_unescaped(rdn, ATTRIBUTE_SEPARATOR)
                    .into_iter()
                    .map(parse_attribute)
                    .collect::<X509Result<BTreeSet<_>>>()
                    .map(RelativeName)
            })
            .collect::<X509Result<Vec<_>>>()
            .map(|rdns| Self { rdns })
    }
}

/// The parts of `text` between the occurrences of `separator` that are not escaped.
fn split_unescaped(text: &str, separator: char) -> Vec<&str> {
    let (parts, start, _) = text.char_indices().fold(
        (Vec::new(), 0, false),
        |(parts, start, escaped), (index, c)| match c {
            _ if escaped => (parts, start, false),
            ESCAPE => (parts, start, true),
            c if c == separator => (
                pushed(parts, text.get(start..index).unwrap_or_default()),
                index.saturating_add(c.len_utf8()),
                false,
            ),
            _ => (parts, start, false),
        },
    );
    pushed(parts, text.get(start..).unwrap_or_default())
}

fn pushed<'a>(mut parts: Vec<&'a str>, part: &'a str) -> Vec<&'a str> {
    parts.push(part);
    parts
}

fn parse_attribute(text: &str) -> X509Result<Attribute> {
    let (kind, value) = text
        .split_once(TYPE_SEPARATOR)
        .ok_or_else(X509Error::malformed)?;
    Ok(Attribute {
        oid: parse_type(kind.trim_matches(SPACE))?,
        value: parse_value(trim_unescaped(value))?,
    })
}

fn parse_type(kind: &str) -> X509Result<String> {
    KEYWORDS
        .iter()
        .chain(&ALIASES)
        .find(|(keyword, _)| keyword.eq_ignore_ascii_case(kind))
        .map(|(_, oid)| (*oid).to_owned())
        .or_else(|| is_dotted_oid(kind).then(|| kind.to_owned()))
        .ok_or_else(X509Error::malformed)
}

/// Decimal arcs without leading zeros, at least two of them.
fn is_dotted_oid(text: &str) -> bool {
    text.contains(OID_SEPARATOR)
        && text.split(OID_SEPARATOR).all(|arc| {
            arc.parse::<u128>()
                .is_ok_and(|number| number.to_string() == arc)
        })
}

/// `text` without leading and trailing spaces, an escaped trailing space kept.
fn trim_unescaped(text: &str) -> &str {
    let start = text.trim_start_matches(SPACE);
    let end = start.trim_end_matches(SPACE);
    let backslashes = end.chars().rev().take_while(|&c| c == ESCAPE).count();
    if backslashes.is_multiple_of(2) || end.len() == start.len() {
        end
    } else {
        start
            .get(..end.len().saturating_add(SPACE.len_utf8()))
            .unwrap_or(end)
    }
}

fn parse_value(text: &str) -> X509Result<Value> {
    match text.strip_prefix(ENCODED_VALUE) {
        Some(hex) => HEXLOWER_PERMISSIVE
            .decode(hex.as_bytes())
            .ok()
            .filter(|der| !der.is_empty())
            .map(Value::Encoded)
            .ok_or_else(X509Error::malformed),
        None => unescape(text).map(Value::Text),
    }
}

fn unescape(text: &str) -> X509Result<String> {
    let (bytes, pending) = text
        .chars()
        .try_fold((Vec::new(), Pending::Nothing), |(bytes, pending), c| {
            unescape_step(bytes, pending, c)
        })?;
    match pending {
        Pending::Nothing => String::from_utf8(bytes).map_err(|_| X509Error::malformed()),
        Pending::Escape | Pending::HexDigit(_) => Err(X509Error::malformed()),
    }
}

fn unescape_step(bytes: Vec<u8>, pending: Pending, c: char) -> X509Result<(Vec<u8>, Pending)> {
    match (pending, c) {
        (Pending::Nothing, ESCAPE) => Ok((bytes, Pending::Escape)),
        (Pending::Nothing, c) if SPECIAL.contains(&c) || c == NULL => Err(X509Error::malformed()),
        (Pending::Nothing, c) => Ok((appended(bytes, c.to_string().as_bytes()), Pending::Nothing)),
        (Pending::Escape, c) if is_escapable(c) => {
            Ok((appended(bytes, c.to_string().as_bytes()), Pending::Nothing))
        }
        (Pending::Escape, c) if c.is_ascii_hexdigit() => Ok((bytes, Pending::HexDigit(c))),
        (Pending::Escape, _) => Err(X509Error::malformed()),
        (Pending::HexDigit(high), low) => HEXLOWER_PERMISSIVE
            .decode([high, low].iter().collect::<String>().as_bytes())
            .map(|byte| (appended(bytes, &byte), Pending::Nothing))
            .map_err(|_| X509Error::malformed()),
    }
}

/// Characters a backslash may precede (RFC 4514 section 3).
fn is_escapable(c: char) -> bool {
    SPECIAL.contains(&c) || LEADING_SPECIAL.contains(&c) || c == TYPE_SEPARATOR
}

fn appended(mut bytes: Vec<u8>, more: &[u8]) -> Vec<u8> {
    bytes.extend_from_slice(more);
    bytes
}

#[cfg(test)]
mod tests {
    use super::*;

    const ESCAPED: &str = r#"CN=\#hash\, comma\+plus\"quote\;semi\<lt\>gt\\back=equals\ "#;
    const UNESCAPED: &str = "#hash, comma+plus\"quote;semi<lt>gt\\back=equals ";
    const HEX_ESCAPED: &str = r"CN=Gr\C3\BC\c3\9Fe\00";
    const UTF8: &str = "Gr\u{fc}\u{df}e\0";
    const UTF8_WRITTEN: &str = "CN=Gr\u{fc}\u{df}e\\00";
    const MULTI_VALUED: &str = "UID=a1+CN=alice,O=Example";
    const MULTI_VALUED_REORDERED: &str = " cn=alice + uid=a1 , o=Example";
    const SINGLE_VALUED: &str = "CN=alice,UID=a1,O=Example";
    const ALICE: &str = "alice";
    const UNKNOWN_TYPE: &str = "1.3.6.1.4.1.99999.1=#0403616263,CN=alice";
    const ENCODED_COMMON_NAME: &str = "CN=#0c05616c696365";
    const EMAIL_FORMS: [&str; 3] = [
        "E=alice@example.com",
        "emailAddress=alice@example.com",
        "1.2.840.113549.1.9.1=alice@example.com",
    ];
    const EMAIL_WRITTEN: &str = "EMAILADDRESS=alice@example.com";
    const ALICE_EMAIL: &str = "alice@example.com";
    const BLANK: &str = "  ";
    const MALFORMED: [&str; 16] = [
        "CN",
        "=alice",
        "CN=alice,",
        "CN=alice,,O=Example",
        "CN=alice+",
        "XX=alice",
        "1.2.=alice",
        "01.2=alice",
        "CN=alice\\",
        "CN=alice\\x",
        "CN=alice\\4",
        "CN=a;b",
        "CN=a<b",
        "CN=#",
        "CN=#zz",
        r"CN=\C3",
    ];

    fn parsed(text: &str) -> DistinguishedName {
        text.parse().unwrap()
    }

    #[test]
    fn special_characters_are_escaped_and_read_back() {
        let name = parsed(ESCAPED);
        assert_eq!(name.common_name(), Some(UNESCAPED));
        assert_eq!(name.to_string(), ESCAPED);
    }

    #[test]
    fn hex_escapes_decode_as_utf8() {
        let name = parsed(HEX_ESCAPED);
        assert_eq!(name.common_name(), Some(UTF8));
        assert_eq!(name.to_string(), UTF8_WRITTEN);
        assert_eq!(parsed(UTF8_WRITTEN), name);
    }

    #[test]
    fn multi_valued_names_are_sets() {
        assert_eq!(parsed(MULTI_VALUED), parsed(MULTI_VALUED_REORDERED));
        assert_eq!(parsed(MULTI_VALUED_REORDERED).to_string(), MULTI_VALUED);
        assert_ne!(parsed(MULTI_VALUED), parsed(SINGLE_VALUED));
        assert_eq!(parsed(SINGLE_VALUED).common_name(), Some(ALICE));
    }

    #[test]
    fn unknown_types_and_encoded_values_are_kept() {
        assert_eq!(parsed(UNKNOWN_TYPE).to_string(), UNKNOWN_TYPE);
        assert_eq!(parsed(UNKNOWN_TYPE).common_name(), Some(ALICE));
        assert_eq!(parsed(ENCODED_COMMON_NAME).common_name(), None);
    }

    #[test]
    fn email_addresses_have_several_spellings() {
        for text in EMAIL_FORMS {
            assert_eq!(parsed(text).to_string(), EMAIL_WRITTEN);
            assert_eq!(parsed(text).email_address(), Some(ALICE_EMAIL));
        }
    }

    #[test]
    fn blank_strings_are_the_empty_name() {
        assert_eq!(parsed(BLANK).to_string(), String::new());
        assert_eq!(parsed(BLANK).common_name(), None);
    }

    #[test]
    fn malformed_names_are_rejected() {
        for text in MALFORMED {
            assert!(text.parse::<DistinguishedName>().is_err(), "{text}");
        }
    }
}
