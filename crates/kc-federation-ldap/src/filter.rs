use std::fmt;

use crate::guid::hex;
use crate::vocabulary::filter;

/// A search filter (RFC 4515). Assertion values are escaped when it is written (RFC 4515
/// section 3): a value is matched as text, whatever characters it holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Filter {
    /// `attribute` has `value`.
    Equals {
        attribute: String,
        value: String,
    },
    /// `attribute` has the binary `value`, such as an `objectGUID`; every byte is escaped.
    EqualsBytes {
        attribute: String,
        value: Vec<u8>,
    },
    /// `attribute` has a value ordered at or after `value`, such as a later time.
    AtLeast {
        attribute: String,
        value: String,
    },
    /// `attribute` matches `value` by the matching `rule` (an OID), as in extensible match
    /// filters (RFC 4515 section 3).
    Extensible {
        attribute: String,
        rule: String,
        value: String,
    },
    /// `attribute` has any value.
    Present {
        attribute: String,
    },
    And(Vec<Filter>),
    Or(Vec<Filter>),
    Not(Box<Filter>),
    /// A filter given as text, such as an administrator's custom user filter: written as
    /// given, in parentheses when it has none.
    Raw(String),
}

impl Filter {
    pub fn equals(attribute: impl Into<String>, value: impl Into<String>) -> Self {
        Self::Equals {
            attribute: attribute.into(),
            value: value.into(),
        }
    }

    pub fn present(attribute: impl Into<String>) -> Self {
        Self::Present {
            attribute: attribute.into(),
        }
    }
}

impl fmt::Display for Filter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Equals { attribute, value } => write!(
                f,
                "{}{attribute}{}{}{}",
                filter::OPEN,
                filter::EQUALS,
                escaped(value),
                filter::CLOSE
            ),
            Self::EqualsBytes { attribute, value } => write!(
                f,
                "{}{attribute}{}{}{}",
                filter::OPEN,
                filter::EQUALS,
                value
                    .iter()
                    .flat_map(|&byte| {
                        let [high, low] = hex(byte);
                        [filter::BYTE_ESCAPE, high, low]
                    })
                    .collect::<String>(),
                filter::CLOSE
            ),
            Self::AtLeast { attribute, value } => write!(
                f,
                "{}{attribute}{}{}{}",
                filter::OPEN,
                filter::AT_LEAST,
                escaped(value),
                filter::CLOSE
            ),
            Self::Extensible {
                attribute,
                rule,
                value,
            } => write!(
                f,
                "{}{attribute}{}{rule}{}{}{}",
                filter::OPEN,
                filter::RULE_SEPARATOR,
                filter::EXTENSIBLE,
                escaped(value),
                filter::CLOSE
            ),
            Self::Present { attribute } => write!(
                f,
                "{}{attribute}{}{}",
                filter::OPEN,
                filter::PRESENT,
                filter::CLOSE
            ),
            Self::And(filters) => composite(f, filter::AND, filters),
            Self::Or(filters) => composite(f, filter::OR, filters),
            Self::Not(inner) => {
                write!(f, "{}{}{inner}{}", filter::OPEN, filter::NOT, filter::CLOSE)
            }
            Self::Raw(text) if text.starts_with(filter::OPEN) => f.write_str(text),
            Self::Raw(text) => write!(f, "{}{text}{}", filter::OPEN, filter::CLOSE),
        }
    }
}

fn composite(f: &mut fmt::Formatter<'_>, operator: char, filters: &[Filter]) -> fmt::Result {
    write!(f, "{}{operator}", filter::OPEN)?;
    filters.iter().try_for_each(|inner| write!(f, "{inner}"))?;
    write!(f, "{}", filter::CLOSE)
}

/// `value` with the characters RFC 4515 reserves written as escapes.
fn escaped(value: &str) -> String {
    value
        .chars()
        .map(|c| {
            filter::ESCAPED
                .iter()
                .find(|(special, _)| *special == c)
                .map_or_else(|| c.to_string(), |(_, escape)| (*escape).to_owned())
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_cannot_change_the_filter() {
        let filter = Filter::And(vec![
            Filter::Raw("objectClass=inetOrgPerson".to_owned()),
            Filter::equals("uid", "*)(uid=admin\\"),
            Filter::Not(Box::new(Filter::present("description"))),
        ]);
        assert_eq!(
            filter.to_string(),
            r"(&(objectClass=inetOrgPerson)(uid=\2a\29\28uid=admin\5c)(!(description=*)))"
        );
        assert_eq!(
            Filter::Or(vec![
                Filter::equals("cn", "a\0b"),
                Filter::Raw("(sn=x)".to_owned())
            ])
            .to_string(),
            r"(|(cn=a\00b)(sn=x))"
        );
        assert_eq!(
            Filter::EqualsBytes {
                attribute: "objectGUID".to_owned(),
                value: vec![0x0a, 0xff],
            }
            .to_string(),
            r"(objectGUID=\0a\ff)"
        );
        assert_eq!(
            Filter::AtLeast {
                attribute: "modifyTimestamp".to_owned(),
                value: "20261029120000Z".to_owned(),
            }
            .to_string(),
            "(modifyTimestamp>=20261029120000Z)"
        );
        assert_eq!(
            Filter::Extensible {
                attribute: "member".to_owned(),
                rule: "1.2.840.113556.1.4.1941".to_owned(),
                value: "cn=Doe\\, Jane,dc=example".to_owned(),
            }
            .to_string(),
            r"(member:1.2.840.113556.1.4.1941:=cn=Doe\5c, Jane,dc=example)"
        );
    }
}
