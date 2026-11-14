//! The CBOR subset WebAuthn uses (RFC 8949), decoded strictly: definite lengths only, no tags,
//! no floating point, unique map keys, bounded nesting and container sizes.

use crate::vocabulary::cbor::{
    ADDITIONAL_INFO_MASK, EIGHT_BYTE_ARGUMENT, FOUR_BYTE_ARGUMENT, MAJOR_TYPE_SHIFT, MAX_DEPTH,
    MAX_ENTRIES, ONE_BYTE_ARGUMENT, TWO_BYTE_ARGUMENT, major, simple,
};
use crate::webauthn::error::{WebAuthnError, WebAuthnResult};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Value {
    Integer(i128),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<Value>),
    Map(Vec<(Value, Value)>),
    Bool(bool),
    Null,
}

impl Value {
    pub(crate) fn as_integer(&self) -> Option<i128> {
        match self {
            Self::Integer(value) => Some(*value),
            _ => None,
        }
    }

    pub(crate) fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Self::Bytes(bytes) => Some(bytes),
            _ => None,
        }
    }

    pub(crate) fn as_text(&self) -> Option<&str> {
        match self {
            Self::Text(text) => Some(text),
            _ => None,
        }
    }

    pub(crate) fn as_array(&self) -> Option<&[Self]> {
        match self {
            Self::Array(items) => Some(items),
            _ => None,
        }
    }

    pub(crate) fn as_map(&self) -> Option<&[(Self, Self)]> {
        match self {
            Self::Map(entries) => Some(entries),
            _ => None,
        }
    }
}

/// The value of `key` in a map's `entries`.
pub(crate) fn entry<'a>(entries: &'a [(Value, Value)], key: &Value) -> Option<&'a Value> {
    entries
        .iter()
        .find(|(candidate, _)| candidate == key)
        .map(|(_, value)| value)
}

/// Exactly one item, nothing after it.
pub(crate) fn decode(bytes: &[u8]) -> WebAuthnResult<Value> {
    match decode_prefix(bytes)? {
        (value, []) => Ok(value),
        _ => Err(WebAuthnError::malformed()),
    }
}

/// The first item and the bytes after it.
pub(crate) fn decode_prefix(bytes: &[u8]) -> WebAuthnResult<(Value, &[u8])> {
    item(bytes, 0)
}

fn item(bytes: &[u8], depth: usize) -> WebAuthnResult<(Value, &[u8])> {
    if depth > MAX_DEPTH {
        return Err(WebAuthnError::malformed());
    }
    let (&initial, rest) = bytes.split_first().ok_or(WebAuthnError::malformed())?;
    let info = initial & ADDITIONAL_INFO_MASK;
    match initial >> MAJOR_TYPE_SHIFT {
        major::SIMPLE => simple_value(info).map(|value| (value, rest)),
        major_type => {
            let (argument, rest) = argument(info, rest)?;
            match major_type {
                major::UNSIGNED => Ok((Value::Integer(i128::from(argument)), rest)),
                major::NEGATIVE => (-1_i128)
                    .checked_sub(i128::from(argument))
                    .map(|integer| (Value::Integer(integer), rest))
                    .ok_or(WebAuthnError::malformed()),
                major::BYTES => {
                    take(rest, argument).map(|(bytes, rest)| (Value::Bytes(bytes.to_vec()), rest))
                }
                major::TEXT => take(rest, argument).and_then(|(bytes, rest)| {
                    std::str::from_utf8(bytes)
                        .map(|text| (Value::Text(text.to_owned()), rest))
                        .map_err(|_| WebAuthnError::malformed())
                }),
                major::ARRAY => {
                    items(rest, argument, depth).map(|(items, rest)| (Value::Array(items), rest))
                }
                major::MAP => map(rest, argument, depth),
                _ => Err(WebAuthnError::malformed()),
            }
        }
    }
}

fn simple_value(info: u8) -> WebAuthnResult<Value> {
    match info {
        simple::FALSE => Ok(Value::Bool(false)),
        simple::TRUE => Ok(Value::Bool(true)),
        simple::NULL => Ok(Value::Null),
        _ => Err(WebAuthnError::malformed()),
    }
}

/// The argument of the additional information `info`; indefinite lengths are rejected.
fn argument(info: u8, bytes: &[u8]) -> WebAuthnResult<(u64, &[u8])> {
    let width = match info {
        ONE_BYTE_ARGUMENT => size_of::<u8>(),
        TWO_BYTE_ARGUMENT => size_of::<u16>(),
        FOUR_BYTE_ARGUMENT => size_of::<u32>(),
        EIGHT_BYTE_ARGUMENT => size_of::<u64>(),
        immediate if immediate < ONE_BYTE_ARGUMENT => return Ok((u64::from(immediate), bytes)),
        _ => return Err(WebAuthnError::malformed()),
    };
    let (raw, rest) = bytes
        .split_at_checked(width)
        .ok_or(WebAuthnError::malformed())?;
    let value = raw
        .iter()
        .fold(0_u64, |value, &byte| value << u8::BITS | u64::from(byte));
    Ok((value, rest))
}

fn take(bytes: &[u8], len: u64) -> WebAuthnResult<(&[u8], &[u8])> {
    usize::try_from(len)
        .ok()
        .and_then(|len| bytes.split_at_checked(len))
        .ok_or(WebAuthnError::malformed())
}

fn items(bytes: &[u8], count: u64, depth: usize) -> WebAuthnResult<(Vec<Value>, &[u8])> {
    let count = usize::try_from(count)
        .ok()
        .filter(|&count| count <= MAX_ENTRIES)
        .ok_or(WebAuthnError::malformed())?;
    (0..count).try_fold(
        (Vec::with_capacity(count), bytes),
        |(mut items, rest), _| {
            let (value, rest) = item(rest, depth.saturating_add(1))?;
            items.push(value);
            Ok((items, rest))
        },
    )
}

/// Keys and values alternate in a map.
const ITEMS_PER_ENTRY: u64 = 2;

fn map(bytes: &[u8], count: u64, depth: usize) -> WebAuthnResult<(Value, &[u8])> {
    let (flat, rest) = items(bytes, count.saturating_mul(ITEMS_PER_ENTRY), depth)?;
    let (keys, values): (Vec<_>, Vec<_>) = flat
        .into_iter()
        .zip([true, false].into_iter().cycle())
        .partition(|(_, is_key)| *is_key);
    let entries: Vec<(Value, Value)> = keys
        .into_iter()
        .zip(values)
        .map(|((key, _), (value, _))| (key, value))
        .collect();
    let unique = entries
        .iter()
        .enumerate()
        .all(|(index, (key, _))| entries.iter().take(index).all(|(other, _)| other != key));
    if unique {
        Ok((Value::Map(entries), rest))
    } else {
        Err(WebAuthnError::malformed())
    }
}

/// Encodes `value` the way authenticators do (shortest arguments); for test authenticators.
#[cfg(any(test, feature = "testkit"))]
pub(crate) fn encode(value: &Value) -> Vec<u8> {
    match value {
        Value::Integer(integer) if *integer >= 0 => {
            header(major::UNSIGNED, u64::try_from(*integer).unwrap_or(u64::MAX))
        }
        Value::Integer(integer) => header(
            major::NEGATIVE,
            (-1_i128)
                .checked_sub(*integer)
                .and_then(|magnitude| u64::try_from(magnitude).ok())
                .unwrap_or(u64::MAX),
        ),
        Value::Bytes(bytes) => [header(major::BYTES, length(bytes.len())), bytes.clone()].concat(),
        Value::Text(text) => [
            header(major::TEXT, length(text.len())),
            text.as_bytes().to_vec(),
        ]
        .concat(),
        Value::Array(items) => std::iter::once(header(major::ARRAY, length(items.len())))
            .chain(items.iter().map(encode))
            .collect::<Vec<_>>()
            .concat(),
        Value::Map(entries) => std::iter::once(header(major::MAP, length(entries.len())))
            .chain(
                entries
                    .iter()
                    .flat_map(|(key, value)| [encode(key), encode(value)]),
            )
            .collect::<Vec<_>>()
            .concat(),
        Value::Bool(false) => vec![major::SIMPLE << MAJOR_TYPE_SHIFT | simple::FALSE],
        Value::Bool(true) => vec![major::SIMPLE << MAJOR_TYPE_SHIFT | simple::TRUE],
        Value::Null => vec![major::SIMPLE << MAJOR_TYPE_SHIFT | simple::NULL],
    }
}

#[cfg(any(test, feature = "testkit"))]
fn length(len: usize) -> u64 {
    u64::try_from(len).unwrap_or(u64::MAX)
}

#[cfg(any(test, feature = "testkit"))]
fn header(major_type: u8, argument: u64) -> Vec<u8> {
    let initial = |info: u8| major_type << MAJOR_TYPE_SHIFT | info;
    match (
        u8::try_from(argument),
        u16::try_from(argument),
        u32::try_from(argument),
    ) {
        (Ok(small), _, _) if small < ONE_BYTE_ARGUMENT => vec![initial(small)],
        (Ok(byte), _, _) => vec![initial(ONE_BYTE_ARGUMENT), byte],
        (_, Ok(short), _) => [
            vec![initial(TWO_BYTE_ARGUMENT)],
            short.to_be_bytes().to_vec(),
        ]
        .concat(),
        (_, _, Ok(word)) => [
            vec![initial(FOUR_BYTE_ARGUMENT)],
            word.to_be_bytes().to_vec(),
        ]
        .concat(),
        _ => [
            vec![initial(EIGHT_BYTE_ARGUMENT)],
            argument.to_be_bytes().to_vec(),
        ]
        .concat(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(value: &str) -> Value {
        Value::Text(value.to_owned())
    }

    #[test]
    fn round_trips_the_webauthn_subset() {
        let value = Value::Map(vec![
            (text("fmt"), text("none")),
            (Value::Integer(-257), Value::Bytes(vec![0; 300])),
            (
                Value::Integer(70_000),
                Value::Array(vec![Value::Bool(true), Value::Null, Value::Integer(-1)]),
            ),
        ]);
        assert_eq!(decode(&encode(&value)), Ok(value));
    }

    #[test]
    fn decodes_rfc_8949_examples() {
        let cases: [(&[u8], Value); 7] = [
            (&[0x17], Value::Integer(23)),
            (&[0x19, 0x03, 0xe8], Value::Integer(1000)),
            (&[0x38, 0x63], Value::Integer(-100)),
            (
                &[0x1b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
                Value::Integer(i128::from(u64::MAX)),
            ),
            (
                &[0x3b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
                Value::Integer(-1 - i128::from(u64::MAX)),
            ),
            (&[0x64, 0x49, 0x45, 0x54, 0x46], text("IETF")),
            (
                &[0x82, 0x01, 0x82, 0x02, 0x03],
                Value::Array(vec![
                    Value::Integer(1),
                    Value::Array(vec![Value::Integer(2), Value::Integer(3)]),
                ]),
            ),
        ];
        for (bytes, expected) in cases {
            assert_eq!(decode(bytes), Ok(expected), "{bytes:02x?}");
        }
    }

    #[test]
    fn rejects_what_webauthn_never_sends() {
        let rejected: [&[u8]; 9] = [
            &[],
            &[0x5f, 0x41, 0x00, 0xff],
            &[0x9f, 0x01, 0xff],
            &[0xc1, 0x01],
            &[0xf9, 0x3c, 0x00],
            &[0x62, 0xc3, 0x28],
            &[0xa2, 0x01, 0x02, 0x01, 0x03],
            &[0x43, 0x01, 0x02],
            &[0x01, 0x02],
        ];
        for bytes in rejected {
            assert_eq!(
                decode(bytes),
                Err(WebAuthnError::malformed()),
                "{bytes:02x?}"
            );
        }
    }

    #[test]
    fn bounds_nesting_and_sizes() {
        let nested = [vec![0x81; MAX_DEPTH + 2], vec![0x00]].concat();
        assert!(decode(&nested).is_err());
        let huge = [0x9b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff];
        assert!(decode(&huge).is_err());
        let too_many = [vec![0x99, 0x01, 0x01], vec![0x00; 257]].concat();
        assert!(decode(&too_many).is_err());
    }

    #[test]
    fn prefix_decoding_returns_the_rest() {
        let (value, rest) = decode_prefix(&[0x01, 0xa0]).unwrap();
        assert_eq!(value, Value::Integer(1));
        assert_eq!(rest, [0xa0]);
    }
}
