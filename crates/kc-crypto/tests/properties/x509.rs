use std::ops::Range;

use data_encoding::HEXUPPER;
use kc_crypto::x509::{Certificate, DistinguishedName};
use proptest::collection::vec;
use proptest::prelude::*;

const KEYWORDS: [&str; 5] = ["CN", "O", "OU", "DC", "UID"];
const COMMON_NAME: &str = "CN";
const ESCAPE: char = '\\';
const TYPE_SEPARATOR: char = '=';
const ATTRIBUTE_SEPARATOR: &str = "+";
const RDN_SEPARATOR: &str = ",";
const OID_SEPARATOR: &str = ".";
const OID_ARCS: Range<usize> = 2..5;
const ATTRIBUTES_PER_RDN: Range<usize> = 1..4;
const RDNS: Range<usize> = 0..5;
const DER_LEN: Range<usize> = 0..256;
/// Strings over the characters RFC 4514 gives a meaning to.
const NAME_LIKE: &str = r#"[a-zA-Z0-9=,+\\ #;"<>.\x00\u{e9}]{0,32}"#;

/// A dotted OID of two to four arcs.
fn oid() -> impl Strategy<Value = String> {
    vec(any::<u32>(), OID_ARCS).prop_map(|arcs| {
        arcs.iter()
            .map(u32::to_string)
            .collect::<Vec<_>>()
            .join(OID_SEPARATOR)
    })
}

fn attribute_type() -> impl Strategy<Value = String> {
    prop_oneof![
        prop::sample::select(KEYWORDS.to_vec()).prop_map(str::to_owned),
        oid(),
    ]
}

/// `value` with every byte written as a hex escape.
fn hex_escaped(value: &str) -> String {
    value
        .bytes()
        .flat_map(|byte| [ESCAPE.to_string(), HEXUPPER.encode(&[byte])])
        .collect()
}

/// Relative names of one to three attributes, each value hex-escaped.
fn name() -> impl Strategy<Value = String> {
    let attribute = (attribute_type(), any::<String>())
        .prop_map(|(kind, value)| format!("{kind}{TYPE_SEPARATOR}{}", hex_escaped(&value)));
    vec(vec(attribute, ATTRIBUTES_PER_RDN), RDNS).prop_map(|rdns| {
        rdns.iter()
            .map(|rdn| rdn.join(ATTRIBUTE_SEPARATOR))
            .collect::<Vec<_>>()
            .join(RDN_SEPARATOR)
    })
}

proptest! {
    #[test]
    fn names_round_trip_through_their_string(text in name()) {
        let name: DistinguishedName = text.parse().unwrap();
        prop_assert_eq!(name.to_string().parse::<DistinguishedName>().unwrap(), name);
    }

    #[test]
    fn values_survive_escaping(value in any::<String>()) {
        let text = format!("{COMMON_NAME}{TYPE_SEPARATOR}{}", hex_escaped(&value));
        let name: DistinguishedName = text.parse().unwrap();
        prop_assert_eq!(name.common_name(), Some(value.as_str()));
        let written: DistinguishedName = name.to_string().parse().unwrap();
        prop_assert_eq!(written.common_name(), Some(value.as_str()));
    }

    #[test]
    fn whatever_parses_round_trips(text in NAME_LIKE) {
        if let Ok(name) = text.parse::<DistinguishedName>() {
            prop_assert_eq!(name.to_string().parse::<DistinguishedName>().unwrap(), name);
        }
    }

    #[test]
    fn arbitrary_bytes_are_rejected_without_panicking(bytes in vec(any::<u8>(), DER_LEN)) {
        prop_assert!(Certificate::from_der(&bytes).is_err());
    }
}
