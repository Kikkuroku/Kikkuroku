use data_encoding::BASE64;
use kc_crypto::{base32, base64url, from_base32, from_base64, from_base64url};
use proptest::collection::vec;
use proptest::prelude::*;

fn bytes() -> impl Strategy<Value = Vec<u8>> {
    vec(any::<u8>(), 0..128)
}

/// Lower case, a space every four characters and padding to a multiple of eight, as typed.
fn as_typed(encoded: &str) -> String {
    let spaced: Vec<String> = encoded
        .to_ascii_lowercase()
        .chars()
        .collect::<Vec<_>>()
        .chunks(4)
        .map(|chunk| chunk.iter().collect())
        .collect();
    let padding = "=".repeat((8 - encoded.len() % 8) % 8);
    format!("{}{padding}", spaced.join(" "))
}

proptest! {
    #[test]
    fn base64url_round_trips(bytes in bytes()) {
        let encoded = base64url(&bytes);
        prop_assert!(encoded.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'));
        prop_assert_eq!(from_base64url(&encoded).unwrap(), bytes);
    }

    #[test]
    fn base64_round_trips(bytes in bytes()) {
        prop_assert_eq!(from_base64(&BASE64.encode(&bytes)).unwrap(), bytes);
    }

    #[test]
    fn base32_round_trips_as_typed(bytes in bytes()) {
        let encoded = base32(&bytes);
        prop_assert_eq!(from_base32(&encoded).unwrap(), bytes.clone());
        prop_assert_eq!(from_base32(&as_typed(&encoded)).unwrap(), bytes);
    }

    #[test]
    fn decoding_is_canonical(text in prop_oneof!["[A-Za-z0-9_-]{0,16}", any::<String>()]) {
        if let Ok(decoded) = from_base64url(&text) {
            prop_assert_eq!(base64url(&decoded), text.clone());
        }
        if let Ok(decoded) = from_base64(&text) {
            prop_assert_eq!(BASE64.encode(&decoded), text.clone());
        }
        if let Ok(decoded) = from_base32(&text) {
            prop_assert_eq!(from_base32(&base32(&decoded)).unwrap(), decoded);
        }
    }
}
