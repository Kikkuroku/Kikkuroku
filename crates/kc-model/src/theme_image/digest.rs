use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::error::ValidationError;

const DIGEST: &str = "image digest";
const DIGEST_CHARS: usize = 64;
const NOT_A_DIGEST: &str = "is not 64 lowercase hexadecimal digits";

/// The SHA-256 of an image's bytes as 64 lowercase hex digits: images are stored and addressed
/// by it.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct ImageDigest(String);

impl ImageDigest {
    pub fn parse(raw: &str) -> Result<Self, ValidationError> {
        (raw.len() == DIGEST_CHARS
            && raw
                .chars()
                .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c)))
        .then(|| Self(raw.to_owned()))
        .ok_or_else(|| ValidationError::malformed(DIGEST, NOT_A_DIGEST))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ImageDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for ImageDigest {
    type Err = ValidationError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        Self::parse(raw)
    }
}

impl TryFrom<String> for ImageDigest {
    type Error = ValidationError;

    fn try_from(raw: String) -> Result<Self, Self::Error> {
        Self::parse(&raw)
    }
}

impl From<ImageDigest> for String {
    fn from(digest: ImageDigest) -> Self {
        digest.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DIGEST_HEX: &str = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";

    #[test]
    fn digests_are_64_lowercase_hex_digits() {
        assert_eq!(ImageDigest::parse(DIGEST_HEX).unwrap().as_str(), DIGEST_HEX);
        let shouted = DIGEST_HEX.to_ascii_uppercase();
        let short = DIGEST_HEX.get(1..).unwrap();
        let slashed = ["../", DIGEST_HEX.get(3..).unwrap()].concat();
        for refused in [shouted.as_str(), short, slashed.as_str(), ""] {
            assert!(ImageDigest::parse(refused).is_err(), "{refused}");
        }
    }
}
