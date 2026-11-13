use kc_model::{Secret, SecretHash};

use crate::encoding::base32;
use crate::error::CryptoResult;
use crate::random::random_bytes;
use crate::secret::{hash_secret, verify_secret};
use crate::vocabulary::recovery::{CODE_BYTES, GROUP_LEN, GROUP_SEPARATOR};

/// `count` new recovery codes: 136 random bits each, base32 in dash-separated groups of four.
/// They are high-entropy secrets, so [`hash_recovery_code`] can store them unsalted.
pub fn generate_recovery_codes(count: usize) -> CryptoResult<Vec<Secret>> {
    (0..count)
        .map(|_| random_bytes(CODE_BYTES).map(|bytes| Secret::new(grouped(&base32(&bytes)))))
        .collect()
}

pub fn hash_recovery_code(code: &str) -> SecretHash {
    hash_secret(&normalized(code))
}

/// Whether `input` is the code `hash` was made from; case, spaces and dashes do not matter.
pub fn verify_recovery_code(hash: &SecretHash, input: &str) -> bool {
    verify_secret(hash, &normalized(input))
}

fn normalized(code: &str) -> String {
    code.chars()
        .filter(|&c| c != GROUP_SEPARATOR && !c.is_whitespace())
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

fn grouped(code: &str) -> String {
    code.chars()
        .collect::<Vec<_>>()
        .chunks(GROUP_LEN)
        .map(|group| group.iter().collect::<String>())
        .collect::<Vec<_>>()
        .join(&GROUP_SEPARATOR.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_are_grouped_unique_and_verify_loosely() {
        let codes = generate_recovery_codes(12).unwrap();
        assert_eq!(codes.len(), 12);
        let first = codes[0].expose();
        assert_eq!(first.len(), 34);
        assert_eq!(first.matches(GROUP_SEPARATOR).count(), 6);
        assert!(codes[1..].iter().all(|code| code.expose() != first));
        let hash = hash_recovery_code(first);
        assert!(verify_recovery_code(&hash, &first.to_lowercase()));
        assert!(verify_recovery_code(
            &hash,
            &first.replace(GROUP_SEPARATOR, " ")
        ));
        assert!(!verify_recovery_code(&hash, codes[1].expose()));
    }
}
