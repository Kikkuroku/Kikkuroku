use aws_lc_rs::digest::{SHA1_FOR_LEGACY_USE_ONLY, SHA256, SHA384, SHA512, digest};
use data_encoding::{HEXLOWER, HEXUPPER};
use kc_model::KeyAlgorithm;

use crate::encoding::base64url;

/// `at_hash` / `c_hash` of `value` for an ID token signed with `algorithm` (OIDC Core 3.1.3.6):
/// the left half of the hash that matches the algorithm's size, base64url-encoded. `EdDSA`
/// uses SHA-512.
pub fn token_hash(algorithm: KeyAlgorithm, value: &str) -> String {
    let function = match algorithm {
        KeyAlgorithm::Rs256 | KeyAlgorithm::Ps256 | KeyAlgorithm::Es256 | KeyAlgorithm::Hs256 => {
            &SHA256
        }
        KeyAlgorithm::Rs384 | KeyAlgorithm::Ps384 | KeyAlgorithm::Es384 | KeyAlgorithm::Hs384 => {
            &SHA384
        }
        KeyAlgorithm::Rs512
        | KeyAlgorithm::Ps512
        | KeyAlgorithm::Es512
        | KeyAlgorithm::Hs512
        | KeyAlgorithm::EdDsa => &SHA512,
    };
    let hash = digest(function, value.as_bytes());
    let bytes = hash.as_ref();
    base64url(
        bytes
            .split_at_checked(bytes.len() / 2)
            .map_or(bytes, |(left, _)| left),
    )
}

/// A SHA-256 fingerprint of `content`, base64url-encoded: equal for equal content only.
pub fn fingerprint(content: &[u8]) -> String {
    base64url(digest(&SHA256, content).as_ref())
}

/// The SHA-256 of `content`.
pub fn sha256(content: &[u8]) -> Vec<u8> {
    digest(&SHA256, content).as_ref().to_vec()
}

/// Whether `left` and `right` are the same bytes, in time that tells nothing about where they
/// differ.
pub fn same_bytes(left: &[u8], right: &[u8]) -> bool {
    aws_lc_rs::constant_time::verify_slices_are_equal(left, right).is_ok()
}

/// The SHA-256 of `content` in lowercase hexadecimal, as OCI digests spell it.
pub fn sha256_hex(content: &[u8]) -> String {
    HEXLOWER.encode(digest(&SHA256, content).as_ref())
}

/// The SHA-1 of `content` in uppercase hexadecimal, as Pwned Passwords range queries name
/// passwords; for nothing that needs a collision-resistant hash.
pub fn sha1_hex_upper(content: &[u8]) -> String {
    HEXUPPER.encode(digest(&SHA1_FOR_LEGACY_USE_ONLY, content).as_ref())
}

/// The PKCE `S256` challenge of `verifier` (RFC 7636 section 4.2).
pub fn s256_challenge(verifier: &str) -> String {
    base64url(digest(&SHA256, verifier.as_bytes()).as_ref())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digests_and_comparisons() {
        assert_eq!(
            HEXLOWER.encode(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert!(same_bytes(b"kek", b"kek"));
        assert!(!same_bytes(b"kek", b"key"));
        assert!(!same_bytes(b"kek", b"keks"));
    }

    #[test]
    fn matches_the_oidc_example() {
        assert_eq!(
            token_hash(
                KeyAlgorithm::Rs256,
                "jHkWEdUXMU1BwAsC4vtUsZwnNvTIxEl0z9K3vx5KF0Y"
            ),
            "77QmUPtjPfzWtF2AnpK9RQ"
        );
    }

    #[test]
    fn matches_the_pwned_passwords_example() {
        assert_eq!(
            sha1_hex_upper(b"P@ssw0rd"),
            "21BD12DC183F740EE76F27B78EB39C8AD972A757"
        );
    }

    #[test]
    fn matches_the_pkce_example() {
        assert_eq!(
            s256_challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
    }
}
