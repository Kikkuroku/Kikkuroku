use std::fmt;
use std::str::FromStr;

const DIGEST_SEPARATOR: char = '@';
const DIGEST_ALGORITHM: &str = "sha256:";
const DIGEST_HEX_LEN: usize = 64;
const PATH_SEPARATOR: char = '/';
const TAG_SEPARATOR: char = ':';
const LOCALHOST: &str = "localhost";
const HOST_MARKS: [char; 2] = ['.', ':'];
const HOST_PUNCTUATION: [char; 3] = ['.', ':', '-'];
const REPOSITORY_SEPARATORS: [char; 4] = ['/', '.', '_', '-'];

/// An OCI artifact pinned by the digest of its manifest:
/// `registry/repository[:tag]@sha256:<hex>`. The registry is always named; the tag only
/// documents the reference.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ComponentReference {
    registry: String,
    repository: String,
    digest: String,
}

impl ComponentReference {
    /// The registry's host, with its port if it has one.
    pub(crate) fn registry(&self) -> &str {
        &self.registry
    }

    pub(crate) fn repository(&self) -> &str {
        &self.repository
    }

    /// `sha256:<hex>`.
    pub(crate) fn digest(&self) -> &str {
        &self.digest
    }
}

impl FromStr for ComponentReference {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let (named, digest) = text
            .rsplit_once(DIGEST_SEPARATOR)
            .ok_or_else(|| "the reference is pinned by no digest (`…@sha256:<hex>`)".to_owned())?;
        if !digest_hex(digest).is_some_and(is_lower_hex) {
            return Err(
                "the digest is no `sha256:` and 64 lowercase hexadecimal digits".to_owned(),
            );
        }
        let (registry, path) = named
            .split_once(PATH_SEPARATOR)
            .filter(|(registry, _)| is_registry(registry))
            .ok_or_else(|| "the reference names no registry (`host/repository`)".to_owned())?;
        let repository = match path.rsplit_once(TAG_SEPARATOR) {
            Some((repository, tag)) if !tag.contains(PATH_SEPARATOR) => repository,
            _ => path,
        };
        if !is_repository(repository) {
            return Err(format!("{repository} is no repository name"));
        }
        Ok(Self {
            registry: registry.to_owned(),
            repository: repository.to_owned(),
            digest: digest.to_owned(),
        })
    }
}

impl fmt::Display for ComponentReference {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}@{}", self.registry, self.repository, self.digest)
    }
}

/// The hexadecimal digits of a `sha256:` digest.
pub(crate) fn digest_hex(digest: &str) -> Option<&str> {
    digest.strip_prefix(DIGEST_ALGORITHM)
}

fn is_lower_hex(hex: &str) -> bool {
    hex.len() == DIGEST_HEX_LEN
        && hex
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

/// A host with a dot or a port, or `localhost`: anything else would be a repository's first
/// segment.
fn is_registry(registry: &str) -> bool {
    (registry == LOCALHOST || registry.contains(HOST_MARKS))
        && registry.chars().all(|character| {
            character.is_ascii_alphanumeric() || HOST_PUNCTUATION.contains(&character)
        })
}

/// Lowercase letters and digits, separated by single `/`, `.`, `_` or `-`.
fn is_repository(repository: &str) -> bool {
    !repository.is_empty()
        && repository.split(REPOSITORY_SEPARATORS).all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    const DIGEST: &str = "sha256:5e8d3c2a7f1b9e6d4c0a8b2f6e1d7c3a9b5f0e4d8c2a6b1f7e3d9c5a0b4f8e2d";

    #[test]
    fn references_name_a_registry_and_a_digest() {
        let reference: ComponentReference = format!("ghcr.io/acme/kafka-events:1.0.0@{DIGEST}")
            .parse()
            .unwrap();
        assert_eq!(reference.registry(), "ghcr.io");
        assert_eq!(reference.repository(), "acme/kafka-events");
        assert_eq!(reference.digest(), DIGEST);
        assert_eq!(
            reference.to_string(),
            format!("ghcr.io/acme/kafka-events@{DIGEST}")
        );
        let local: ComponentReference = format!("localhost:5000/whoami@{DIGEST}").parse().unwrap();
        assert_eq!(
            (local.registry(), local.repository()),
            ("localhost:5000", "whoami")
        );
    }

    #[test]
    fn references_without_a_registry_or_digest_are_refused() {
        for refused in [
            "ghcr.io/acme/kafka-events:1.0.0".to_owned(),
            format!("acme/kafka-events@{DIGEST}"),
            format!("kafka-events@{DIGEST}"),
            "ghcr.io/acme/kafka-events@sha256:5E8D".to_owned(),
            format!(
                "ghcr.io/acme/kafka-events@{}",
                DIGEST.replace("sha256", "sha512")
            ),
            format!("ghcr.io/Acme/kafka-events@{DIGEST}"),
            format!("ghcr.io/acme//kafka-events@{DIGEST}"),
            format!("ghcr.io/@{DIGEST}"),
        ] {
            assert!(refused.parse::<ComponentReference>().is_err(), "{refused}");
        }
    }
}
