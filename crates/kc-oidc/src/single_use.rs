//! Keys of single-use entries.

use std::iter;

use crate::vocabulary::separator;

/// The key of a single-use entry in `namespace` identified by `parts`.
pub fn key(namespace: &str, parts: &[&str]) -> String {
    iter::once(namespace)
        .chain(parts.iter().copied())
        .collect::<Vec<_>>()
        .join(separator::KEY)
}
