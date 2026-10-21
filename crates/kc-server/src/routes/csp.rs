//! Content Security Policies of the login pages.

use std::collections::BTreeSet;

use axum::http::header::CONTENT_SECURITY_POLICY;
use axum::http::{HeaderName, HeaderValue};

mod directive {
    pub(super) const SCRIPT_SRC: &str = "script-src";
    pub(super) const FRAME_SRC: &str = "frame-src";
}

/// The source expression that allows nothing; it cannot be combined with other sources.
const NONE: &str = "'none'";
const DIRECTIVE_END: char = ';';
const DIRECTIVE_SEPARATOR: &str = "; ";
const SOURCE_SEPARATOR: &str = " ";

/// A policy allowing only the script whose CSP hash expression is `hash`.
pub(crate) fn script_policy(hash: &str) -> Option<(HeaderName, HeaderValue)> {
    HeaderValue::from_str(&[directive::SCRIPT_SRC, hash].join(SOURCE_SEPARATOR))
        .ok()
        .map(|policy| (CONTENT_SECURITY_POLICY, policy))
}

/// `policy` with `sources` added to its `frame-src` directive, which is appended when the policy
/// has none.
pub(crate) fn allow_frames(policy: &str, sources: &BTreeSet<String>) -> String {
    let directives: Vec<&str> = policy
        .split(DIRECTIVE_END)
        .map(str::trim)
        .filter(|directive| !directive.is_empty())
        .collect();
    let is_frame_src = |directive: &str| {
        directive
            .split_whitespace()
            .next()
            .is_some_and(|name| name.eq_ignore_ascii_case(directive::FRAME_SRC))
    };
    let framing = |directive: &str| {
        directive
            .split_whitespace()
            .filter(|source| !source.eq_ignore_ascii_case(NONE))
            .chain(sources.iter().map(String::as_str))
            .collect::<Vec<_>>()
            .join(SOURCE_SEPARATOR)
    };
    let missing = !directives.iter().any(|directive| is_frame_src(directive));
    directives
        .iter()
        .map(|directive| {
            if is_frame_src(directive) {
                framing(directive)
            } else {
                (*directive).to_owned()
            }
        })
        .chain(missing.then(|| framing(directive::FRAME_SRC)))
        .collect::<Vec<_>>()
        .join(DIRECTIVE_SEPARATOR)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sources() -> BTreeSet<String> {
        BTreeSet::from([
            "https://shop.example".to_owned(),
            "https://web.example".to_owned(),
        ])
    }

    #[test]
    fn frame_sources_join_the_existing_directive() {
        assert_eq!(
            allow_frames(
                "frame-src 'self'; frame-ancestors 'self'; object-src 'none';",
                &sources()
            ),
            "frame-src 'self' https://shop.example https://web.example; \
             frame-ancestors 'self'; object-src 'none'"
        );
    }

    #[test]
    fn frame_sources_replace_none_and_are_added_when_missing() {
        assert_eq!(
            allow_frames("FRAME-SRC 'NONE'", &sources()),
            "FRAME-SRC https://shop.example https://web.example"
        );
        assert_eq!(
            allow_frames("default-src 'self'", &sources()),
            "default-src 'self'; frame-src https://shop.example https://web.example"
        );
    }
}
