//! Content Security Policies of the login pages.

use std::collections::BTreeSet;

use axum::http::header::CONTENT_SECURITY_POLICY;
use axum::http::{HeaderName, HeaderValue};

mod directive {
    pub(super) const SCRIPT_SRC: &str = "script-src";
    pub(super) const STYLE_SRC: &str = "style-src";
    pub(super) const OBJECT_SRC: &str = "object-src";
    pub(super) const BASE_URI: &str = "base-uri";
    pub(super) const FRAME_SRC: &str = "frame-src";
}

/// The source expression that allows nothing; it cannot be combined with other sources.
const NONE: &str = "'none'";
/// Lets the scripts a nonce allowed load further scripts, as vendors' widgets do.
const STRICT_DYNAMIC: &str = "'strict-dynamic'";
/// Starts the source expression allowing the inline scripts and styles carrying a nonce.
const NONCE_SOURCE: &str = "'nonce-";
/// The page's own origin: its stylesheet comes from the realm's resources.
const SELF: &str = "'self'";
const QUOTE: &str = "'";
const DIRECTIVE_END: char = ';';
const DIRECTIVE_SEPARATOR: &str = "; ";
const SOURCE_SEPARATOR: &str = " ";

/// Which scripts a page runs besides its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Scripts {
    /// Only the page's own.
    Own,
    /// Also what the page's own scripts load, e.g. a human check's widget.
    Loaded,
}

/// The policy every page gets besides the realm's: only the scripts carrying `nonce` run, and
/// with [`Scripts::Loaded`] what they load; only stylesheets of the page's origin apply, no
/// inline styles; no plugins load, and no `<base>` redirects relative URLs.
pub(crate) fn page_policy(nonce: &str, scripts: Scripts) -> Option<(HeaderName, HeaderValue)> {
    let allowed = [NONCE_SOURCE, nonce, QUOTE].concat();
    let script_sources = match scripts {
        Scripts::Own => allowed.clone(),
        Scripts::Loaded => [allowed.as_str(), STRICT_DYNAMIC].join(SOURCE_SEPARATOR),
    };
    let policy = [
        (directive::SCRIPT_SRC, script_sources.as_str()),
        (directive::STYLE_SRC, SELF),
        (directive::OBJECT_SRC, NONE),
        (directive::BASE_URI, NONE),
    ]
    .map(|(name, source)| [name, source].join(SOURCE_SEPARATOR))
    .join(DIRECTIVE_SEPARATOR);
    HeaderValue::from_str(&policy)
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

    const NONCE: &str = "n0nce";
    const PAGE_POLICY: &str =
        "script-src 'nonce-n0nce'; style-src 'self'; object-src 'none'; base-uri 'none'";

    const WIDGET_POLICY: &str = "script-src 'nonce-n0nce' 'strict-dynamic'; style-src 'self'; object-src 'none'; base-uri 'none'";

    #[test]
    fn pages_allow_only_their_own_scripts_and_styles() {
        let (name, policy) = page_policy(NONCE, Scripts::Own).unwrap();
        assert_eq!(name, CONTENT_SECURITY_POLICY);
        assert_eq!(policy, PAGE_POLICY);
    }

    #[test]
    fn pages_with_widgets_let_their_scripts_load_more() {
        let (_, policy) = page_policy(NONCE, Scripts::Loaded).unwrap();
        assert_eq!(policy, WIDGET_POLICY);
    }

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
