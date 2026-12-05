//! The regular expressions realm administrators supply for whole values (a password policy's
//! pattern, a user profile's pattern validations): bounded in length and in compiled size, and
//! compiled once per source, so that checking a value costs a match and not a compilation.

mod cache;

use std::fmt;
use std::sync::LazyLock;

use regex_automata::meta::Regex;

use self::cache::PatternCache;

/// The longest pattern a password policy or a profile validation may carry, in characters.
pub const MAX_PATTERN_CHARS: usize = 512;
/// The largest program a pattern may compile to, in bytes: counted repetitions of Unicode
/// classes, such as `\w{8,64}` or `[\pL '-]{2,100}`, compile to several mebibytes.
const MAX_PROGRAM_BYTES: usize = 10 * 1024 * 1024;
/// The most compiled patterns an instance keeps.
const CACHED_PATTERNS: u64 = 1024;
/// The most bytes the kept patterns take together.
const CACHED_BYTES: u64 = 128 * 1024 * 1024;
const ANCHOR_START: &str = "^(?:";
const ANCHOR_END: &str = ")$";

static CACHE: LazyLock<PatternCache> =
    LazyLock::new(|| PatternCache::new(CACHED_PATTERNS, CACHED_BYTES));

/// A compiled pattern, matching whole values; cheap to clone.
#[derive(Debug, Clone)]
pub struct Pattern {
    regex: Regex,
}

impl Pattern {
    /// Whether the whole of `value` matches.
    #[must_use]
    pub fn is_match(&self, value: &str) -> bool {
        self.regex.is_match(value)
    }

    /// The memory the compiled program takes.
    fn bytes(&self) -> usize {
        self.regex.memory_usage()
    }
}

/// Why a pattern cannot be used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PatternError {
    kind: PatternErrorKind,
    reason: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PatternErrorKind {
    /// Longer than [`MAX_PATTERN_CHARS`].
    TooLong,
    /// Not a regular expression, or one whose program is too large.
    Malformed,
}

impl PatternError {
    #[must_use]
    pub const fn kind(&self) -> PatternErrorKind {
        self.kind
    }
}

impl fmt::Display for PatternError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.reason)
    }
}

impl std::error::Error for PatternError {}

/// `pattern` compiled to match a whole password; compiled once per instance and kept.
///
/// # Errors
///
/// `TooLong` over [`MAX_PATTERN_CHARS`] characters; `Malformed` when it is not a regular
/// expression or compiles to a program over the size limit.
pub fn password_pattern(pattern: &str) -> Result<Pattern, PatternError> {
    cached(pattern)
}

/// `pattern` compiled to match a whole value of a user profile attribute, within the limits of
/// [`password_pattern`]; compiled once per instance and kept.
///
/// # Errors
///
/// As [`password_pattern`].
pub fn profile_pattern(pattern: &str) -> Result<Pattern, PatternError> {
    cached(pattern)
}

fn cached(pattern: &str) -> Result<Pattern, PatternError> {
    if pattern.chars().nth(MAX_PATTERN_CHARS).is_some() {
        return Err(PatternError {
            kind: PatternErrorKind::TooLong,
            reason: format!("longer than {MAX_PATTERN_CHARS} characters"),
        });
    }
    CACHE.get(pattern, || compile(pattern))
}

/// `pattern` compiled, whatever its length.
fn compile(pattern: &str) -> Result<Pattern, PatternError> {
    Regex::builder()
        .configure(Regex::config().nfa_size_limit(Some(MAX_PROGRAM_BYTES)))
        .build(&[ANCHOR_START, pattern, ANCHOR_END].concat())
        .map(|regex| Pattern { regex })
        .map_err(|err| PatternError {
            kind: PatternErrorKind::Malformed,
            reason: err.to_string(),
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pattern_matches_the_whole_password() {
        let pattern = password_pattern("[a-z]+").unwrap();
        assert!(pattern.is_match("abc"));
        assert!(!pattern.is_match("abc1"));
    }

    #[test]
    fn a_pattern_over_the_length_limit_is_refused() {
        assert!(password_pattern(&"a".repeat(MAX_PATTERN_CHARS)).is_ok());
        let long = password_pattern(&"a".repeat(MAX_PATTERN_CHARS + 1)).unwrap_err();
        assert_eq!(long.kind(), PatternErrorKind::TooLong);
    }

    #[test]
    fn ordinary_unicode_patterns_compile() {
        for pattern in [r"\w{8,64}", r"[\pL\d]{8,64}", r"[\pL '-]{2,100}"] {
            assert!(password_pattern(pattern).is_ok(), "{pattern}");
            assert!(profile_pattern(pattern).is_ok(), "{pattern}");
        }
    }

    #[test]
    fn a_pattern_whose_program_is_too_large_is_refused() {
        let huge = password_pattern(r"(?:\pL{100}){100}").unwrap_err();
        assert_eq!(huge.kind(), PatternErrorKind::Malformed);
        assert_eq!(
            password_pattern("(").unwrap_err().kind(),
            PatternErrorKind::Malformed
        );
    }
}
