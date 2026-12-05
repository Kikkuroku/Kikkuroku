//! Compiled patterns kept by their source, so that a pattern is compiled once and not for
//! every value checked against it. Compiling is a pure function of the source, so each instance
//! keeps its own cache and nothing has to be invalidated.

use moka::sync::Cache;

use super::{Pattern, PatternError};

/// What compiling a source gave: kept for refused sources too, which cost as much to compile.
pub(super) type Compiled = Result<Pattern, PatternError>;

/// Patterns by source, bounded in number and in the bytes their programs take.
pub(super) struct PatternCache {
    compiled: Cache<String, Compiled>,
}

impl PatternCache {
    /// A cache of at most `patterns` patterns taking at most `bytes` together.
    pub(super) fn new(patterns: u64, bytes: u64) -> Self {
        let least = bytes.checked_div(patterns).unwrap_or(bytes).max(1);
        let compiled = Cache::builder()
            .max_capacity(bytes)
            .weigher(move |source: &String, compiled: &Compiled| weight(source, compiled, least))
            .build();
        Self { compiled }
    }

    /// What `compile` gives for `source`, asked only when the cache does not hold it; callers
    /// asking for the same source at once wait for one compilation.
    pub(super) fn get(&self, source: &str, compile: impl FnOnce() -> Compiled) -> Compiled {
        self.compiled.get_with_by_ref(source, compile)
    }

    #[cfg(test)]
    pub(super) fn held(&self) -> u64 {
        self.compiled.run_pending_tasks();
        self.compiled.entry_count()
    }
}

/// What an entry counts against the cache's bytes: its program and source, and at least `least`,
/// which is what bounds the number of entries.
fn weight(source: &str, compiled: &Compiled, least: u64) -> u32 {
    let program = compiled.as_ref().map_or(0, Pattern::bytes);
    let bytes = u64::try_from(program.saturating_add(source.len())).unwrap_or(u64::MAX);
    u32::try_from(bytes.max(least)).unwrap_or(u32::MAX)
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::super::compile;
    use super::*;

    const PATTERNS: u64 = 4;
    const BYTES: u64 = 1024 * 1024;

    #[test]
    fn a_source_is_compiled_once() {
        let cache = PatternCache::new(PATTERNS, BYTES);
        let compiles = AtomicUsize::new(0);
        let get = |source: &str| {
            cache.get(source, || {
                compiles.fetch_add(1, Ordering::SeqCst);
                compile(source)
            })
        };
        assert!(get("[a-z]+").unwrap().is_match("abc"));
        assert!(!get("[a-z]+").unwrap().is_match("abc1"));
        assert!(get("(").is_err());
        assert!(get("(").is_err());
        assert_eq!(compiles.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn the_cache_holds_a_bounded_number_of_patterns() {
        let cache = PatternCache::new(PATTERNS, BYTES);
        for index in 0..PATTERNS * 8 {
            let source = format!("a{{{index}}}");
            assert!(cache.get(&source, || compile(&source)).is_ok());
        }
        assert!(cache.held() <= PATTERNS, "{}", cache.held());
    }

    #[test]
    fn large_programs_count_by_their_bytes() {
        let large = compile(r"\w{8,64}");
        let least = BYTES / PATTERNS;
        assert!(u64::from(weight(r"\w{8,64}", &large, least)) > BYTES);
        assert_eq!(u64::from(weight("(", &compile("("), least)), least);
    }
}
