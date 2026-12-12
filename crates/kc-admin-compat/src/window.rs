//! The part of a listing a Keycloak client asks for with `first` and `max`.

use std::collections::BTreeMap;

use crate::vocabulary::{DEFAULT_MAX_RESULTS, MAX_RESULTS, MINUS, param};

/// Entries of a listing from the `first`th on, at most `max`, which never exceeds
/// [`MAX_RESULTS`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Window {
    first: u32,
    max: u32,
}

impl Window {
    /// At most `max` entries from the `first`th on, capped at [`MAX_RESULTS`].
    pub(crate) const fn new(first: u32, max: u32) -> Self {
        Self {
            first,
            max: if max > MAX_RESULTS { MAX_RESULTS } else { max },
        }
    }

    /// The window `query` names: without a readable `first` from the start, without a `max`
    /// or with an unreadable one [`DEFAULT_MAX_RESULTS`] entries, and with a negative `max`
    /// (Keycloak's "everything") or one beyond the cap [`MAX_RESULTS`].
    pub(crate) fn of(query: &BTreeMap<String, String>) -> Self {
        let first = query
            .get(param::FIRST)
            .and_then(|first| first.parse().ok())
            .unwrap_or_default();
        Self::new(first, limit(query.get(param::MAX).map(String::as_str)))
    }

    pub(crate) const fn first(self) -> u32 {
        self.first
    }

    pub(crate) const fn max(self) -> u32 {
        self.max
    }

    /// How many entries precede the window.
    pub(crate) fn skipped(self) -> usize {
        usize::try_from(self.first).unwrap_or(usize::MAX)
    }

    /// How many entries the window holds at most.
    pub(crate) fn wanted(self) -> usize {
        usize::try_from(self.max).unwrap_or(usize::MAX)
    }
}

fn limit(max: Option<&str>) -> u32 {
    match max {
        None => DEFAULT_MAX_RESULTS,
        Some(raw) => raw.parse().unwrap_or_else(|_| {
            if is_integer(raw) {
                MAX_RESULTS
            } else {
                DEFAULT_MAX_RESULTS
            }
        }),
    }
}

/// Whether `raw` is a decimal integer, of any size and sign.
fn is_integer(raw: &str) -> bool {
    let digits = raw.strip_prefix(MINUS).unwrap_or(raw);
    !digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_digit())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn window(pairs: &[(&str, &str)]) -> Window {
        Window::of(
            &pairs
                .iter()
                .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
                .collect(),
        )
    }

    #[test]
    fn a_missing_or_unreadable_max_is_the_default_page() {
        assert_eq!(window(&[]), Window::new(0, DEFAULT_MAX_RESULTS));
        for unreadable in ["abc", "", "-", "1.5", "1e9"] {
            assert_eq!(
                window(&[(param::MAX, unreadable)]).max(),
                DEFAULT_MAX_RESULTS,
                "{unreadable}"
            );
        }
    }

    #[test]
    fn max_is_capped_whatever_its_size_or_sign() {
        assert_eq!(window(&[(param::MAX, "7")]).max(), 7);
        assert_eq!(window(&[(param::MAX, "0")]).max(), 0);
        for beyond in ["1001", "4294967295", "99999999999999999999", "-1", "-5"] {
            assert_eq!(
                window(&[(param::MAX, beyond)]).max(),
                MAX_RESULTS,
                "{beyond}"
            );
        }
        assert_eq!(Window::new(0, u32::MAX).max(), MAX_RESULTS);
    }

    #[test]
    fn first_is_an_offset_or_the_start() {
        assert_eq!(window(&[(param::FIRST, "40")]).first(), 40);
        assert_eq!(window(&[(param::FIRST, "-3")]).first(), 0);
        assert_eq!(window(&[(param::FIRST, "x")]).skipped(), 0);
    }
}
