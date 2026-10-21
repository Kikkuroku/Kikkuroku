use std::iter;

use minijinja::value::Rest;

use crate::vocabulary::separator::{PLACEHOLDER_CLOSE, PLACEHOLDER_OPEN};

/// `pattern` with every `{n}` replaced by `args[n]` in one pass: inserted arguments are not
/// scanned again, and placeholders without an argument stay as they are.
pub(super) fn fill(pattern: &str, args: &[String]) -> String {
    match pattern.split_once(PLACEHOLDER_OPEN) {
        None => pattern.to_owned(),
        Some((literal, rest)) => iter::once(literal.to_owned())
            .chain(
                rest.split(PLACEHOLDER_OPEN)
                    .map(|segment| substitute(segment, args)),
            )
            .collect(),
    }
}

/// `segment` followed an opening brace.
fn substitute(segment: &str, args: &[String]) -> String {
    segment
        .split_once(PLACEHOLDER_CLOSE)
        .and_then(|(index, rest)| {
            index
                .parse::<usize>()
                .ok()
                .and_then(|index| args.get(index))
                .map(|arg| format!("{arg}{rest}"))
        })
        .unwrap_or_else(|| format!("{PLACEHOLDER_OPEN}{segment}"))
}

#[expect(
    clippy::needless_pass_by_value,
    reason = "minijinja passes filter arguments by value"
)]
pub(super) fn filter(pattern: &str, args: Rest<String>) -> String {
    fill(pattern, &args.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(values: &[&str]) -> Vec<String> {
        values.iter().copied().map(str::to_owned).collect()
    }

    #[test]
    fn placeholders_take_arguments_by_position() {
        assert_eq!(fill("{1} before {0}", &args(&["a", "b"])), "b before a");
        assert_eq!(fill("no placeholders", &args(&["a"])), "no placeholders");
    }

    #[test]
    fn unmatched_braces_stay() {
        assert_eq!(fill("{x} {2} {0", &args(&["a"])), "{x} {2} {0");
        assert_eq!(fill("{{0}}", &args(&["a"])), "{a}");
    }

    #[test]
    fn arguments_are_not_filled_again() {
        assert_eq!(fill("{0} and {1}", &args(&["{1}", "b"])), "{1} and b");
    }
}
