use std::iter;

use crate::vocabulary::placeholder::{CLOSE, OPEN};

/// `pattern` with every `{n}` replaced by `args[n]` in one pass: inserted arguments are not
/// scanned again, and placeholders without an argument stay as they are.
fn fill(pattern: &str, args: &[String]) -> String {
    match pattern.split_once(OPEN) {
        None => pattern.to_owned(),
        Some((literal, rest)) => iter::once(literal.to_owned())
            .chain(rest.split(OPEN).map(|segment| substitute(segment, args)))
            .collect(),
    }
}

/// `segment` followed an opening brace.
fn substitute(segment: &str, args: &[String]) -> String {
    segment
        .split_once(CLOSE)
        .and_then(|(index, rest)| {
            index
                .parse::<usize>()
                .ok()
                .and_then(|index| args.get(index))
                .map(|arg| format!("{arg}{rest}"))
        })
        .unwrap_or_else(|| format!("{OPEN}{segment}"))
}

/// The `fill` filter: a message with the list of its arguments.
#[expect(
    clippy::needless_pass_by_value,
    reason = "minijinja passes filter arguments by value"
)]
pub(crate) fn filter(pattern: &str, args: Vec<String>) -> String {
    fill(pattern, &args)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(values: &[&str]) -> Vec<String> {
        values.iter().copied().map(str::to_owned).collect()
    }

    #[test]
    fn placeholders_take_arguments_by_position_once() {
        assert_eq!(fill("{1} before {0}", &args(&["a", "b"])), "b before a");
        assert_eq!(fill("{0} and {1}", &args(&["{1}", "b"])), "{1} and b");
        assert_eq!(fill("{x} {2} {0", &args(&["a"])), "{x} {2} {0");
    }
}
