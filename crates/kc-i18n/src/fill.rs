use std::iter;

use minijinja::value::{Rest, Value};

use crate::vocabulary::separator::{PLACEHOLDER_CLOSE, PLACEHOLDER_OPEN};

/// `pattern` with every `{n}` replaced by `args[n]` in one pass: inserted arguments are not
/// scanned again, and placeholders without an argument stay as they are.
pub fn fill(pattern: &str, args: &[String]) -> String {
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

/// The `fill` filter: the message with its arguments, given one by one or as one list.
#[expect(
    clippy::needless_pass_by_value,
    reason = "minijinja passes filter arguments by value"
)]
pub(crate) fn filter(pattern: &str, args: Rest<Value>) -> String {
    let args: Vec<String> = args
        .iter()
        .flat_map(|arg| match arg.try_iter() {
            Ok(items) if arg.as_str().is_none() => items.map(|item| item.to_string()).collect(),
            _ => vec![arg.to_string()],
        })
        .collect();
    fill(pattern, &args)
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

    #[test]
    fn the_filter_takes_arguments_one_by_one_or_as_a_list() {
        let one_by_one = filter("{0} and {1}", Rest(vec![Value::from("a"), Value::from(2)]));
        let listed = filter(
            "{0} and {1}",
            Rest(vec![Value::from(vec![Value::from("a"), Value::from(2)])]),
        );
        assert_eq!(one_by_one, "a and 2");
        assert_eq!(listed, "a and 2");
    }
}
