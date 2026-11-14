//! Text in which an escape character makes the next character literal.

/// The parts of `raw` between the `separators` that `escape` does not precede, escapes kept;
/// `None` when `raw` ends in an escape.
pub fn split<'a>(raw: &'a str, escape: char, separators: &[char]) -> Option<Vec<&'a str>> {
    let (cuts, dangling) =
        raw.char_indices()
            .fold((Vec::new(), false), |(mut cuts, escaped), (at, c)| {
                match (escaped, c) {
                    (false, c) if c == escape => (cuts, true),
                    (false, c) if separators.contains(&c) => {
                        cuts.push((at, at.saturating_add(c.len_utf8())));
                        (cuts, false)
                    }
                    _ => (cuts, false),
                }
            });
    (!dangling)
        .then(|| {
            let starts = std::iter::once(0).chain(cuts.iter().map(|&(_, end)| end));
            let ends = cuts
                .iter()
                .map(|&(start, _)| start)
                .chain(std::iter::once(raw.len()));
            starts
                .zip(ends)
                .map(|(start, end)| raw.get(start..end))
                .collect()
        })
        .flatten()
}

/// `part` without its escapes, each escaped character kept.
pub fn unescaped(part: &str, escape: char) -> String {
    part.chars()
        .fold(
            (String::with_capacity(part.len()), false),
            |(mut text, escaped), c| {
                if !escaped && c == escape {
                    (text, true)
                } else {
                    text.push(c);
                    (text, false)
                }
            },
        )
        .0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parts_end_at_unescaped_separators() {
        assert_eq!(
            split(r"a\,b,c+d\\,", '\\', &[',', '+']),
            Some(vec![r"a\,b", "c", r"d\\", ""])
        );
        assert_eq!(split("", '\\', &[',']), Some(vec![""]));
        assert_eq!(split(r"a,b\", '\\', &[',']), None);
        assert_eq!(unescaped(r"a\.b\\c", '\\'), r"a.b\c");
    }
}
