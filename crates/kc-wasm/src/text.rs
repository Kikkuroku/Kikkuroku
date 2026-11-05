/// Characters of a component's text the host keeps in one log line or error.
const LINE_CHARS: usize = 1024;
const CUT: &str = "…";

/// `text` a component wrote, as one line of the host's log or errors: control characters
/// escaped, cut after `LINE_CHARS` characters.
pub(crate) fn line(text: &str) -> String {
    let (kept, cut) = text
        .char_indices()
        .nth(LINE_CHARS)
        .and_then(|(at, _)| text.split_at_checked(at))
        .map_or((text, false), |(kept, _)| (kept, true));
    kept.chars()
        .map(|character| {
            if character.is_control() {
                character.escape_default().to_string()
            } else {
                character.to_string()
            }
        })
        .chain(cut.then(|| CUT.to_owned()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lines_escape_control_characters_and_are_cut() {
        assert_eq!(
            line("forged\nINFO line\u{1b}[2J"),
            "forged\\nINFO line\\u{1b}[2J"
        );
        assert_eq!(line("zażółć"), "zażółć");
        let long = "ą".repeat(LINE_CHARS + 1);
        let shown = line(&long);
        assert_eq!(shown.chars().count(), LINE_CHARS + 1);
        assert!(shown.ends_with(CUT));
        assert_eq!(line(&"ą".repeat(LINE_CHARS)), "ą".repeat(LINE_CHARS));
    }
}
