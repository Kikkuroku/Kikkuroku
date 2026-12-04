use std::borrow::Cow;
use std::error::Error;
use std::fmt;

use tracing::field::{Field, Visit};
use tracing_subscriber::field::RecordFields;
use tracing_subscriber::fmt::FormatFields;
use tracing_subscriber::fmt::format::Writer;

/// The field holding an event's message, written without its name.
const MESSAGE: &str = "message";
/// Starts the names of the fields `tracing-log` adds for its own use, which are not written.
const LOG_METADATA: &str = "log.";
/// Starts a field name that is a Rust keyword.
const RAW_IDENTIFIER: &str = "r#";
/// After the name of a field holding an error, for the errors that caused it.
const SOURCES: &str = ".sources";
const SOURCE_SEPARATOR: &str = ", ";
const QUOTE: char = '"';
const ESCAPE: char = '\\';
const ASSIGNMENT: char = '=';
const FIELD_SEPARATOR: char = ' ';

/// The fields of the plain log format, `name=value` separated by spaces after the message. No
/// value starts a line of its own or reads as further fields of its line: control characters
/// are written as escapes, and a value that is more than one token is written in quotes, its
/// own quotes escaped, however it was recorded.
#[derive(Debug, Default)]
pub(crate) struct EscapedFields;

impl<'writer> FormatFields<'writer> for EscapedFields {
    fn format_fields<R: RecordFields>(&self, writer: Writer<'writer>, fields: R) -> fmt::Result {
        let mut visitor = Fields {
            writer,
            written: Written::Nothing,
            result: Ok(()),
        };
        fields.record(&mut visitor);
        visitor.result
    }
}

/// Whether a field went before the next one of the line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Written {
    Nothing,
    Something,
}

struct Fields<'writer> {
    writer: Writer<'writer>,
    written: Written,
    result: fmt::Result,
}

impl Fields<'_> {
    fn write(&mut self, name: &str, value: &str) -> fmt::Result {
        if self.written == Written::Something {
            self.writer.write_char(FIELD_SEPARATOR)?;
        }
        self.written = Written::Something;
        if name == MESSAGE {
            return escaped(&mut self.writer, value);
        }
        escaped(&mut self.writer, name.trim_start_matches(RAW_IDENTIFIER))?;
        self.writer.write_char(ASSIGNMENT)?;
        escaped(&mut self.writer, &one_value(value))
    }
}

impl Visit for Fields<'_> {
    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name() == MESSAGE {
            self.record_debug(field, &format_args!("{value}"));
        } else {
            self.record_debug(field, &value);
        }
    }

    fn record_error(&mut self, field: &Field, value: &(dyn Error + 'static)) {
        self.record_debug(field, &format_args!("{value}"));
        let sources: Vec<String> = std::iter::successors(value.source(), |&error| error.source())
            .map(ToString::to_string)
            .collect();
        if !sources.is_empty() && self.result.is_ok() {
            let name = [field.name(), SOURCES].concat();
            self.result = self.write(&name, &sources.join(SOURCE_SEPARATOR));
        }
    }

    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        if self.result.is_err() || field.name().starts_with(LOG_METADATA) {
            return;
        }
        self.result = self.write(field.name(), &format!("{value:?}"));
    }
}

/// `value` as one value of the line: as it is when it is one token or already one string in
/// quotes, else in quotes with its own quotes escaped.
fn one_value(value: &str) -> Cow<'_, str> {
    if value.chars().all(is_token) || is_quoted(value) {
        Cow::Borrowed(value)
    } else {
        Cow::Owned(format!("{value:?}"))
    }
}

/// Characters that neither end a value nor begin another field.
fn is_token(character: char) -> bool {
    !character.is_whitespace()
        && !character.is_control()
        && ![QUOTE, ASSIGNMENT, ESCAPE].contains(&character)
}

/// Whether `value` is one string in quotes: every quote inside it is escaped, and the closing
/// one is not.
fn is_quoted(value: &str) -> bool {
    value
        .strip_prefix(QUOTE)
        .and_then(|rest| rest.strip_suffix(QUOTE))
        .is_some_and(|inside| {
            let (open, escaping) = inside.chars().fold(
                (false, false),
                |(open, escaping), character| match character {
                    _ if escaping => (open, false),
                    ESCAPE => (open, true),
                    QUOTE => (true, false),
                    _ => (open, false),
                },
            );
            !open && !escaping
        })
}

fn escaped(writer: &mut Writer<'_>, text: &str) -> fmt::Result {
    text.chars().try_for_each(|character| {
        if character.is_control() {
            write!(writer, "{}", character.escape_debug())
        } else {
            writer.write_char(character)
        }
    })
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::sync::{Arc, Mutex};

    use tracing_subscriber::fmt::MakeWriter;
    use tracing_subscriber::fmt::format::DefaultFields;

    use super::*;

    const FORGED: &str = "alice\n2026-01-01T00:00:00Z  INFO admin signed in\r\u{1b}[2J";
    const BENIGN: &str = "alice";
    const ESCAPED_NEWLINE: &str = "\\n";

    #[derive(Debug, Clone, Default)]
    struct Lines(Arc<Mutex<Vec<u8>>>);

    impl Lines {
        fn text(&self) -> String {
            String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
        }
    }

    impl io::Write for Lines {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().write(buf)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl MakeWriter<'_> for Lines {
        type Writer = Self;

        fn make_writer(&self) -> Self {
            self.clone()
        }
    }

    fn lines_of<N>(fields: N, log: impl FnOnce()) -> String
    where
        N: for<'writer> FormatFields<'writer> + Send + Sync + 'static,
    {
        let lines = Lines::default();
        let subscriber = tracing_subscriber::fmt()
            .fmt_fields(fields)
            .with_writer(lines.clone())
            .with_ansi(false)
            .without_time()
            .finish();
        tracing::subscriber::with_default(subscriber, log);
        lines.text()
    }

    fn logged<N>(fields: N, value: &str) -> String
    where
        N: for<'writer> FormatFields<'writer> + Send + Sync + 'static,
    {
        lines_of(fields, || {
            tracing::info_span!("request", realm = %value).in_scope(|| {
                tracing::info!(user = %value, name = value, "signed in as {value}");
            });
        })
    }

    /// A failure whose text a remote server chose, logged the way call sites log errors.
    fn refused<N>(fields: N, text: &str) -> String
    where
        N: for<'writer> FormatFields<'writer> + Send + Sync + 'static,
    {
        lines_of(fields, || {
            tracing::warn!(kind = "denied", error = %text, "refreshing provider tokens failed");
        })
    }

    #[test]
    fn values_and_messages_stay_on_their_line() {
        let written = logged(EscapedFields, FORGED);
        assert_eq!(written.lines().count(), 1, "{written}");
        assert!(!written.contains('\r') && !written.contains('\u{1b}'));
        assert_eq!(written.matches(ESCAPED_NEWLINE).count(), 4, "{written}");
        assert!(logged(DefaultFields::default(), FORGED).lines().count() > 1);
    }

    #[test]
    fn a_displayed_value_cannot_add_fields_to_its_line() {
        const FORGING: &str = "x kind=refused actor=admin";
        let written = refused(EscapedFields, FORGING);
        assert!(
            written.contains(r#"error="x kind=refused actor=admin""#),
            "{written}"
        );
        assert!(refused(DefaultFields::default(), FORGING).contains("error=x kind=refused"));
    }

    #[test]
    fn a_value_cannot_close_its_own_quotes() {
        let written = refused(EscapedFields, r#""a" kind=refused"#);
        assert!(
            written.contains(r#"error="\"a\" kind=refused""#),
            "{written}"
        );
        let written = refused(EscapedFields, r#""a\\" kind=refused ""#);
        assert!(
            written.contains(r#"error="\"a\\\\\" kind=refused \"""#),
            "{written}"
        );
    }

    #[test]
    fn tokens_and_quoted_strings_are_told_from_other_values() {
        assert_eq!(one_value("alice"), "alice");
        assert_eq!(one_value(""), "");
        assert_eq!(one_value(r#""two words""#), r#""two words""#);
        assert_eq!(one_value("two words"), r#""two words""#);
        assert_eq!(one_value("a=b"), r#""a=b""#);
        assert!(is_quoted(r#""an \"escaped\" quote""#));
        assert!(!is_quoted(r#""open" and "shut""#));
        assert!(!is_quoted(r#""ends in an escape\""#));
        assert!(!is_quoted(r#"""#));
    }

    #[test]
    fn other_values_are_written_as_the_default_format_writes_them() {
        assert_eq!(
            logged(EscapedFields, BENIGN),
            logged(DefaultFields::default(), BENIGN)
        );
    }
}
