use std::fmt;

use tracing_subscriber::field::RecordFields;
use tracing_subscriber::fmt::FormatFields;
use tracing_subscriber::fmt::format::{DefaultFields, Writer};

/// The fields of the plain log format: those of the default format, with control characters
/// written as escapes so that no value starts a line of its own.
#[derive(Debug, Default)]
pub(crate) struct EscapedFields(DefaultFields);

impl<'writer> FormatFields<'writer> for EscapedFields {
    fn format_fields<R: RecordFields>(
        &self,
        mut writer: Writer<'writer>,
        fields: R,
    ) -> fmt::Result {
        let mut written = String::new();
        self.0.format_fields(Writer::new(&mut written), fields)?;
        written
            .chars()
            .try_for_each(|character| escaped(&mut writer, character))
    }
}

fn escaped(writer: &mut Writer<'_>, character: char) -> fmt::Result {
    if character.is_control() {
        write!(writer, "{}", character.escape_debug())
    } else {
        writer.write_char(character)
    }
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::sync::{Arc, Mutex};

    use tracing_subscriber::fmt::MakeWriter;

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

    fn logged<N>(fields: N, value: &str) -> String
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
        tracing::subscriber::with_default(subscriber, || {
            tracing::info_span!("request", realm = %value).in_scope(|| {
                tracing::info!(user = %value, name = value, "signed in as {value}");
            });
        });
        lines.text()
    }

    #[test]
    fn values_and_messages_stay_on_their_line() {
        let written = logged(EscapedFields::default(), FORGED);
        assert_eq!(written.lines().count(), 1, "{written}");
        assert!(!written.contains('\r') && !written.contains('\u{1b}'));
        assert_eq!(written.matches(ESCAPED_NEWLINE).count(), 4, "{written}");
        assert!(logged(DefaultFields::default(), FORGED).lines().count() > 1);
    }

    #[test]
    fn other_values_are_written_as_the_default_format_writes_them() {
        assert_eq!(
            logged(EscapedFields::default(), BENIGN),
            logged(DefaultFields::default(), BENIGN)
        );
    }
}
