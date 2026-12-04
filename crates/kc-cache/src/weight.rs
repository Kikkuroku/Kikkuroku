use std::io;

use serde::Serialize;

/// Counts what is written to it and keeps nothing.
#[derive(Debug, Default)]
struct Counted(u64);

impl io::Write for Counted {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0 = self
            .0
            .saturating_add(u64::try_from(bytes.len()).unwrap_or(u64::MAX));
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// About how many bytes `value` holds: the length of its JSON form, or of the part written
/// before a value without one failed.
pub(crate) fn bytes_of<T: Serialize + ?Sized>(value: &T) -> u64 {
    let mut counted = Counted::default();
    if let Err(error) = serde_json::to_writer(&mut counted, value) {
        tracing::debug!(%error, "a cached value was sized in part");
    }
    counted.0
}

/// How many entries of `unit` bytes each an entry of `bytes` counts as: at least one.
pub(crate) fn shares(bytes: u64, unit: u64) -> u32 {
    u32::try_from(bytes.div_ceil(unit.max(1)).max(1)).unwrap_or(u32::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    const UNIT: u64 = 1024;

    #[test]
    fn values_weigh_about_what_they_hold() {
        assert_eq!(bytes_of(&()), 4);
        let text = "a".repeat(1000);
        assert_eq!(bytes_of(&vec![text.as_str(); 3]), 3 * 1002 + 4);
    }

    #[test]
    fn an_entry_counts_as_the_shares_of_the_budget_it_takes() {
        assert_eq!(shares(0, UNIT), 1);
        assert_eq!(shares(UNIT, UNIT), 1);
        assert_eq!(shares(UNIT + 1, UNIT), 2);
        assert_eq!(shares(10 * UNIT, UNIT), 10);
        assert_eq!(shares(u64::MAX, 1), u32::MAX);
        assert_eq!(
            shares(UNIT, 0),
            1024,
            "a unit of nothing counts as one byte"
        );
    }
}
