use std::ops::RangeInclusive;
use std::time::Duration;

use kc_model::StringMap;
use kc_model::duration::{days, hours, minutes};

use crate::vocabulary::separator::PLURAL_CATEGORY;
use crate::vocabulary::{locale, plural, time_period};
use kc_i18n::fill;

const MINUTE: Duration = minutes(1);
/// Largest first.
const UNITS: [(&str, Duration); 3] = [
    (time_period::DAYS, days(1)),
    (time_period::HOURS, hours(1)),
    (time_period::MINUTES, MINUTE),
];

/// `lifespan` in the largest unit that expresses it exactly, e.g. "12 hours"; seconds round up
/// to whole minutes.
pub(super) fn describe(lifespan: Duration, language: &str, messages: &StringMap) -> String {
    let seconds = lifespan
        .as_secs()
        .div_ceil(MINUTE.as_secs())
        .max(1)
        .saturating_mul(MINUTE.as_secs());
    let (unit, count) = UNITS
        .iter()
        .map(|(unit, size)| (*unit, size.as_secs()))
        .find(|(_, size)| seconds.is_multiple_of(*size))
        .map_or(
            (
                time_period::MINUTES,
                seconds.checked_div(MINUTE.as_secs()).unwrap_or_default(),
            ),
            |(unit, size)| (unit, seconds.checked_div(size).unwrap_or_default()),
        );
    let pattern = [Plural::of(language, count), Plural::Other]
        .iter()
        .find_map(|category| messages.get(&category.key(unit)))
        .map_or(unit, String::as_str);
    fill(pattern, &[count.to_string()])
}

/// CLDR cardinal plural categories.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Plural {
    One,
    Few,
    Many,
    Other,
}

const DECIMAL_BASE: u64 = 10;
const HUNDRED: u64 = 100;
const POLISH_FEW_LAST_DIGITS: RangeInclusive<u64> = 2..=4;
const POLISH_FEW_EXCLUDED: RangeInclusive<u64> = 12..=14;

impl Plural {
    /// Languages without rules here follow the English ones.
    fn of(language: &str, n: u64) -> Self {
        match language {
            locale::POLISH => Self::polish(n),
            _ => Self::english(n),
        }
    }

    fn english(n: u64) -> Self {
        if n == 1 { Self::One } else { Self::Other }
    }

    fn polish(n: u64) -> Self {
        if n == 1 {
            Self::One
        } else if POLISH_FEW_LAST_DIGITS.contains(&(n % DECIMAL_BASE))
            && !POLISH_FEW_EXCLUDED.contains(&(n % HUNDRED))
        {
            Self::Few
        } else {
            Self::Many
        }
    }

    fn key(self, unit: &str) -> String {
        let category = match self {
            Self::One => plural::ONE,
            Self::Few => plural::FEW,
            Self::Many => plural::MANY,
            Self::Other => plural::OTHER,
        };
        format!("{unit}{PLURAL_CATEGORY}{category}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn polish_distinguishes_few_from_many() {
        let categories =
            [1, 2, 4, 5, 12, 14, 21, 22, 104, 112].map(|n| Plural::of(locale::POLISH, n));
        assert_eq!(
            categories,
            [
                Plural::One,
                Plural::Few,
                Plural::Few,
                Plural::Many,
                Plural::Many,
                Plural::Many,
                Plural::Many,
                Plural::Few,
                Plural::Few,
                Plural::Many,
            ]
        );
    }

    #[test]
    fn other_languages_follow_english() {
        assert_eq!(Plural::of("de", 1), Plural::One);
        assert_eq!(Plural::of("de", 2), Plural::Other);
    }

    #[test]
    fn missing_texts_fall_back_to_the_key() {
        assert_eq!(
            describe(hours(2), locale::ENGLISH, &StringMap::new()),
            time_period::HOURS
        );
    }
}
